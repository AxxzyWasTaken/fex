// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/Passes/RegisterAllocationPass.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace {
using namespace FEXCore::IR;

struct PassResult {
  fextl::vector<IROps> Before;
  fextl::vector<IROps> After;
  uint32_t SpillSlots {0};

  size_t Count(IROps Op) const {
    return std::count(After.begin(), After.end(), Op);
  }
};

void StoreGPR(IREmitter& IREmit, uint8_t Reg, Ref Value) {
  Ref Store = IREmit._StoreRegister(Value, OpSize::i64Bit);
  Store->Reg = PhysicalRegister(RegClass::GPRFixed, Reg).Raw;
}

void StoreFPR(IREmitter& IREmit, uint8_t Reg, Ref Value, OpSize Size = OpSize::i128Bit) {
  Ref Store = IREmit._StoreRegister(Value, Size);
  Store->Reg = PhysicalRegister(RegClass::FPRFixed, Reg).Raw;
}

Ref LoadGPR(IREmitter& IREmit, uint8_t Reg) {
  return IREmit._LoadRegister(Reg, RegClass::GPR, OpSize::i64Bit);
}

Ref LoadFPR(IREmitter& IREmit, uint8_t Reg, OpSize Size = OpSize::i128Bit) {
  return IREmit._LoadRegister(Reg, RegClass::FPR, Size);
}

template<typename Fn>
PassResult RunPassSingleBlock(Fn&& Build, bool SupportsSVE256 = false, bool SupportsAFP = false, bool RunRA = false,
                              uint32_t DynamicGPRs = 6, uint32_t DynamicFPRs = 14) {
  FEXCore::Utils::PooledAllocatorMalloc Allocator;
  IREmitter IREmit(Allocator, false);
  IREmit.ReownOrClaimBuffer();

  auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 1, 0, 0);
  auto Block = IREmit.CreateCodeNode();
  IREmit.SetCurrentCodeBlock(Block);
  Header.first->Blocks = IREmit.WrapNode(Block);

  Build(IREmit);
  IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, IREmit.Invalid(), IREmit.Invalid());

  auto GetOps = [&] {
    fextl::vector<IROps> Ops;
    auto IR = IREmit.ViewIR();
    for (auto [CodeNode, IROp] : IR.GetCode(Block)) {
      Ops.push_back(IROp->Op);
    }
    return Ops;
  };

  PassResult Result;
  Result.Before = GetOps();
  CreateLocalMemoryForwardingPass(SupportsSVE256, SupportsAFP)->Run(&IREmit);
  Validation::CreateIRValidation()->Run(&IREmit);
  Result.After = GetOps();

  if (RunRA) {
    auto RAPassPtr = CreateRegisterAllocationPass(nullptr);
    auto* RAPass = static_cast<RegisterAllocationPass*>(RAPassPtr.get());
    RAPass->AddRegisters(RegClass::GPR, DynamicGPRs);
    RAPass->AddRegisters(RegClass::GPRFixed, 16);
    RAPass->AddRegisters(RegClass::FPR, DynamicFPRs);
    RAPass->AddRegisters(RegClass::FPRFixed, 16);
    RAPass->SetNumPairRegs(0);
    RAPass->Run(&IREmit);
    Validation::CreateIRValidation()->Run(&IREmit);
    Result.SpillSlots = IREmit.ViewIR().GetHeader()->SpillSlots;
  }

  return Result;
}

template<typename Fn>
uint32_t MeasureSpillsWithoutForwarding(Fn&& Build, uint32_t DynamicGPRs = 6, uint32_t DynamicFPRs = 14) {
  FEXCore::Utils::PooledAllocatorMalloc Allocator;
  IREmitter IREmit(Allocator, false);
  IREmit.ReownOrClaimBuffer();

  auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 1, 0, 0);
  auto Block = IREmit.CreateCodeNode();
  IREmit.SetCurrentCodeBlock(Block);
  Header.first->Blocks = IREmit.WrapNode(Block);

  Build(IREmit);
  IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, IREmit.Invalid(), IREmit.Invalid());

  auto RAPassPtr = CreateRegisterAllocationPass(nullptr);
  auto* RAPass = static_cast<RegisterAllocationPass*>(RAPassPtr.get());
  RAPass->AddRegisters(RegClass::GPR, DynamicGPRs);
  RAPass->AddRegisters(RegClass::GPRFixed, 16);
  RAPass->AddRegisters(RegClass::FPR, DynamicFPRs);
  RAPass->AddRegisters(RegClass::FPRFixed, 16);
  RAPass->SetNumPairRegs(0);
  RAPass->Run(&IREmit);
  Validation::CreateIRValidation()->Run(&IREmit);
  return IREmit.ViewIR().GetHeader()->SpillSlots;
}
} // namespace

TEST_CASE("LocalMemoryForwarding - GPR store-to-load widths, upper-bit masking, and sub-field extraction") {
  SECTION("Exact 64-bit store-to-load forwards directly with no Bfe") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x20);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Loaded = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Loaded);
    });

    CHECK(Res.Count(OP_STOREMEM) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_BFE) == 0);
  }

  SECTION("8/16/32-bit store of potentially dirty GPR emits Bfe on reload") {
    for (OpSize Size : {OpSize::i8Bit, OpSize::i16Bit, OpSize::i32Bit}) {
      CAPTURE(Size);
      const auto Res = RunPassSingleBlock([Size](IREmitter& IREmit) {
        Ref Base = LoadGPR(IREmit, 4);
        Ref Val = LoadGPR(IREmit, 0); // 64-bit SRA register may have dirty upper bits
        Ref Off = IREmit._InlineConstant(0x10);
        IREmit._StoreMem(RegClass::GPR, Size, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
        Ref Loaded = IREmit._LoadMem(RegClass::GPR, Size, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
        StoreGPR(IREmit, 1, Loaded);
      });

      CHECK(Res.Count(OP_STOREMEM) == 1);
      CHECK(Res.Count(OP_LOADMEM) == 0);
      CHECK(Res.Count(OP_BFE) == 1);
    }
  }

  SECTION("32-bit zero-extended ALU result forwards directly to 32-bit load without Bfe") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref A = LoadGPR(IREmit, 0);
      Ref B = LoadGPR(IREmit, 1);
      Ref Sum32 = IREmit._Add(OpSize::i32Bit, A, B);
      Ref Off = IREmit._InlineConstant(0x18);
      IREmit._StoreMem(RegClass::GPR, OpSize::i32Bit, Sum32, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Loaded = IREmit._LoadMem(RegClass::GPR, OpSize::i32Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 2, Loaded);
    });

    CHECK(Res.Count(OP_STOREMEM) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_BFE) == 0);
  }

  SECTION("Narrow 8-bit load at non-zero offset inside 64-bit store emits Bfe") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref ByteLoad = IREmit._LoadMem(RegClass::GPR, OpSize::i8Bit, Base, IREmit._InlineConstant(0x23), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, ByteLoad);
    });

    CHECK(Res.Count(OP_STOREMEM) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_BFE) == 1);
  }

  SECTION("InlineConstant zero store forwards as materialized Constant") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Off = IREmit._InlineConstant(0x20);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, IREmit._InlineConstant(0), Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Loaded = IREmit._LoadMem(RegClass::GPR, OpSize::i32Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Loaded);
    });

    CHECK(Res.Count(OP_STOREMEM) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_CONSTANT) == 1);
  }

  SECTION("LoadMemSigned forwards via Sbfe from stored GPR or directly from identical LoadMemSigned") {
    const auto ResStore = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x10);
      IREmit._StoreMem(RegClass::GPR, OpSize::i16Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref SExt = IREmit._LoadMemSigned(OpSize::i64Bit, OpSize::i16Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, SExt);
    });
    CHECK(ResStore.Count(OP_LOADMEMSIGNED) == 0);
    CHECK(ResStore.Count(OP_SBFE) == 1);

    const auto ResRLE = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Off = IREmit._InlineConstant(0x10);
      Ref First = IREmit._LoadMemSigned(OpSize::i64Bit, OpSize::i16Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Second = IREmit._LoadMemSigned(OpSize::i64Bit, OpSize::i16Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, IREmit._Add(OpSize::i64Bit, First, Second));
    });
    CHECK(ResRLE.Count(OP_LOADMEMSIGNED) == 1);
    CHECK(ResRLE.Count(OP_SBFE) == 0);
  }
}

TEST_CASE("LocalMemoryForwarding - FPR upper-lane safety with and without FEAT_AFP") {
  SECTION("128-bit store-to-load forwards directly") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Vec = LoadFPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x20);
      IREmit._StoreMem(RegClass::FPR, OpSize::i128Bit, Vec, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Reload = IREmit._LoadMem(RegClass::FPR, OpSize::i128Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreFPR(IREmit, 1, Reload);
    });

    CHECK(Res.Count(OP_STOREMEM) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_VMOV) == 0);
  }

  SECTION("32-bit FPR store of dirty XMM consumed by full-128-bit StoreRegister is NOT forwarded raw") {
    for (bool AFP : {false, true}) {
      CAPTURE(AFP);
      const auto Res = RunPassSingleBlock(
        [](IREmitter& IREmit) {
          Ref Base = LoadGPR(IREmit, 4);
          Ref DirtyVec = LoadFPR(IREmit, 0);
          Ref Off = IREmit._InlineConstant(0x10);
          IREmit._StoreMem(RegClass::FPR, OpSize::i32Bit, DirtyVec, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
          // LoadMem i32Bit zeroes upper lanes; StoreRegister observes all 128 bits.
          Ref Reload = IREmit._LoadMem(RegClass::FPR, OpSize::i32Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
          StoreFPR(IREmit, 1, Reload);
        },
        /*SupportsSVE256=*/false, AFP);

      // Sub-64-bit VMov is multi-insn so the load stays to guarantee zeroed upper lanes.
      CHECK(Res.Count(OP_LOADMEM) == 1);
    }
  }

  SECTION("32-bit FPR store of dirty XMM consumed ONLY by lane-0 scalar op forwards directly under AFP and non-AFP") {
    for (bool AFP : {false, true}) {
      CAPTURE(AFP);
      const auto Res = RunPassSingleBlock(
        [](IREmitter& IREmit) {
          Ref Base = LoadGPR(IREmit, 4);
          Ref DirtyVec = LoadFPR(IREmit, 0);
          Ref Acc = LoadFPR(IREmit, 1);
          Ref Off = IREmit._InlineConstant(0x10);
          IREmit._StoreMem(RegClass::FPR, OpSize::i32Bit, DirtyVec, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
          Ref Reload = IREmit._LoadMem(RegClass::FPR, OpSize::i32Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
          // Arg 1 of VFAddScalarInsert only reads lane 0 even under FEAT_AFP.
          Ref Sum = IREmit._VFAddScalarInsert(OpSize::i128Bit, OpSize::i32Bit, Acc, Reload, true);
          StoreFPR(IREmit, 1, Sum);
        },
        /*SupportsSVE256=*/false, AFP);

      CHECK(Res.Count(OP_LOADMEM) == 0);
      CHECK(Res.Count(OP_VMOV) == 0);
    }
  }

  SECTION("64-bit FPR store of dirty XMM consumed by full-128-bit StoreRegister forwards via single-insn VMov") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref DirtyVec = LoadFPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x10);
      IREmit._StoreMem(RegClass::FPR, OpSize::i64Bit, DirtyVec, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Reload = IREmit._LoadMem(RegClass::FPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreFPR(IREmit, 1, Reload);
    });

    CHECK(Res.Count(OP_LOADMEM) == 0);
    CHECK(Res.Count(OP_VMOV) == 1);
  }
}

TEST_CASE("LocalMemoryForwarding - StoreMemPair, LoadMemPair, and AllocateGPR cleanup") {
  SECTION("StoreMemPair with negative signed offset forwards both halves of LoadMemPair and removes dead AllocateGPRs") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref V1 = LoadGPR(IREmit, 0);
      Ref V2 = LoadGPR(IREmit, 1);
      const uint32_t NegOff = static_cast<uint32_t>(static_cast<int32_t>(-32));
      IREmit._StoreMemPair(RegClass::GPR, OpSize::i64Bit, V1, V2, Base, NegOff);
      Ref Out1 = IREmit._AllocateGPR(false);
      Ref Out2 = IREmit._AllocateGPR(false);
      IREmit._LoadMemPair(RegClass::GPR, OpSize::i64Bit, Base, NegOff, Out1, Out2);
      StoreGPR(IREmit, 2, Out1);
      StoreGPR(IREmit, 3, Out2);
    });

    CHECK(Res.Count(OP_STOREMEMPAIR) == 1);
    CHECK(Res.Count(OP_LOADMEMPAIR) == 0);
    CHECK(Res.Count(OP_ALLOCATEGPR) == 0);
  }

  SECTION("Surviving LoadMemPair invalidates prior cache and never caches either half") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref V1 = LoadGPR(IREmit, 0);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, V1, Base, IREmit._InlineConstant(0x40), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Out1 = IREmit._AllocateGPR(false);
      Ref Out2 = IREmit._AllocateGPR(false);
      // Misses cache -> must execute ldp and clear cache.
      IREmit._LoadMemPair(RegClass::GPR, OpSize::i64Bit, Base, 0x10, Out1, Out2);
      // Reloading either half of ldp or prior [base+0x40] must NOT be forwarded.
      Ref ReloadHalf = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0x10), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref ReloadPrior = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0x40), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, IREmit._Add(OpSize::i64Bit, Out1, Out2));
      StoreGPR(IREmit, 2, IREmit._Add(OpSize::i64Bit, ReloadHalf, ReloadPrior));
    });

    CHECK(Res.Count(OP_LOADMEMPAIR) == 1);
    CHECK(Res.Count(OP_LOADMEM) == 2);
  }
}

TEST_CASE("LocalMemoryForwarding - TSO ordering, aliasing, and context safety invariants") {
  SECTION("Disjoint adjacent stores on same base survive; overlapping partial store invalidates") {
    const auto ResDisjoint = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref V1 = LoadGPR(IREmit, 0);
      Ref V2 = LoadGPR(IREmit, 1);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, V1, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, V2, Base, IREmit._InlineConstant(0x28), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref L1 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref L2 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0x28), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 2, L1);
      StoreGPR(IREmit, 3, L2);
    });
    CHECK(ResDisjoint.Count(OP_LOADMEM) == 0);

    const auto ResOverlap = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref V1 = LoadGPR(IREmit, 0);
      Ref V2 = LoadGPR(IREmit, 1);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, V1, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      // Partial byte write inside [base+0x20 .. +0x27] must kill the 64-bit entry.
      IREmit._StoreMem(RegClass::GPR, OpSize::i8Bit, V2, Base, IREmit._InlineConstant(0x21), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref L1 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 2, L1);
    });
    CHECK(ResOverlap.Count(OP_LOADMEM) == 1);
  }

  SECTION("Unknown-base aliasing store kills cached entry") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref BaseA = LoadGPR(IREmit, 6);
      Ref BaseB = LoadGPR(IREmit, 7);
      Ref Val = LoadGPR(IREmit, 0);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, BaseA, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, BaseB, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, BaseA, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Reload);
    });
    CHECK(Res.Count(OP_LOADMEM) == 1);
  }

  SECTION("Intervening non-matching load invalidates prior load cache (seqlock / x86-TSO CoRR)") {
    const auto Res = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 7);
      Ref Seq1 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Payload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(8), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Seq2 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 0, IREmit._Xor(OpSize::i64Bit, Seq1, Seq2));
      StoreGPR(IREmit, 1, Payload);
    });
    CHECK(Res.Count(OP_LOADMEM) == 3);
  }

  SECTION("NonTSO StoreMem does not satisfy LoadMemTSO, while StoreMemTSO does") {
    const auto ResBlocked = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 7);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref ReloadTSO = IREmit._LoadMemTSO(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, ReloadTSO);
    });
    CHECK(ResBlocked.Count(OP_LOADMEMTSO) == 1);

    const auto ResAllowed = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 7);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0);
      IREmit._StoreMemTSO(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref ReloadTSO = IREmit._LoadMemTSO(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, ReloadTSO);
    });
    CHECK(ResAllowed.Count(OP_LOADMEMTSO) == 0);
  }

  SECTION("Fence and AtomicFetchAdd invalidate cache") {
    const auto ResFence = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x10);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      IREmit._Fence(FenceType::Load);
      Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Reload);
    });
    CHECK(ResFence.Count(OP_LOADMEM) == 1);

    const auto ResAtomic = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x10);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref AtomicVal = IREmit._AtomicFetchAdd(OpSize::i64Bit, Base, IREmit._Constant(1));
      Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, IREmit._Add(OpSize::i64Bit, AtomicVal, Reload));
    });
    CHECK(ResAtomic.Count(OP_LOADMEM) == 1);
  }

  SECTION("ToContext StoreMem and FormContextAddress are never forwarded") {
    const auto ResToCtx = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref Base = LoadGPR(IREmit, 4);
      Ref Val = LoadGPR(IREmit, 0);
      Ref Off = IREmit._InlineConstant(0x10);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1, /*ToContext=*/true);
      Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Reload);
    });
    CHECK(ResToCtx.Count(OP_LOADMEM) == 1);

    const auto ResFormCtx = RunPassSingleBlock([](IREmitter& IREmit) {
      Ref CtxAddr = IREmit._FormContextAddress(OpSize::i64Bit, LoadGPR(IREmit, 2), 16);
      Ref Val = LoadGPR(IREmit, 0);
      IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val, CtxAddr, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, CtxAddr, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      StoreGPR(IREmit, 1, Reload);
    });
    CHECK(ResFormCtx.Count(OP_LOADMEM) == 1);
  }

  SECTION("Cross-block store never forwards across basic blocks") {
    FEXCore::Utils::PooledAllocatorMalloc Allocator;
    IREmitter IREmit(Allocator, false);
    IREmit.ReownOrClaimBuffer();

    auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 2, 0, 0);
    auto Block0 = IREmit.CreateCodeNode();
    Header.first->Blocks = IREmit.WrapNode(Block0);
    IREmit.SetCurrentCodeBlock(Block0);
    auto Block1 = IREmit.CreateNewCodeBlockAtEnd();

    IREmit.SetCurrentCodeBlock(Block0);
    Ref Base0 = LoadGPR(IREmit, 4);
    Ref Val0 = LoadGPR(IREmit, 0);
    IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, Val0, Base0, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
    IREmit._Jump(Block1);

    IREmit.SetCurrentCodeBlock(Block1);
    Ref Base1 = LoadGPR(IREmit, 4);
    Ref Reload1 = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base1, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
    StoreGPR(IREmit, 1, Reload1);
    IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, IREmit.Invalid(), IREmit.Invalid());

    CreateLocalMemoryForwardingPass(false, false)->Run(&IREmit);
    Validation::CreateIRValidation()->Run(&IREmit);

    size_t Block1Loads = 0;
    auto IR = IREmit.ViewIR();
    for (auto [CodeNode, IROp] : IR.GetCode(Block1)) {
      if (IROp->Op == OP_LOADMEM) {
        ++Block1Loads;
      }
    }
    CHECK(Block1Loads == 1);
  }
}

TEST_CASE("LocalMemoryForwarding - Dynamic register-pressure guard prevents new RA spills") {
  auto BuildHighPressureGPRBlock = [](IREmitter& IREmit) {
    Ref Base = LoadGPR(IREmit, 4);
    // Produce a dynamic GPR value and store it to [Base + 0x0].
    Ref StoredVal = IREmit._Add(OpSize::i64Bit, LoadGPR(IREmit, 0), IREmit._Constant(0x123456789ULL));
    IREmit._StoreMem(RegClass::GPR, OpSize::i64Bit, StoredVal, Base, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);

    // Create 6 simultaneously live dynamic GPRs (saturates ARM64 x64 dynamic pool).
    std::array<Ref, 6> Live {};
    for (size_t i = 0; i < Live.size(); ++i) {
      Live[i] = IREmit._LoadContext(OpSize::i64Bit, RegClass::GPR, static_cast<uint32_t>(0x100 + i * 8));
    }
    Ref Acc = Live[0];
    for (size_t i = 1; i < Live.size(); ++i) {
      Acc = IREmit._Xor(OpSize::i64Bit, Acc, Live[i]);
    }
    StoreGPR(IREmit, 1, Acc);

    // Reload [Base + 0x0] after the high-pressure region: extending StoredVal across it would spill.
    Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i64Bit, Base, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
    StoreGPR(IREmit, 2, Reload);
  };

  const uint32_t BaselineSpills = MeasureSpillsWithoutForwarding(BuildHighPressureGPRBlock, /*DynamicGPRs=*/6, /*DynamicFPRs=*/14);
  const auto Res = RunPassSingleBlock(BuildHighPressureGPRBlock, false, false, /*RunRA=*/true, /*DynamicGPRs=*/6, /*DynamicFPRs=*/14);

  CHECK(Res.Count(OP_LOADMEM) == 1);
  CHECK(Res.SpillSlots == BaselineSpills);
  CHECK(Res.SpillSlots == 0);
}

TEST_CASE("LocalMemoryForwarding - Updates DFE partial-register candidate flags when emitting Bfe/Sbfe") {
  auto RunWithDFEAndPartialReg = [](auto&& Build, bool& OutHasHeaderCand, uint8_t& OutBlockFlags) {
    FEXCore::Utils::PooledAllocatorMalloc Allocator;
    IREmitter IREmit(Allocator, false);
    IREmit.ReownOrClaimBuffer();

    auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 1, 0, 0);
    auto Block = IREmit.CreateCodeNode();
    IREmit.SetCurrentCodeBlock(Block);
    Header.first->Blocks = IREmit.WrapNode(Block);

    Build(IREmit);
    IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, IREmit.Invalid(), IREmit.Invalid());

    CreateDeadFlagCalculationEliminination(/*APFLG=*/false)->Run(&IREmit);
    REQUIRE_FALSE(IREmit.ViewIR().GetHeader()->HasPartialRegCandidate);
    REQUIRE(IREmit.ViewIR().GetOp<IROp_CodeBlock>(Block)->PartialRegFlags == 0x80U);

    CreateLocalMemoryForwardingPass(false, false)->Run(&IREmit);
    OutHasHeaderCand = IREmit.ViewIR().GetHeader()->HasPartialRegCandidate;
    OutBlockFlags = IREmit.ViewIR().GetOp<IROp_CodeBlock>(Block)->PartialRegFlags;

    CreatePartialRegisterBfiEliminationPass()->Run(&IREmit);
    Validation::CreateIRValidation()->Run(&IREmit);

    fextl::vector<IROps> Ops;
    auto IR = IREmit.ViewIR();
    for (auto [CodeNode, IROp] : IR.GetCode(Block)) {
      Ops.push_back(IROp->Op);
    }
    return Ops;
  };

  SECTION("Emitted lsb=0 Bfe marks block/header and allows PartialRegisterBfiElimination to fold it") {
    bool HasHeaderCand = false;
    uint8_t BlockFlags = 0;
    const auto Ops = RunWithDFEAndPartialReg(
      [](IREmitter& IREmit) {
        Ref Base = LoadGPR(IREmit, 4);
        Ref Val = LoadGPR(IREmit, 0);
        Ref Off = IREmit._InlineConstant(-16);
        IREmit._StoreMem(RegClass::GPR, OpSize::i32Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
        Ref Reload = IREmit._LoadMem(RegClass::GPR, OpSize::i32Bit, Base, IREmit._InlineConstant(-16), OpSize::i8Bit, MemOffsetType::SXTX, 1);
        IREmit._StoreMem(RegClass::GPR, OpSize::i32Bit, Reload, Base, IREmit._InlineConstant(-8), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      },
      HasHeaderCand, BlockFlags);

    CHECK(HasHeaderCand);
    CHECK((BlockFlags & 0x01U) != 0U);
    CHECK(std::count(Ops.begin(), Ops.end(), OP_LOADMEM) == 0);
    CHECK(std::count(Ops.begin(), Ops.end(), OP_BFE) == 0);
  }

  SECTION("Emitted lsb=0 Sbfe marks block/header and allows PartialRegisterBfiElimination to fold it") {
    bool HasHeaderCand = false;
    uint8_t BlockFlags = 0;
    const auto Ops = RunWithDFEAndPartialReg(
      [](IREmitter& IREmit) {
        Ref Base = LoadGPR(IREmit, 4);
        Ref Val = LoadGPR(IREmit, 0);
        Ref Off = IREmit._InlineConstant(0x10);
        IREmit._StoreMem(RegClass::GPR, OpSize::i16Bit, Val, Base, Off, OpSize::i8Bit, MemOffsetType::SXTX, 1);
        Ref Reload =
          IREmit._LoadMemSigned(OpSize::i64Bit, OpSize::i16Bit, Base, IREmit._InlineConstant(0x10), OpSize::i8Bit, MemOffsetType::SXTX, 1);
        IREmit._StoreMem(RegClass::GPR, OpSize::i16Bit, Reload, Base, IREmit._InlineConstant(0x20), OpSize::i8Bit, MemOffsetType::SXTX, 1);
      },
      HasHeaderCand, BlockFlags);

    CHECK(HasHeaderCand);
    CHECK((BlockFlags & 0x01U) != 0U);
    CHECK(std::count(Ops.begin(), Ops.end(), OP_LOADMEMSIGNED) == 0);
    CHECK(std::count(Ops.begin(), Ops.end(), OP_SBFE) == 0);
  }

  SECTION("LoadMemPair forwarding emitting lsb=0 Bfe marks block/header") {
    bool HasHeaderCand = false;
    uint8_t BlockFlags = 0;
    const auto Ops = RunWithDFEAndPartialReg(
      [](IREmitter& IREmit) {
        Ref Base = LoadGPR(IREmit, 4);
        Ref Val0 = LoadGPR(IREmit, 0);
        Ref Val1 = LoadGPR(IREmit, 1);
        IREmit._StoreMem(RegClass::GPR, OpSize::i32Bit, Val0, Base, IREmit._InlineConstant(0), OpSize::i8Bit, MemOffsetType::SXTX, 1);
        IREmit._StoreMem(RegClass::GPR, OpSize::i32Bit, Val1, Base, IREmit._InlineConstant(4), OpSize::i8Bit, MemOffsetType::SXTX, 1);
        Ref Out0 = IREmit._AllocateGPR(true);
        Ref Out1 = IREmit._AllocateGPR(true);
        IREmit._LoadMemPair(RegClass::GPR, OpSize::i32Bit, Base, 0, Out0, Out1);
        StoreGPR(IREmit, 2, Out0);
        StoreGPR(IREmit, 3, Out1);
      },
      HasHeaderCand, BlockFlags);

    CHECK(HasHeaderCand);
    CHECK((BlockFlags & 0x01U) != 0U);
    CHECK(std::count(Ops.begin(), Ops.end(), OP_LOADMEMPAIR) == 0);
  }
}
