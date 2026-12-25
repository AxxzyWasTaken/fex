// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Context/Context.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/Passes/RegisterAllocationPass.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/IR/IR.h>

#include <cstdint>
#include <vector>

namespace {
using namespace FEXCore::IR;

constexpr uint32_t HighBegin = offsetof(FEXCore::Core::CPUState, avx_high);
constexpr uint32_t HighSize = sizeof(FEXCore::Core::CPUState::avx_high[0]);
constexpr uint32_t HighEnd = HighBegin + sizeof(FEXCore::Core::CPUState::avx_high);

constexpr uint32_t SlotOffset(uint32_t Slot) {
  return HighBegin + Slot * HighSize;
}

constexpr uint32_t TestGPRFixed = 18; // 16 GPRs + PF + AF
constexpr uint32_t TestFPRFixed = 16;

void ConfigureRA(RegisterAllocationPass* Pass, uint32_t NumGPR = 7, uint32_t NumFPR = 14, uint32_t PairRegs = 4) {
  Pass->AddRegisters(RegClass::GPR, NumGPR);
  Pass->AddRegisters(RegClass::GPRFixed, TestGPRFixed);
  Pass->AddRegisters(RegClass::FPR, NumFPR);
  Pass->AddRegisters(RegClass::FPRFixed, TestFPRFixed);
  Pass->SetNumPairRegs(PairRegs);
}

struct EmptyConfigLayer final : public FEXCore::Config::Layer {
  EmptyConfigLayer()
    : FEXCore::Config::Layer(FEXCore::Config::LayerType::LAYER_MAIN) { }
  void Load() override { }
};

struct ConfigScope {
  ConfigScope() {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyConfigLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  }
  ~ConfigScope() {
    FEXCore::Config::Shutdown();
  }
};

struct BlockSummary {
  uint32_t ID {};
  bool EntryPoint {};
  uint8_t NumPinnedFPRs {};
  uint64_t PinnedFPRSlots {};
  uint32_t HighLoads {};
  uint32_t HighStores {};
  uint32_t ZeroConsts {};
  uint32_t ContextClears {};
  std::vector<uint32_t> Succs;
};

struct PassSummary {
  uint32_t SpillSlots {};
  uint32_t SpillOps {};
  uint32_t FillOps {};
  std::vector<BlockSummary> Blocks;

  const BlockSummary* Find(uint32_t ID) const {
    for (const auto& B : Blocks) {
      if (B.ID == ID) {
        return &B;
      }
    }
    return nullptr;
  }
};

bool IsHighContextAccess(uint32_t Offset, uint32_t Size) {
  return Size > 0 && Offset >= HighBegin && Offset + Size <= HighEnd;
}

PassSummary CollectSummary(const IRListView& View) {
  PassSummary S {};
  S.SpillSlots = View.GetHeader()->SpillSlots;

  for (auto [BlockNode, BlockHeader] : View.GetBlocks()) {
    const auto* BlockOp = BlockHeader->C<IROp_CodeBlock>();
    BlockSummary BS {};
    BS.ID = BlockOp->ID;
    BS.EntryPoint = BlockOp->EntryPoint;
    BS.NumPinnedFPRs = BlockOp->NumPinnedFPRs;
    BS.PinnedFPRSlots = BlockOp->PinnedFPRSlots;

    for (auto [CodeNode, IROp] : View.GetCode(BlockNode)) {
      switch (IROp->Op) {
      case OP_LOADCONTEXT: {
        const auto* Op = IROp->C<IROp_LoadContext>();
        if (IsHighContextAccess(Op->Offset, OpSizeToSize(IROp->Size))) {
          ++BS.HighLoads;
        }
        break;
      }
      case OP_STORECONTEXT: {
        const auto* Op = IROp->C<IROp_StoreContext>();
        if (IsHighContextAccess(Op->Offset, OpSizeToSize(IROp->Size))) {
          ++BS.HighStores;
        }
        break;
      }
      case OP_STORECONTEXTPAIR: {
        const auto* Op = IROp->C<IROp_StoreContextPair>();
        if (IsHighContextAccess(Op->Offset, OpSizeToSize(IROp->Size) * 2)) {
          BS.HighStores += 2;
        }
        break;
      }
      case OP_LOADNAMEDVECTORCONSTANT: {
        if (IROp->C<IROp_LoadNamedVectorConstant>()->Constant == NamedVectorConstant::NAMED_VECTOR_ZERO) {
          ++BS.ZeroConsts;
        }
        break;
      }
      case OP_CONTEXTCLEAR: {
        ++BS.ContextClears;
        break;
      }
      case OP_SPILLREGISTER: ++S.SpillOps; break;
      case OP_FILLREGISTER: ++S.FillOps; break;
      case OP_JUMP: {
        const auto* Op = IROp->C<IROp_Jump>();
        BS.Succs.push_back(View.GetOp<IROp_CodeBlock>(Op->Header.Args[0])->ID);
        break;
      }
      case OP_CONDJUMP: {
        const auto* Op = IROp->C<IROp_CondJump>();
        BS.Succs.push_back(View.GetOp<IROp_CodeBlock>(Op->FalseBlock)->ID);
        BS.Succs.push_back(View.GetOp<IROp_CodeBlock>(Op->TrueBlock)->ID);
        break;
      }
      default: break;
      }
    }
    S.Blocks.push_back(std::move(BS));
  }
  return S;
}

void EmitExit(IREmitter& E) {
  E._ExitFunction(OpSize::i64Bit, E._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, E.Invalid(), E.Invalid());
}

void EmitHighRMW(IREmitter& E, uint32_t Slot, uint32_t AddendFPR = 1) {
  Ref Hi = E._LoadContextFPR(OpSize::i128Bit, SlotOffset(Slot));
  Ref Add = E._LoadRegister(AddendFPR, RegClass::FPR, OpSize::i128Bit);
  Ref Res = E._VFAdd(OpSize::i128Bit, OpSize::i32Bit, Hi, Add);
  E._StoreContextFPR(OpSize::i128Bit, Res, SlotOffset(Slot));
}

void EmitHighRMWObserved(IREmitter& E, uint32_t Slot, uint32_t AddendFPR = 1, uint32_t DestFPR = 2) {
  Ref Hi = E._LoadContextFPR(OpSize::i128Bit, SlotOffset(Slot));
  Ref Add = E._LoadRegister(AddendFPR, RegClass::FPR, OpSize::i128Bit);
  Ref Res = E._VFAdd(OpSize::i128Bit, OpSize::i32Bit, Hi, Add);
  Ref St = E._StoreRegister(Res, OpSize::i128Bit);
  St->Reg = PhysicalRegister(RegClass::FPRFixed, DestFPR).Raw;
  E._StoreContextFPR(OpSize::i128Bit, Res, SlotOffset(Slot));
}

void EmitHighRead(IREmitter& E, uint32_t Slot, uint32_t DestFPR = 2) {
  Ref Hi = E._LoadContextFPR(OpSize::i128Bit, SlotOffset(Slot));
  Ref St = E._StoreRegister(Hi, OpSize::i128Bit);
  St->Reg = PhysicalRegister(RegClass::FPRFixed, DestFPR).Raw;
}

template<typename BuildFn>
PassSummary RunAVXHighAndRA(BuildFn&& Build, bool Quick = false) {
  FEXCore::Utils::PooledAllocatorMalloc Alloc;
  IREmitter E(Alloc, false);
  Build(E);

  if (Quick) {
    ConfigScope Cfg;
    FEXCore::HostFeatures Features {};
    Features.ProcessFeatures.Is64BitMode = true;
    Features.ProcessFeatures.SupportsAVX = true;
    Features.ProcessFeatures.SupportsSVE128 = false;
    Features.ProcessFeatures.SupportsSVE256 = false;
    auto CTX = FEXCore::Context::Context::CreateNewContext(Features);
    auto* Impl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
    PassManager PM(Impl);
    auto* RAPass = PM.GetPass<RegisterAllocationPass>("RA");
    REQUIRE(RAPass != nullptr);
    ConfigureRA(RAPass);
    PM.Run(&E, /*Quick=*/true);
  } else {
    auto Promo = CreateAVXHighPromotionPass(/*Is64BitMode=*/true);
    Promo->Run(&E);

    auto RA = CreateRegisterAllocationPass(nullptr);
    ConfigureRA(static_cast<RegisterAllocationPass*>(RA.get()));
    RA->Run(&E);

#if defined(ASSERTIONS_ENABLED) && ASSERTIONS_ENABLED
    auto Validator = Validation::CreateIRValidation();
    Validator->Run(&E);
#endif
  }

  return CollectSummary(E.ViewIR());
}

std::vector<OrderedNode*> CreateBlocks(IREmitter& E, uint32_t Count) {
  E.ReownOrClaimBuffer();
  auto Header = E._IRHeader(E.Invalid(), 0x60000, 0, Count, 0, 0);
  Header.first->HasAVXHigh = true;
  std::vector<OrderedNode*> Blocks;
  Blocks.reserve(Count);
  for (uint32_t i = 0; i < Count; ++i) {
    Blocks.push_back(E.CreateCodeNode(i == 0, i * 32));
  }
  Header.first->Blocks = E.WrapNode(Blocks[0]);
  for (uint32_t i = 0; i + 1 < Count; ++i) {
    E.LinkCodeBlocks(Blocks[i], Blocks[i + 1]);
  }
  return Blocks;
}
} // namespace

TEST_CASE("AVXHighPromotion - acyclic diamond promotes hot avx_high slot with clean entry and exit") {
  // B0 -> {B1, B2} -> B3 -> B4 (ExitFunction). All of B0..B3 RMW slot 0; B4 reads slot 0.
  auto BuildDiamond = [](IREmitter& E) {
    auto B = CreateBlocks(E, 5);
    Ref Cond = nullptr;

    E.SetCurrentCodeBlock(B[0]);
    EmitHighRMW(E, 0);
    Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
    E._CondJump(Cond, E._InlineConstant(0), B[1], B[2], CondClass::NEQ, OpSize::i64Bit);

    E.SetCurrentCodeBlock(B[1]);
    EmitHighRMW(E, 0);
    E._Jump(B[3]);

    E.SetCurrentCodeBlock(B[2]);
    EmitHighRMW(E, 0);
    E._Jump(B[3]);

    E.SetCurrentCodeBlock(B[3]);
    EmitHighRMW(E, 0);
    E._Jump(B[4]);

    E.SetCurrentCodeBlock(B[4]);
    EmitHighRead(E, 0);
    EmitExit(E);
  };

  const auto Res = RunAVXHighAndRA(BuildDiamond);
  CHECK(Res.SpillSlots == 0U);
  CHECK(Res.SpillOps == 0U);

  // B0..B3 must be pinned to slot 0 with zero intra-region avx_high context ops.
  for (uint32_t ID = 0; ID <= 3; ++ID) {
    const auto* B = Res.Find(ID);
    REQUIRE(B != nullptr);
    CHECK(B->NumPinnedFPRs == 1U);
    CHECK(B->PinnedFPRSlots == 1ULL); // slot 0 + 1
    CHECK(B->HighLoads == 0U);
    CHECK(B->HighStores == 0U);
    CHECK(!B->EntryPoint);
  }

  // Exit target B4 remains unpinned.
  const auto* B4 = Res.Find(4);
  REQUIRE(B4 != nullptr);
  CHECK(B4->NumPinnedFPRs == 0U);
  CHECK(B4->PinnedFPRSlots == 0ULL);

  // Verify synthesized Entry (EntryPoint=true, PinnedFPRSlots=0, 1 load) and Exit spill (PinnedFPRSlots=1, 1 store).
  uint32_t EntryBlocks {}, ExitSpillBlocks {};
  for (const auto& B : Res.Blocks) {
    if (B.ID < 5) {
      continue;
    }
    if (B.EntryPoint) {
      ++EntryBlocks;
      CHECK(B.NumPinnedFPRs == 1U);
      CHECK(B.PinnedFPRSlots == 0ULL);
      CHECK(B.HighLoads == 1U);
      CHECK(B.HighStores == 0U);
    } else {
      ++ExitSpillBlocks;
      CHECK(B.NumPinnedFPRs == 1U);
      CHECK(B.PinnedFPRSlots == 1ULL);
      CHECK(B.HighLoads == 0U);
      CHECK(B.HighStores == 1U);
      REQUIRE(B.Succs.size() == 1U);
      CHECK(B.Succs[0] == 4U);
    }
  }
  CHECK(EntryBlocks == 1U);
  CHECK(ExitSpillBlocks == 1U);

  // Quick mode must skip acyclic promotion completely.
  const auto QuickRes = RunAVXHighAndRA(BuildDiamond, /*Quick=*/true);
  for (const auto& B : QuickRes.Blocks) {
    CHECK(B.NumPinnedFPRs == 0U);
    CHECK(B.PinnedFPRSlots == 0ULL);
  }
}

TEST_CASE("AVXHighPromotion - per-target dirty exits avoid spilling unmodified branches") {
  // B0 reads slot 0 -> branches to:
  //   B1 (reads slot 0, jumps to B4 clean exit)
  //   B2 (RMWs slot 0 -> B3 RMWs slot 0 -> jumps to B5 dirty exit)
  // B4 and B5 both read slot 0 and exit.
  const auto Res = RunAVXHighAndRA([](IREmitter& E) {
    auto B = CreateBlocks(E, 6);

    E.SetCurrentCodeBlock(B[0]);
    EmitHighRead(E, 0);
    Ref Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
    E._CondJump(Cond, E._InlineConstant(0), B[1], B[2], CondClass::NEQ, OpSize::i64Bit);

    E.SetCurrentCodeBlock(B[1]);
    EmitHighRead(E, 0);
    E._Jump(B[4]);

    E.SetCurrentCodeBlock(B[2]);
    EmitHighRMW(E, 0);
    E._Jump(B[3]);

    E.SetCurrentCodeBlock(B[3]);
    EmitHighRMW(E, 0);
    E._Jump(B[5]);

    E.SetCurrentCodeBlock(B[4]);
    EmitHighRead(E, 0);
    EmitExit(E);

    E.SetCurrentCodeBlock(B[5]);
    EmitHighRead(E, 0);
    EmitExit(E);
  });

  CHECK(Res.SpillSlots == 0U);
  const auto* B1 = Res.Find(1);
  const auto* B3 = Res.Find(3);
  REQUIRE(B1 != nullptr);
  REQUIRE(B3 != nullptr);
  CHECK(B1->PinnedFPRSlots == 1ULL);
  CHECK(B3->PinnedFPRSlots == 1ULL);

  // B1 never wrote slot 0 on any path reaching B4, so B1 jumps straight to B4 with zero spill block.
  REQUIRE(B1->Succs.size() == 1U);
  CHECK(B1->Succs[0] == 4U);

  // B3 wrote slot 0, so B3 routes through a synthesized spill block to B5.
  REQUIRE(B3->Succs.size() == 1U);
  CHECK(B3->Succs[0] >= 6U);
  const auto* SpillB = Res.Find(B3->Succs[0]);
  REQUIRE(SpillB != nullptr);
  CHECK(SpillB->PinnedFPRSlots == 1ULL);
  CHECK(SpillB->HighStores == 1U);
  REQUIRE(SpillB->Succs.size() == 1U);
  CHECK(SpillB->Succs[0] == 5U);
}

TEST_CASE("AVXHighPromotion - respects vzeroupper boundaries and uses ZeroIn entry initialization") {
  SECTION("Exit into vzeroupper emits zero spill stores") {
    const auto Res = RunAVXHighAndRA([](IREmitter& E) {
      auto B = CreateBlocks(E, 4);

      E.SetCurrentCodeBlock(B[0]);
      EmitHighRMW(E, 0);
      Ref Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      E._CondJump(Cond, E._InlineConstant(0), B[1], B[2], CondClass::NEQ, OpSize::i64Bit);

      E.SetCurrentCodeBlock(B[1]);
      EmitHighRMWObserved(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[2]);
      EmitHighRMWObserved(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[3]);
      E._ContextClear(HighBegin, sizeof(FEXCore::Core::CPUState::avx_high));
      EmitExit(E);
    });

    CHECK(Res.SpillSlots == 0U);
    for (uint32_t ID = 0; ID <= 2; ++ID) {
      const auto* B = Res.Find(ID);
      REQUIRE(B != nullptr);
      CHECK(B->PinnedFPRSlots == 1ULL);
      CHECK(B->HighLoads == 0U);
      CHECK(B->HighStores == 0U);
    }
    const auto* B3 = Res.Find(3);
    REQUIRE(B3 != nullptr);
    CHECK(B3->PinnedFPRSlots == 0ULL);

    // Only one synthesized block (the Entry loader) and zero exit spill blocks.
    uint32_t SynthStores {};
    for (const auto& B : Res.Blocks) {
      if (B.ID >= 4) {
        SynthStores += B.HighStores;
      }
    }
    CHECK(SynthStores == 0U);
  }

  SECTION("Post-vzeroupper acyclic diamond initializes pinned slots with zero instead of context load") {
    const auto Res = RunAVXHighAndRA([](IREmitter& E) {
      auto B = CreateBlocks(E, 5);

      // B0 clears all upper halves (vzeroupper), establishing ZeroIn for B1..B3.
      E.SetCurrentCodeBlock(B[0]);
      E._ContextClear(HighBegin, sizeof(FEXCore::Core::CPUState::avx_high));
      E._Jump(B[1]);

      E.SetCurrentCodeBlock(B[1]);
      EmitHighRMW(E, 0);
      Ref Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      E._CondJump(Cond, E._InlineConstant(0), B[2], B[3], CondClass::NEQ, OpSize::i64Bit);

      E.SetCurrentCodeBlock(B[2]);
      EmitHighRMW(E, 0);
      E._Jump(B[4]);

      E.SetCurrentCodeBlock(B[3]);
      EmitHighRMW(E, 0);
      E._Jump(B[4]);

      E.SetCurrentCodeBlock(B[4]);
      EmitHighRead(E, 0);
      EmitExit(E);
    });

    CHECK(Res.SpillSlots == 0U);
    const auto* B0 = Res.Find(0);
    REQUIRE(B0 != nullptr);
    CHECK(B0->PinnedFPRSlots == 0ULL);

    for (uint32_t ID = 1; ID <= 3; ++ID) {
      const auto* B = Res.Find(ID);
      REQUIRE(B != nullptr);
      CHECK(B->PinnedFPRSlots == 1ULL);
      CHECK(B->HighLoads == 0U);
      CHECK(B->HighStores == 0U);
    }

    // B0 must jump to the synthesized Entry block which emits EmitZero() and ZERO avx_high loads.
    REQUIRE(B0->Succs.size() == 1U);
    const auto* Entry = Res.Find(B0->Succs[0]);
    REQUIRE(Entry != nullptr);
    CHECK(Entry->ID >= 5U);
    CHECK(Entry->PinnedFPRSlots == 0ULL);
    CHECK(Entry->HighLoads == 0U);
    CHECK(Entry->ZeroConsts == 1U);
  }
}

TEST_CASE("AVXHighPromotion - never pins across barriers or unprofitable/high-pressure acyclic regions") {
  SECTION("Syscall barrier splits acyclic blocks so pinned ranges never cross syscall") {
    const auto Res = RunAVXHighAndRA([](IREmitter& E) {
      auto B = CreateBlocks(E, 4);

      E.SetCurrentCodeBlock(B[0]);
      EmitHighRMW(E, 0);
      E._Jump(B[1]);

      E.SetCurrentCodeBlock(B[1]);
      E._Syscall();
      E._Jump(B[2]);

      E.SetCurrentCodeBlock(B[2]);
      EmitHighRMW(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[3]);
      EmitHighRead(E, 0);
      EmitExit(E);
    });

    for (const auto& B : Res.Blocks) {
      CHECK(B.NumPinnedFPRs == 0U);
      CHECK(B.PinnedFPRSlots == 0ULL);
    }
  }

  SECTION("Mutually exclusive single-read branches with zero dynamic path savings are rejected") {
    const auto Res = RunAVXHighAndRA([](IREmitter& E) {
      auto B = CreateBlocks(E, 4);

      E.SetCurrentCodeBlock(B[0]);
      Ref Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      E._CondJump(Cond, E._InlineConstant(0), B[1], B[2], CondClass::NEQ, OpSize::i64Bit);

      E.SetCurrentCodeBlock(B[1]);
      EmitHighRead(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[2]);
      EmitHighRead(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[3]);
      EmitExit(E);
    });

    for (const auto& B : Res.Blocks) {
      CHECK(B.NumPinnedFPRs == 0U);
      CHECK(B.PinnedFPRSlots == 0ULL);
    }
  }

  SECTION("High live dynamic FPR pressure disables acyclic pinning to avoid FPR spills") {
    const auto Res = RunAVXHighAndRA([](IREmitter& E) {
      auto B = CreateBlocks(E, 4);

      E.SetCurrentCodeBlock(B[0]);
      EmitHighRMW(E, 0);
      // 12 live non-avx-high dynamic FPR values simultaneously -> MaxPressure >= 12 -> 12 + 2 >= 14 (budget 0).
      Ref Base = E._LoadRegister(1, RegClass::FPR, OpSize::i128Bit);
      Ref Inc = E._LoadRegister(2, RegClass::FPR, OpSize::i128Bit);
      std::vector<Ref> Live;
      for (uint32_t i = 0; i < 12; ++i) {
        Live.push_back(E._VFAdd(OpSize::i128Bit, OpSize::i32Bit, Base, Inc));
      }
      Ref Acc = Live[0];
      for (uint32_t i = 1; i < Live.size(); ++i) {
        Acc = E._VFAdd(OpSize::i128Bit, OpSize::i32Bit, Acc, Live[i]);
      }
      Ref St = E._StoreRegister(Acc, OpSize::i128Bit);
      St->Reg = PhysicalRegister(RegClass::FPRFixed, 3).Raw;
      Ref Cond = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      E._CondJump(Cond, E._InlineConstant(0), B[1], B[2], CondClass::NEQ, OpSize::i64Bit);

      E.SetCurrentCodeBlock(B[1]);
      EmitHighRMWObserved(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[2]);
      EmitHighRMWObserved(E, 0);
      E._Jump(B[3]);

      E.SetCurrentCodeBlock(B[3]);
      EmitHighRead(E, 0);
      EmitExit(E);
    });

    CHECK(Res.SpillSlots == 0U);
    for (const auto& B : Res.Blocks) {
      CHECK(B.NumPinnedFPRs == 0U);
      CHECK(B.PinnedFPRSlots == 0ULL);
    }
  }
}

TEST_CASE("AVXHighPromotion - convex-hull trimming excludes cold side guard touching only unpinned slot") {
  // B0 (cold guard: reads slot 5 once) -> {B5 (early exit), B1}
  // B1 -> {B2, B3} -> B4 (all RMW slot 0) -> B6 (Exit)
  const auto Res = RunAVXHighAndRA([](IREmitter& E) {
    auto B = CreateBlocks(E, 7);

    E.SetCurrentCodeBlock(B[0]);
    EmitHighRead(E, 5, 4);
    Ref Guard = E._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
    E._CondJump(Guard, E._InlineConstant(0), B[1], B[5], CondClass::NEQ, OpSize::i64Bit);

    E.SetCurrentCodeBlock(B[1]);
    EmitHighRMW(E, 0);
    Ref Cond = E._LoadRegister(1, RegClass::GPR, OpSize::i64Bit);
    E._CondJump(Cond, E._InlineConstant(0), B[2], B[3], CondClass::NEQ, OpSize::i64Bit);

    E.SetCurrentCodeBlock(B[2]);
    EmitHighRMW(E, 0);
    E._Jump(B[4]);

    E.SetCurrentCodeBlock(B[3]);
    EmitHighRMW(E, 0);
    E._Jump(B[4]);

    E.SetCurrentCodeBlock(B[4]);
    EmitHighRMW(E, 0);
    E._Jump(B[6]);

    E.SetCurrentCodeBlock(B[5]);
    EmitExit(E);

    E.SetCurrentCodeBlock(B[6]);
    EmitHighRead(E, 0);
    EmitExit(E);
  });

  CHECK(Res.SpillSlots == 0U);
  // Cold guard B0 must remain unpinned so early exit B5 never pays slot 0's entry load.
  const auto* B0 = Res.Find(0);
  REQUIRE(B0 != nullptr);
  CHECK(B0->NumPinnedFPRs == 0U);
  CHECK(B0->PinnedFPRSlots == 0ULL);

  for (uint32_t ID = 1; ID <= 4; ++ID) {
    const auto* B = Res.Find(ID);
    REQUIRE(B != nullptr);
    CHECK(B->NumPinnedFPRs == 1U);
    CHECK(B->PinnedFPRSlots == 1ULL);
    CHECK(B->HighLoads == 0U);
    CHECK(B->HighStores == 0U);
  }
}
