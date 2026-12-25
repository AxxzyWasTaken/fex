// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <cstdint>
#include <limits>

namespace {
using namespace FEXCore::IR;

void StoreGPR(IREmitter& IREmit, uint8_t Reg, Ref Value, OpSize Size = OpSize::i64Bit) {
  Ref Store = IREmit._StoreRegister(Value, Size);
  Store->Reg = PhysicalRegister(RegClass::GPRFixed, Reg).Raw;
}

Ref LoadGPR(IREmitter& IREmit, uint8_t Reg, OpSize Size = OpSize::i64Bit) {
  return IREmit._LoadRegister(Reg, RegClass::GPR, Size);
}

struct LoopTestResult {
  uint32_t BlocksBefore = 0;
  uint32_t BlocksAfter = 0;
  fextl::vector<IROps> GuardOps;
  fextl::vector<IROps> UnrolledOps;
  fextl::vector<IROps> EpilogueOps;
  bool CondSubHasInlineConst = false;
  bool CondSubHasMaterializedConst = false;

  bool WasUnrolled() const {
    return BlocksAfter == BlocksBefore + 2;
  }

  static size_t Count(const fextl::vector<IROps>& Ops, IROps Op) {
    return static_cast<size_t>(std::count(Ops.begin(), Ops.end(), Op));
  }
};

struct LoopRunOptions {
  bool APFLG = false;
  bool RunRFCE = false;
  uint32_t LoopGuestOffset = 0x10;
  bool KillAllFlagsInExit = false;
  bool KillCFInExit = false;
  bool ExitViaJumpHop = false;
  bool SharedExit = false;
};

void EmitLiveDecFixup(IREmitter& IREmit, uint8_t IVReg = 1, OpSize Size = OpSize::i64Bit) {
  Ref Acc = LoadGPR(IREmit, 0, Size);
  Ref One = IREmit._InlineConstant(1);
  Ref NewAcc = IREmit._AddWithFlags(Size, Acc, One);
  IREmit._StorePF(NewAcc, Size);
  IREmit._StoreAF(NewAcc, Size);
  StoreGPR(IREmit, 0, NewAcc, Size);

  Ref OldNZCV = IREmit._LoadNZCV();
  Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
  Ref IV = LoadGPR(IREmit, IVReg, Size);
  Ref NewIV = IREmit._SubWithFlags(Size, IV, One);
  IREmit._StorePF(NewIV, Size);
  IREmit._StoreAF(NewIV, Size);
  IREmit._RmifNZCV(SavedCF, 0, 0b0010);
  StoreGPR(IREmit, IVReg, NewIV, Size);
}

template<typename BuildBodyFn>
LoopTestResult RunOnLoop(BuildBodyFn&& BuildLoopBody, LoopRunOptions Opts = {}) {
  FEXCore::Utils::PooledAllocatorMalloc Allocator;
  IREmitter IREmit(Allocator, false);
  IREmit.ReownOrClaimBuffer();

  auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 0, 0, 0);
  auto Preheader = IREmit.CreateCodeNode(/*EntryPoint=*/true, 0);
  auto Loop = IREmit.CreateCodeNode(/*EntryPoint=*/false, Opts.LoopGuestOffset);
  auto Exit = IREmit.CreateCodeNode(/*EntryPoint=*/false, 0x80);

  Header.first->Blocks = IREmit.WrapNode(Preheader);
  IREmit.LinkCodeBlocks(Preheader, Loop);
  IREmit.LinkCodeBlocks(Loop, Exit);

  IREmit.SetCurrentCodeBlock(Preheader);
  IREmit.SetWriteCursor(IREmit.ViewIR().GetNode(Preheader.first->Begin));
  if (Opts.SharedExit) {
    Ref IV = LoadGPR(IREmit, 1);
    IREmit._CondJump(IV, IREmit._InlineConstant(0), Loop, Exit, CondClass::NEQ, OpSize::i64Bit);
  } else {
    IREmit._Jump(Loop);
  }

  IREmit.SetCurrentCodeBlock(Loop);
  IREmit.SetWriteCursor(IREmit.ViewIR().GetNode(Loop.first->Begin));
  BuildLoopBody(IREmit, Loop.Node, Exit.Node);

  auto PopulateExit = [&](Ref ExitNode) {
    IREmit.SetCurrentCodeBlock(ExitNode);
    IREmit.SetWriteCursor(IREmit.ViewIR().GetNode(IREmit.ViewIR().GetOp<IROp_CodeBlock>(ExitNode)->Begin));
    if (Opts.KillAllFlagsInExit) {
      Ref A = LoadGPR(IREmit, 0);
      Ref B = LoadGPR(IREmit, 2);
      Ref Sum = IREmit._AddWithFlags(OpSize::i64Bit, A, B);
      IREmit._StorePF(Sum, OpSize::i64Bit);
      IREmit._StoreAF(Sum, OpSize::i64Bit);
      StoreGPR(IREmit, 0, Sum);
    } else if (Opts.KillCFInExit) {
      IREmit._RmifNZCV(IREmit._InlineConstant(0), 0, 0b0010);
    }
    IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0x80), BranchHint::None, IREmit.Invalid(),
                         IREmit.Invalid());
  };

  if (Opts.ExitViaJumpHop) {
    auto Exit2 = IREmit.CreateCodeNode(/*EntryPoint=*/false, 0x90);
    IREmit.LinkCodeBlocks(Exit, Exit2);
    IREmit.SetCurrentCodeBlock(Exit);
    IREmit.SetWriteCursor(IREmit.ViewIR().GetNode(Exit.first->Begin));
    IREmit._Jump(Exit2);
    PopulateExit(Exit2.Node);
  } else {
    PopulateExit(Exit.Node);
  }

  LoopTestResult Res {};
  Res.BlocksBefore = IREmit.ViewIR().GetHeader()->BlockCount;

  CreateLoopUnrollPass(Opts.APFLG)->Run(&IREmit);
  if (Opts.RunRFCE) {
    CreateDeadFlagCalculationEliminination(Opts.APFLG)->Run(&IREmit);
  }

  // Always verify full IR validity (use counts, block-local SSA, valid jump targets).
  Validation::CreateIRValidation()->Run(&IREmit);

  auto IR = IREmit.ViewIR();
  Res.BlocksAfter = IR.GetHeader()->BlockCount;

  fextl::vector<Ref> Blocks;
  for (auto [BlockNode, _] : IR.GetBlocks()) {
    Blocks.push_back(BlockNode);
  }

  auto CollectOps = [&](Ref BlockNode, fextl::vector<IROps>& Out) {
    for (auto [Node, IROp] : IR.GetCode(BlockNode)) {
      Out.push_back(IROp->Op);
      if (IROp->Op == OP_CONDSUBNZCV) {
        const auto* CS = IROp->C<IROp_CondSubNZCV>();
        const auto Src2Op = IR.GetOp<IROp_Header>(CS->Src2)->Op;
        if (Src2Op == OP_INLINECONSTANT) {
          Res.CondSubHasInlineConst = true;
        } else if (Src2Op == OP_CONSTANT) {
          Res.CondSubHasMaterializedConst = true;
        }
      }
    }
  };

  if (Res.WasUnrolled() && Blocks.size() >= 5) {
    // Preheader -> Guard -> Unrolled -> Epilogue -> Exit...
    CollectOps(Blocks[1], Res.GuardOps);
    CollectOps(Blocks[2], Res.UnrolledOps);
    CollectOps(Blocks[3], Res.EpilogueOps);
  } else if (Blocks.size() >= 3) {
    CollectOps(Blocks[1], Res.EpilogueOps);
  }

  return Res;
}
} // namespace

TEST_CASE("LoopUnroll IR - countdown dec rcx; jnz with flag-killing body") {
  const auto Res = RunOnLoop(
    [](IREmitter& IREmit, Ref Loop, Ref Exit) {
      IREmit._GuestOpcode(0x10);
      EmitLiveDecFixup(IREmit);
      IREmit._GuestOpcode(0x17);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    },
    {.RunRFCE = true});

  REQUIRE(Res.WasUnrolled());
  CHECK(LoopTestResult::Count(Res.GuardOps, OP_SUBNZCV) == 1);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_SUBNZCV) == 1);
  // RFCE strips dead flag writes and RmifNZCV in both Iter 1 and Iter 2 of Unrolled.
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_RMIFNZCV) == 0);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_STOREPF) == 0);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_STOREAF) == 0);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_ADDWITHFLAGS) == 0);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_SUBWITHFLAGS) == 0);
}

TEST_CASE("LoopUnroll IR - count-up add/inc rcx; jnz uses AddNZCV and strips flag fixups") {
  SECTION("add rcx, 1; jnz with un-sinkable CarryInvert (shared exit) unrolls 2x") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref Acc = LoadGPR(IREmit, 0);
        StoreGPR(IREmit, 0, IREmit._AddWithFlags(OpSize::i64Bit, Acc, IREmit._InlineConstant(3)));
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._CarryInvert();
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
      },
      {.RunRFCE = true, .SharedExit = true});

    REQUIRE(Res.WasUnrolled());
    CHECK(LoopTestResult::Count(Res.GuardOps, OP_ADDNZCV) == 1);
    CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_ADDNZCV) == 1);
    CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_CARRYINVERT) == 0);
  }

  SECTION("add rcx, 1; jnz with single-predecessor exit (SinkCarryInvert-sinkable) stays compact") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref Acc = LoadGPR(IREmit, 0);
        StoreGPR(IREmit, 0, IREmit._AddWithFlags(OpSize::i64Bit, Acc, IREmit._InlineConstant(3)));
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._CarryInvert();
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
      },
      {.RunRFCE = true, .SharedExit = false});

    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("inc rcx; jnz with live RmifNZCV") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref Acc = LoadGPR(IREmit, 0);
        StoreGPR(IREmit, 0, IREmit._AddWithFlags(OpSize::i64Bit, Acc, IREmit._InlineConstant(3)));
        Ref OldNZCV = IREmit._LoadNZCV();
        Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        IREmit._RmifNZCV(SavedCF, 0, 0b0010);
        StoreGPR(IREmit, 1, NewIV);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
      },
      {.RunRFCE = true});

    REQUIRE(Res.WasUnrolled());
    CHECK(LoopTestResult::Count(Res.GuardOps, OP_ADDNZCV) == 1);
    CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_ADDNZCV) == 1);
    CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_RMIFNZCV) == 0);
  }
}

TEST_CASE("LoopUnroll IR - APFLG mode kills all 6 flags on AddWithFlags") {
  const auto Res = RunOnLoop(
    [](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref Acc = LoadGPR(IREmit, 0);
      StoreGPR(IREmit, 0, IREmit._AddWithFlags(OpSize::i64Bit, Acc, IREmit._InlineConstant(1)));
      Ref OldNZCV = IREmit._LoadNZCV();
      Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
      Ref IV = LoadGPR(IREmit, 1);
      Ref NewIV = IREmit._SubWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
      IREmit._RmifNZCV(SavedCF, 0, 0b0010);
      StoreGPR(IREmit, 1, NewIV);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    },
    {.APFLG = true, .RunRFCE = true});

  REQUIRE(Res.WasUnrolled());
  CHECK(LoopTestResult::Count(Res.GuardOps, OP_SUBNZCV) == 1);
  CHECK(LoopTestResult::Count(Res.UnrolledOps, OP_RMIFNZCV) == 0);
}

TEST_CASE("LoopUnroll IR - relational checks with live flag fixup (ccmp imm, negative const, imm guard)") {
  SECTION("Step=4 -> 2*Step=8 <= 31 uses InlineConstant") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(4));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
        IREmit._APFLGFromCompare(NewIV, Bound, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    REQUIRE(Res.WasUnrolled());
    CHECK(Res.CondSubHasInlineConst);
    CHECK_FALSE(Res.CondSubHasMaterializedConst);
  }

  SECTION("Step=32 -> 2*Step=64 > 31 materializes OP_CONSTANT for ccmp") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(32));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
        IREmit._APFLGFromCompare(NewIV, Bound, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    REQUIRE(Res.WasUnrolled());
    CHECK_FALSE(Res.CondSubHasInlineConst);
    CHECK(Res.CondSubHasMaterializedConst);
  }

  SECTION("Negative signed constant bound uses AddNZCV") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i32Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._AddWithFlags(OpSize::i32Bit, NewIV, IREmit._InlineConstant(10));
        IREmit._APFLGFromCompare(NewIV, IREmit._InlineConstant(10), true);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::SLT, OpSize::i32Bit, true);
      },
      {.APFLG = true});
    REQUIRE(Res.WasUnrolled());
    CHECK(LoopTestResult::Count(Res.GuardOps, OP_ADDNZCV) == 1);
  }

  SECTION("Non-AddSub immediate ConstLimit (0x4000 - 16 = 0x3ff0, CPO2 shape) is rejected even with fixup") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(8));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, IREmit._InlineConstant(0x4000));
        IREmit._APFLGFromCompare(NewIV, IREmit._InlineConstant(0x4000), false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }
}

TEST_CASE("LoopUnroll IR - profitability filters skip already-fused and flag-preserving loops") {
  SECTION("DEC2 shape: dec rcx; jnz with flag-killing ExitBlock is skipped") {
    auto BuildDecLoop = [](IREmitter& IREmit, Ref Loop, Ref Exit) {
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    };

    CHECK_FALSE(RunOnLoop(BuildDecLoop, {.APFLG = false, .KillAllFlagsInExit = true}).WasUnrolled());
    CHECK_FALSE(RunOnLoop(BuildDecLoop, {.APFLG = true, .KillAllFlagsInExit = true}).WasUnrolled());
    CHECK_FALSE(RunOnLoop(BuildDecLoop, {.APFLG = true, .KillAllFlagsInExit = true, .ExitViaJumpHop = true}).WasUnrolled());
    CHECK_FALSE(RunOnLoop(BuildDecLoop, {.APFLG = true, .KillCFInExit = true}).WasUnrolled());
  }

  SECTION("CPO2 / CNP2 / CSM / JB2 / JB_SUM / SUB1_JNZ shapes (no live flag fixups) are skipped") {
    // CPO2 / CSM constant bound cmp+jb
    CHECK_FALSE(RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
                  Ref IV = LoadGPR(IREmit, 1);
                  Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
                  StoreGPR(IREmit, 1, NewIV);
                  IREmit._SubWithFlags(OpSize::i64Bit, NewIV, IREmit._InlineConstant(0x800));
                  IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
                }).WasUnrolled());

    // JB2 / JB_SUM register bound cmp+jb
    CHECK_FALSE(RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
                  Ref IV = LoadGPR(IREmit, 1);
                  Ref Bound = LoadGPR(IREmit, 2);
                  Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(2));
                  StoreGPR(IREmit, 1, NewIV);
                  IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
                  IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
                }).WasUnrolled());

    // sub rcx, 1; jnz (already macro-fused subs+b.ne, no RmifNZCV)
    CHECK_FALSE(RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
                  Ref IV = LoadGPR(IREmit, 1);
                  Ref NewIV = IREmit._SubWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
                  StoreGPR(IREmit, 1, NewIV);
                  IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
                }).WasUnrolled());
  }

  SECTION("LoopInvariantHoist shape: inc rcx (dead RmifNZCV); cmp rcx, rdx; jne is skipped") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref OldNZCV = IREmit._LoadNZCV();
      Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
      Ref IV = LoadGPR(IREmit, 1);
      Ref Bound = LoadGPR(IREmit, 2);
      Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
      IREmit._RmifNZCV(SavedCF, 0, 0b0010);
      StoreGPR(IREmit, 1, NewIV);
      IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("dec rcx; jnz preserving incoming CF (no prior flag kill) is skipped") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      IREmit._GuestOpcode(0x10);
      Ref OldNZCV = IREmit._LoadNZCV();
      Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
      Ref IV = LoadGPR(IREmit, 1);
      Ref NewIV = IREmit._SubWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
      IREmit._RmifNZCV(SavedCF, 0, 0b0010);
      StoreGPR(IREmit, 1, NewIV);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Internal CarryInvert consumed by adc inside loop body is not miscounted as eliminated") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref A = LoadGPR(IREmit, 0);
      Ref B = LoadGPR(IREmit, 2);
      Ref Sum = IREmit._AddWithFlags(OpSize::i64Bit, A, IREmit._InlineConstant(1));
      IREmit._CarryInvert();
      Ref WithCarry = IREmit._AdcWithFlags(OpSize::i64Bit, Sum, B);
      StoreGPR(IREmit, 0, WithCarry);
      Ref IV = LoadGPR(IREmit, 1);
      Ref NewIV = IREmit._SubWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
      StoreGPR(IREmit, 1, NewIV);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }
}

TEST_CASE("LoopUnroll IR - negative safety filters") {
  SECTION("GuestEntryOffset == 0 (internal/entry loop) is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        EmitLiveDecFixup(IREmit);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
      },
      {.LoopGuestOffset = 0});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Step > 1 with NEQ is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref IV = LoadGPR(IREmit, 1);
      Ref Bound = LoadGPR(IREmit, 2);
      Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(2));
      StoreGPR(IREmit, 1, NewIV);
      IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
      IREmit._CarryInvert();
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Modified Bound register is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        StoreGPR(IREmit, 2, IREmit._Sub(OpSize::i64Bit, Bound, IREmit._InlineConstant(1)));
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
        IREmit._APFLGFromCompare(NewIV, Bound, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Atomic op in body is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref Addr = LoadGPR(IREmit, 0);
      IREmit._AtomicFetchAdd(OpSize::i64Bit, IREmit._InlineConstant(1), Addr);
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Fence in body is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      IREmit._Fence(FenceType::LoadStore);
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("ValidateCode (inline SMC check) in body is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      IREmit._ValidateCode(0x10, 4, 0x12345678, IREmit.Invalid());
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("x87 op in body is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref V = IREmit._LoadRegister(0, RegClass::FPR, OpSize::i128Bit);
      IREmit._F80Add(V, V);
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Large body (> 40 effective IR ops) is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref Acc = LoadGPR(IREmit, 0);
      for (int i = 0; i < 42; ++i) {
        Acc = IREmit._Add(OpSize::i64Bit, Acc, IREmit._InlineConstant(1));
      }
      StoreGPR(IREmit, 0, Acc);
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Body with > 16 guest opcodes is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      for (uint64_t i = 0; i < 17; ++i) {
        IREmit._GuestOpcode(0x10 + i * 2);
      }
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Relational branch directly on sub iv, 1 without separate cmp is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      EmitLiveDecFixup(IREmit);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::SGT, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Compare using pre-update IV before IV update is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        IREmit._SubWithFlags(OpSize::i64Bit, IV, Bound);
        IREmit._APFLGFromCompare(IV, Bound, false);
        Ref NewIV = IREmit._Add(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Mismatched IV update width (32-bit) vs compare width (64-bit) is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i32Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
        IREmit._APFLGFromCompare(NewIV, Bound, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Counting away from bound (add + UGT) is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref Bound = LoadGPR(IREmit, 2);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, Bound);
        IREmit._APFLGFromCompare(NewIV, Bound, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::UGT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("IV written twice is rejected") {
    const auto Res = RunOnLoop([](IREmitter& IREmit, Ref Loop, Ref Exit) {
      Ref Acc = LoadGPR(IREmit, 0);
      StoreGPR(IREmit, 0, IREmit._AddWithFlags(OpSize::i64Bit, Acc, IREmit._InlineConstant(1)));
      Ref IV = LoadGPR(IREmit, 1);
      Ref Mid = IREmit._Sub(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
      StoreGPR(IREmit, 1, Mid);
      Ref OldNZCV = IREmit._LoadNZCV();
      Ref SavedCF = IREmit._Bfe(OpSize::i64Bit, 1, 29, OldNZCV);
      Ref NewIV = IREmit._SubWithFlags(OpSize::i64Bit, Mid, IREmit._InlineConstant(1));
      IREmit._RmifNZCV(SavedCF, 0, 0b0010);
      StoreGPR(IREmit, 1, NewIV);
      IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::NEQ, OpSize::i64Bit, true);
    });
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Constant bound too small for 2*Step (unsigned Bound=2, Step=1, ULT) is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i64Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        IREmit._SubWithFlags(OpSize::i64Bit, NewIV, IREmit._InlineConstant(2));
        IREmit._APFLGFromCompare(NewIV, IREmit._InlineConstant(2), false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::ULT, OpSize::i64Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }

  SECTION("Signed constant bound at INT32_MIN underflow is rejected") {
    const auto Res = RunOnLoop(
      [](IREmitter& IREmit, Ref Loop, Ref Exit) {
        Ref IV = LoadGPR(IREmit, 1);
        Ref NewIV = IREmit._AddWithFlags(OpSize::i32Bit, IV, IREmit._InlineConstant(1));
        StoreGPR(IREmit, 1, NewIV);
        Ref MinVal = IREmit._Constant(static_cast<uint32_t>(std::numeric_limits<int32_t>::min()));
        IREmit._SubWithFlags(OpSize::i32Bit, NewIV, MinVal);
        IREmit._APFLGFromCompare(NewIV, MinVal, false);
        IREmit._CondJump(IREmit.Invalid(), IREmit.Invalid(), Loop, Exit, CondClass::SLT, OpSize::i32Bit, true);
      },
      {.APFLG = true});
    CHECK_FALSE(Res.WasUnrolled());
  }
}
