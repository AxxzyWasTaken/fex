// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/IR/IR.h>

#include <cstdint>

namespace {
using namespace FEXCore::IR;

// Compute hardware x86/APFLG AF (bit 4 of lhs ^ rhs ^ result) for a 32-bit
// SUB or ADD compare against an immediate or constant operand.
uint32_t ComputeAF32(IROps Op, uint32_t Lhs, uint32_t Rhs) {
  const uint32_t Res = (Op == OP_ADDNZCV) ? (Lhs + Rhs) : (Lhs - Rhs);
  return ((Lhs ^ Rhs ^ Res) >> 4) & 1U;
}

uint32_t ComputeX86AFNarrow(bool IsAdd, uint32_t Lhs, uint32_t Rhs, uint32_t Mask) {
  const uint32_t A = Lhs & Mask;
  const uint32_t B = Rhs & Mask;
  const uint32_t Res = (IsAdd ? (A + B) : (A - B)) & Mask;
  return ((A ^ B ^ Res) >> 4) & 1U;
}

struct CompareResult {
  IROps Op = OP_DUMMY;
  OpSize Size = OpSize::iInvalid;
  bool Src2IsInline = false;
  uint64_t Src2Const = 0;
  bool HasAPFLGFromCompare = false;
};

CompareResult RunAPFLGComparePass(OpSize CmpSize, bool IsAdd, uint64_t ConstVal, uint8_t LiveBitLo, uint8_t LiveBitWidth,
                                  bool InsertDeadBetween = false) {
  FEXCore::Utils::PooledAllocatorMalloc Allocator;
  IREmitter IREmit(Allocator, false);
  IREmit.ReownOrClaimBuffer();

  auto Header = IREmit._IRHeader(IREmit.Invalid(), 0x10000, 0, 1, 0, 0);
  auto Block = IREmit.CreateCodeNode();
  IREmit.SetCurrentCodeBlock(Block);
  Header.first->Blocks = IREmit.WrapNode(Block);

  Ref Src1 = IREmit._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
  Ref Src2 = IREmit._Constant(ConstVal);
  if (IsAdd) {
    IREmit._AddNZCV(CmpSize, Src1, Src2);
  } else {
    IREmit._SubNZCV(CmpSize, Src1, Src2);
  }
  if (InsertDeadBetween) {
    // Pure dead op that DCE removes during backward iteration before reaching
    // the compare, ensuring paired APFLG liveness still transfers cleanly.
    IREmit._Xor(OpSize::i32Bit, Src1, Src1);
  }
  IREmit._APFLGFromCompare(Src1, Src2, IsAdd);

  Ref NZCV = IREmit._LoadNZCV();
  Ref Extracted = IREmit._Bfe(OpSize::i32Bit, LiveBitWidth, LiveBitLo, NZCV);
  Ref Store = IREmit._StoreRegister(Extracted, OpSize::i32Bit);
  Store->Reg = PhysicalRegister(RegClass::GPRFixed, 1).Raw;

  // Kill all flags before exit so only the BFE-extracted APFLG bit(s) are live
  // after the compare + APFLGFromCompare pair.
  IREmit._InvalidateFlags(~0U);
  IREmit._ExitFunction(OpSize::i64Bit, IREmit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, IREmit.Invalid(),
                       IREmit.Invalid());

  auto Pass = CreateDeadFlagCalculationEliminination(/*APFLG=*/true);
  Pass->Run(&IREmit);

  auto IR = IREmit.ViewIR();
  CompareResult Out {};
  for (auto [CodeNode, IROp] : IR.GetCode(Block)) {
    if (IROp->Op == OP_APFLGFROMCOMPARE) {
      Out.HasAPFLGFromCompare = true;
    } else if (IROp->Op == OP_SUBNZCV || IROp->Op == OP_ADDNZCV) {
      Out.Op = IROp->Op;
      Out.Size = IROp->Size;
      const auto* Arg1 = IR.GetOp<IROp_Header>(IROp->Args[1]);
      if (Arg1->Op == OP_INLINECONSTANT) {
        Out.Src2IsInline = true;
        Out.Src2Const = Arg1->C<IROp_InlineConstant>()->Constant;
      } else if (Arg1->Op == OP_CONSTANT) {
        Out.Src2IsInline = false;
        Out.Src2Const = Arg1->C<IROp_Constant>()->Constant;
      }
    }
  }
  return Out;
}
} // namespace

TEST_CASE("RFCE APFLG - narrow 16-bit compare against 0xffffffff with AF live does not fold to CMN #1") {
  const auto Res = RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/false, 0xffffffffULL, /*LiveBitLo=*/27, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_SUBNZCV);
  CHECK_FALSE(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0xffffffffULL);

  // At left operand 0, x86 16-bit cmp(0, 0xffff) sets AF=1 whereas CMN #1 (0 + 1) clears AF=0.
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == ComputeX86AFNarrow(false, 0, 0xffffffffU, 0xffffU));
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == 1U);
}

TEST_CASE("RFCE APFLG - narrow 16-bit compare against 0xfffff001 with AF live does not fold to CMN #0xfff") {
  const auto Res = RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/false, 0xfffff001ULL, /*LiveBitLo=*/27, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_SUBNZCV);
  CHECK_FALSE(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0xfffff001ULL);
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == ComputeX86AFNarrow(false, 0, 0xfffff001U, 0xffffU));
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == 1U);
}

TEST_CASE("RFCE APFLG - narrow 16-bit add against 0xffffffff with AF live does not fold to CMP #1") {
  const auto Res = RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/true, 0xffffffffULL, /*LiveBitLo=*/27, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_ADDNZCV);
  CHECK_FALSE(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0xffffffffULL);

  // At left operand 1, x86 16-bit add(1, 0xffff) sets AF=1 whereas CMP #1 (1 - 1) clears AF=0.
  CHECK(ComputeAF32(Res.Op, 1, static_cast<uint32_t>(Res.Src2Const)) == ComputeX86AFNarrow(true, 1, 0xffffffffU, 0xffffU));
  CHECK(ComputeAF32(Res.Op, 1, static_cast<uint32_t>(Res.Src2Const)) == 1U);
}

TEST_CASE("RFCE APFLG - narrow 16-bit compare against 0xffffffff with PF+AF live and intervening dead op preserves AF") {
  const auto Res =
    RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/false, 0xffffffffULL, /*LiveBitLo=*/26, /*LiveBitWidth=*/2, /*InsertDeadBetween=*/true);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_SUBNZCV);
  CHECK_FALSE(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0xffffffffULL);
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == 1U);
}

TEST_CASE("RFCE APFLG - narrow 16-bit compare against 0xffffffff with only PF live may fold to CMN #1") {
  const auto Res = RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/false, 0xffffffffULL, /*LiveBitLo=*/26, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_ADDNZCV);
  CHECK(Res.Src2IsInline);
  CHECK(Res.Src2Const == 1ULL);
}

TEST_CASE("RFCE APFLG - narrow 16-bit compare against 0xfffffff0 with AF live may fold to CMN #16") {
  const auto Res = RunAPFLGComparePass(OpSize::i16Bit, /*IsAdd=*/false, 0xfffffff0ULL, /*LiveBitLo=*/27, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_ADDNZCV);
  CHECK(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0x10ULL);
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == ComputeX86AFNarrow(false, 0, 0xfffffff0U, 0xffffU));
}

TEST_CASE("RFCE APFLG - narrow 8-bit compare against 0xffffffff with AF live uses masked inline 0xff") {
  const auto Res = RunAPFLGComparePass(OpSize::i8Bit, /*IsAdd=*/false, 0xffffffffULL, /*LiveBitLo=*/27, /*LiveBitWidth=*/1);

  CHECK_FALSE(Res.HasAPFLGFromCompare);
  CHECK(Res.Size == OpSize::i32Bit);
  CHECK(Res.Op == OP_SUBNZCV);
  CHECK(Res.Src2IsInline);
  CHECK(Res.Src2Const == 0xffULL);
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == ComputeX86AFNarrow(false, 0, 0xffffffffU, 0xffU));
  CHECK(ComputeAF32(Res.Op, 0, static_cast<uint32_t>(Res.Src2Const)) == 1U);
}
