// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/IR/IREmitter.h"
#include "Interface/Core/JIT/LazyAFPAnalysis.h"

#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/vector.h>

#include <cstdint>

using namespace FEXCore::IR;
using FEXCore::CPU::AnalyzeLazyAFP;
using FEXCore::CPU::LazyAFPAnalysis;

namespace {
struct BlockSpec {
  bool EntryPoint;
  const char* Ops; ///< f: floating point, d: disables AFP, i: other work
  int Taken;       ///< Target of a conditional jump, or -1
  int Next;        ///< Where it continues, or -1 to leave the multiblock
};

fextl::vector<uint8_t> Analyze(const fextl::vector<BlockSpec>& Specs, uint32_t NotAssumable = ~0U) {
  FEXCore::Utils::PooledAllocatorMalloc Alloc;
  IREmitter Emit(Alloc, false);
  Emit.ReownOrClaimBuffer();
  auto Header = Emit._IRHeader(Emit.Invalid(), 0x10000, 0, 0, 0, 0);
  fextl::vector<Ref> Blocks;
  for (const auto& Spec : Specs) {
    auto Block = Emit.CreateCodeNode(Spec.EntryPoint);
    if (!Blocks.empty()) {
      Emit.LinkCodeBlocks(Blocks.back(), Block);
    }
    Blocks.push_back(Block);
  }
  Header.first->Blocks = Emit.WrapNode(Blocks[0]);

  for (size_t i = 0; i < Specs.size(); ++i) {
    Emit.SetCurrentCodeBlock(Blocks[i]);
    for (const char* Op = Specs[i].Ops; *Op; ++Op) {
      if (*Op == 'f') {
        Ref Value = Emit._LoadRegister(0, RegClass::FPR, OpSize::i128Bit);
        Emit._VFAdd(OpSize::i128Bit, OpSize::i32Bit, Value, Value);
      } else if (*Op == 'd') {
        Emit._ProcessorID();
      } else {
        Emit._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      }
    }
    if (Specs[i].Taken >= 0) {
      Ref Value = Emit._LoadRegister(0, RegClass::GPR, OpSize::i64Bit);
      Emit._CondJump(Value, Emit._InlineConstant(0), Blocks[Specs[i].Taken], Blocks[Specs[i].Next], CondClass::NEQ, OpSize::i64Bit);
    } else if (Specs[i].Next >= 0) {
      Emit._Jump(Blocks[Specs[i].Next]);
    } else {
      Emit._ExitFunction(OpSize::i64Bit, Emit._InlineEntrypointOffset(OpSize::i64Bit, 0), BranchHint::None, Emit.Invalid(), Emit.Invalid());
    }
  }

  LazyAFPAnalysis Out;
  AnalyzeLazyAFP(Emit.ViewIR(), [&](uint32_t ID) { return ID != NotAssumable; }, Out);
  return Out.EnsuredAtEntry;
}
using Result = fextl::vector<uint8_t>;
} // namespace

TEST_CASE("LazyAFP - the check moves out of a loop") {
  CHECK(Analyze({{true, "i", -1, 1}, {false, "f", 1, 2}, {false, "i", -1, -1}}) == Result {0, 1, 1});
  // Behind a jump around the loop.
  CHECK(Analyze({{true, "i", 2, 1}, {false, "if", 1, 2}, {false, "i", -1, -1}}) == Result {0, 1, 0});
  // Two loops in each other, and a block without floating point at the end of the outer loop.
  CHECK(Analyze({{true, "i", -1, 1}, {false, "i", -1, 2}, {false, "f", 2, 3}, {false, "i", 1, 4}, {false, "", -1, -1}}) ==
        Result {0, 1, 1, 1, 1});
}

TEST_CASE("LazyAFP - no path gets another check") {
  // Floating point on only one of the paths through the loop.
  CHECK(Analyze({{true, "i", -1, 1}, {false, "i", 3, 2}, {false, "f", -1, 3}, {false, "i", 1, 4}, {false, "", -1, -1}}) ==
        Result {0, 0, 1, 0, 0});
  // The taken path leads to the loop, and the other one doesn't need it.
  CHECK(Analyze({{true, "i", 1, 2}, {false, "f", 1, 2}, {false, "i", -1, -1}}) == Result {0, 0, 0});
}

TEST_CASE("LazyAFP - blocks that can start with AFP disabled") {
  // The loop ends with a call out of the JIT, and leaving the loop doesn't need AFP.
  CHECK(Analyze({{true, "i", -1, 1}, {false, "fd", 1, 2}, {false, "i", -1, -1}}) == Result {0, 0, 0});
  // A call before the first use.
  CHECK(Analyze({{true, "f", -1, 1}, {false, "df", 1, 2}, {false, "i", -1, -1}}) == Result {0, 1, 1});
  // The loop is entered from outside, for example as the return target of a call.
  CHECK(Analyze({{true, "f", -1, 1}, {true, "f", 1, 2}, {false, "f", -1, -1}}) == Result {0, 0, 1});
  // The caller rules a block out.
  CHECK(Analyze({{true, "f", -1, 1}, {false, "f", 1, 2}, {false, "f", -1, -1}}, 1) == Result {0, 0, 1});
}
