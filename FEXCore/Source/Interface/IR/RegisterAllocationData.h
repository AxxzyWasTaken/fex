// SPDX-License-Identifier: MIT
#pragma once

#include "IR.h"
#include <cstdint>

namespace FEXCore::IR {

union PhysicalRegister {
  uint8_t Raw;
  struct {
    // 32 maximum physical registers
    uint8_t Reg : 5;
    // 8 Maximum classes
    uint8_t Class : 3;
  };

  bool operator==(const PhysicalRegister& Other) const {
    return Raw == Other.Raw;
  }

  PhysicalRegister(RegClass Class, uint8_t Reg)
    : Reg(Reg)
    , Class(uint8_t(Class)) {}

  PhysicalRegister(OrderedNodeWrapper Arg)
    : Raw(Arg.GetImmediate()) {}

  PhysicalRegister(Ref Node)
    : Raw(Node->Reg) {}

  static PhysicalRegister FromRaw(uint8_t Raw) {
    PhysicalRegister Ret(RegClass::Invalid, 0);
    Ret.Raw = Raw;
    return Ret;
  }

  RegClass AsRegClass() const {
    return RegClass {Class};
  }

  static const PhysicalRegister Invalid() {
    return PhysicalRegister(RegClass::Invalid, 0);
  }

  bool IsInvalid() const {
    static_assert(uint8_t(RegClass::Invalid) == 0);
    return Raw == 0;
  }
};

static_assert(sizeof(PhysicalRegister) == 1);

// Inside a loop, the last dynamic FPRs can be set aside to hold the upper halves of guest YMM registers. IROp_CodeBlock says how
// many are for each block. Accesses use FPRFixed registers directly after the static ones (16 in 64-bit mode, 8 in 32-bit mode):
// GetPinnedFPRBase() is the last dynamic FPR, GetPinnedFPRBase() + 1 the one before it, and so on.
constexpr uint32_t GetPinnedFPRBase(bool Is64BitMode) {
  return Is64BitMode ? 16 : 8;
}
constexpr uint32_t MaxPinnedFPRs = 8;

// The number of dynamic FPRs that every register layout has at least, and how many of them always stay dynamic. The latter has
// to be enough for all operands of any operation.
constexpr uint32_t MinDynamicFPRs = 14;
constexpr uint32_t MinUnpinnedFPRs = 6;
static_assert(MinUnpinnedFPRs + MaxPinnedFPRs <= MinDynamicFPRs);

} // namespace FEXCore::IR
