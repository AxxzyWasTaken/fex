// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>

namespace FEXCore::CPU {

// Matches the default IA32_UMWAIT_CONTROL max-time window (100,000 virtual TSC cycles,
// ~65 us on 24 MHz Apple Silicon with TSCScale=6 and 100 us at 1 GHz).
constexpr uint64_t DEFAULT_UMWAIT_MAX_TIME_TSC = 100'000ULL;

constexpr uint64_t GetWFETMaxCounterDelta(uint64_t TSCScale) {
  if (TSCScale >= 64) {
    return 1;
  }
  const uint64_t Scaled = DEFAULT_UMWAIT_MAX_TIME_TSC >> TSCScale;
  return Scaled ? Scaled : 1;
}

struct WFETClampResult {
  bool ShouldWait {};
  bool ClampedToOSDeadline {};
  uint64_t TargetCounter {};
};

constexpr WFETClampResult ComputeWFETClamp(uint64_t Upper, uint64_t Lower, uint64_t TSCScale, uint64_t NowCounter) {
  // Intel SDM TPAUSE: target deadline is unsigned 64-bit EDX:EAX (upper 32 bits of RDX/RAX ignored).
  const uint64_t RawTSC = ((Upper & 0xFFFF'FFFFULL) << 32) | (Lower & 0xFFFF'FFFFULL);
  const uint64_t TargetCounter = TSCScale < 64 ? (RawTSC >> TSCScale) : 0;

  if (TargetCounter <= NowCounter) {
    return {.ShouldWait = false, .ClampedToOSDeadline = false, .TargetCounter = TargetCounter};
  }

  const uint64_t Delta = TargetCounter - NowCounter;
  const uint64_t MaxCntDelta = GetWFETMaxCounterDelta(TSCScale);
  if (Delta > MaxCntDelta) {
    // Since TargetCounter <= UINT64_MAX and Delta > MaxCntDelta, NowCounter + MaxCntDelta < UINT64_MAX.
    return {.ShouldWait = true, .ClampedToOSDeadline = true, .TargetCounter = NowCounter + MaxCntDelta};
  }

  return {.ShouldWait = true, .ClampedToOSDeadline = false, .TargetCounter = TargetCounter};
}

constexpr bool ComputeTPauseCarryFlag(const WFETClampResult& Plan, uint64_t AfterCounter) {
  // Intel SDM TPAUSE: CF = 1 iff waiting on OS deadline and TSC reached or exceeded that deadline.
  return Plan.ClampedToOSDeadline && AfterCounter >= Plan.TargetCounter;
}

} // namespace FEXCore::CPU
