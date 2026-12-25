// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include "Interface/Core/JIT/WFETClamp.h"

#include <cstdint>
#include <limits>

using FEXCore::CPU::ComputeTPauseCarryFlag;
using FEXCore::CPU::ComputeWFETClamp;
using FEXCore::CPU::DEFAULT_UMWAIT_MAX_TIME_TSC;
using FEXCore::CPU::GetWFETMaxCounterDelta;

TEST_CASE("WFETClamp - max counter delta scaling") {
  CHECK(GetWFETMaxCounterDelta(0) == DEFAULT_UMWAIT_MAX_TIME_TSC);
  // 24 MHz Apple Silicon with SmallTSCScale -> TSCScale = 6 (1.536 GHz virtual TSC, ~65.1 us).
  CHECK(GetWFETMaxCounterDelta(6) == (DEFAULT_UMWAIT_MAX_TIME_TSC >> 6));
  CHECK(GetWFETMaxCounterDelta(6) == 1562);
  // Large shifts saturate at 1 counter tick instead of 0.
  CHECK(GetWFETMaxCounterDelta(17) == 1);
  CHECK(GetWFETMaxCounterDelta(63) == 1);
  CHECK(GetWFETMaxCounterDelta(64) == 1);
}

TEST_CASE("WFETClamp - zero and past deadlines skip WFET with CF=0") {
  for (uint64_t Scale : {0ULL, 6ULL}) {
    const uint64_t NowCnt = 10'000'000ULL;

    // RDX:RAX == 0.
    {
      const auto Plan = ComputeWFETClamp(0, 0, Scale, NowCnt);
      CHECK_FALSE(Plan.ShouldWait);
      CHECK_FALSE(Plan.ClampedToOSDeadline);
      CHECK_FALSE(ComputeTPauseCarryFlag(Plan, NowCnt));
    }

    // Exact current RDTSC (already reached).
    {
      const uint64_t CurTSC = NowCnt << Scale;
      const auto Plan = ComputeWFETClamp(CurTSC >> 32, CurTSC & 0xFFFF'FFFFULL, Scale, NowCnt);
      CHECK_FALSE(Plan.ShouldWait);
      CHECK_FALSE(Plan.ClampedToOSDeadline);
      CHECK_FALSE(ComputeTPauseCarryFlag(Plan, NowCnt));
    }

    // Past timestamp.
    {
      const uint64_t PastTSC = (NowCnt - 500) << Scale;
      const auto Plan = ComputeWFETClamp(PastTSC >> 32, PastTSC & 0xFFFF'FFFFULL, Scale, NowCnt);
      CHECK_FALSE(Plan.ShouldWait);
      CHECK_FALSE(Plan.ClampedToOSDeadline);
      CHECK_FALSE(ComputeTPauseCarryFlag(Plan, NowCnt));
    }
  }
}

TEST_CASE("WFETClamp - short deadlines wait unclamped with CF=0") {
  for (uint64_t Scale : {0ULL, 6ULL}) {
    const uint64_t NowCnt = 0x10'0000'0000ULL;
    const uint64_t TargetTSC = (NowCnt << Scale) + 1000ULL;
    const auto Plan = ComputeWFETClamp(TargetTSC >> 32, TargetTSC & 0xFFFF'FFFFULL, Scale, NowCnt);

    CHECK(Plan.ShouldWait);
    CHECK_FALSE(Plan.ClampedToOSDeadline);
    CHECK(Plan.TargetCounter == (TargetTSC >> Scale));
    // Unclamped TPAUSE clears CF even when the instruction deadline is reached.
    CHECK_FALSE(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter));
    CHECK_FALSE(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter + 50));
  }

  // Exact OS limit boundary: Delta == MaxCntDelta is not clamped.
  for (uint64_t Scale : {0ULL, 6ULL}) {
    const uint64_t NowCnt = 500'000ULL;
    const uint64_t MaxDelta = GetWFETMaxCounterDelta(Scale);
    const uint64_t BoundaryTSC = (NowCnt + MaxDelta) << Scale;
    const auto Plan = ComputeWFETClamp(BoundaryTSC >> 32, BoundaryTSC & 0xFFFF'FFFFULL, Scale, NowCnt);
    CHECK(Plan.ShouldWait);
    CHECK_FALSE(Plan.ClampedToOSDeadline);
    CHECK(Plan.TargetCounter == NowCnt + MaxDelta);
    CHECK_FALSE(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter));
  }
}

TEST_CASE("WFETClamp - huge and UINT64_MAX deadlines clamp and report CF on timeout") {
  constexpr uint64_t HugeDeltaTSC = 1'000'000'000'000ULL; // 1e12 TSC ticks

  for (uint64_t Scale : {0ULL, 6ULL}) {
    const uint64_t NowCnt = 0x10'0000'0000ULL;
    const uint64_t MaxDelta = GetWFETMaxCounterDelta(Scale);

    // RDTSC + 1e12.
    {
      const uint64_t TargetTSC = (NowCnt << Scale) + HugeDeltaTSC;
      const auto Plan = ComputeWFETClamp(TargetTSC >> 32, TargetTSC & 0xFFFF'FFFFULL, Scale, NowCnt);
      CHECK(Plan.ShouldWait);
      CHECK(Plan.ClampedToOSDeadline);
      CHECK(Plan.TargetCounter == NowCnt + MaxDelta);
      // Early wakeup -> CF = 0; reaching/exceeding OS deadline -> CF = 1.
      CHECK_FALSE(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter - 1));
      CHECK(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter));
      CHECK(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter + 10));
    }

    // RDX:RAX == UINT64_MAX (also verifies upper 32 bits of RDX/RAX are ignored).
    {
      const auto Plan = ComputeWFETClamp(0xDEAD'BEEF'FFFF'FFFFULL, 0xCAFE'BABE'FFFF'FFFFULL, Scale, NowCnt);
      CHECK(Plan.ShouldWait);
      CHECK(Plan.ClampedToOSDeadline);
      CHECK(Plan.TargetCounter == NowCnt + MaxDelta);
      CHECK_FALSE(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter - 1));
      CHECK(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter));
    }

    // Delta == MaxCntDelta + 1 triggers clamping.
    {
      const uint64_t TargetTSC = (NowCnt + MaxDelta + 1) << Scale;
      const auto Plan = ComputeWFETClamp(TargetTSC >> 32, TargetTSC & 0xFFFF'FFFFULL, Scale, NowCnt);
      CHECK(Plan.ShouldWait);
      CHECK(Plan.ClampedToOSDeadline);
      CHECK(Plan.TargetCounter == NowCnt + MaxDelta);
      CHECK(ComputeTPauseCarryFlag(Plan, Plan.TargetCounter));
    }
  }
}

TEST_CASE("WFETClamp - upper 32 bits of RDX and RAX are ignored and near-max counter does not overflow") {
  // Upper 32 bits garbage must not affect EDX:EAX.
  const auto Plan = ComputeWFETClamp(0x1234'5678'0000'0000ULL, 0x9ABC'DEF0'0000'0000ULL, 0, 100);
  CHECK_FALSE(Plan.ShouldWait);
  CHECK(Plan.TargetCounter == 0);

  // Near UINT64_MAX counter: remaining headroom < MaxCntDelta cannot wrap.
  const uint64_t NearMax = std::numeric_limits<uint64_t>::max() - 10;
  const auto NearPlan = ComputeWFETClamp(0xFFFF'FFFFULL, 0xFFFF'FFFFULL, 0, NearMax);
  CHECK(NearPlan.ShouldWait);
  CHECK_FALSE(NearPlan.ClampedToOSDeadline);
  CHECK(NearPlan.TargetCounter == std::numeric_limits<uint64_t>::max());
}
