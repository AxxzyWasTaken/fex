// SPDX-License-Identifier: MIT
#include "Windows/Common/Arm64ECExceptionDispatch.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdint>

namespace {
struct MockContextChunk {
  int32_t Offset;
  uint32_t Length;
};

struct MockContextEx {
  MockContextChunk All;
  MockContextChunk Legacy;
  MockContextChunk XState;
  uint64_t Align;
};

struct alignas(16) MockWineExcStackLayout {
  uint8_t Context[0x390];
  MockContextEx ContextEx;
  uint8_t Rec[0x98];
  uint64_t Align;
  uint64_t Sp;
  uint64_t Pc;
  uint64_t Redzone[2];
};

static_assert(offsetof(MockWineExcStackLayout, ContextEx) == FEX::Windows::ARM64EC::WineExcStackContextExOffset);
static_assert(offsetof(MockWineExcStackLayout, Rec) == FEX::Windows::ARM64EC::WineExcStackRecOffset);
static_assert(offsetof(MockWineExcStackLayout, Sp) == FEX::Windows::ARM64EC::WineExcStackSpOffset);
static_assert(offsetof(MockWineExcStackLayout, Pc) == FEX::Windows::ARM64EC::WineExcStackPcOffset);
static_assert(offsetof(MockWineExcStackLayout, Redzone) == FEX::Windows::ARM64EC::WineExcStackRedzoneOffset);
static_assert(sizeof(MockWineExcStackLayout) == FEX::Windows::ARM64EC::WineExcStackLayoutSize);
} // namespace

TEST_CASE("Arm64ECExceptionDispatch: direct dispatch guards and stack alignment", "[Arm64ECExceptionDispatch]") {
  constexpr uint64_t StackLimit = 0x0000'0000'0010'0000ULL;
  constexpr uint64_t StackBase = 0x0000'0000'0020'0000ULL;

  // Normal first-chance Wine exception with ample committed stack headroom.
  {
    const uint64_t GuestSp = 0x0000'0000'001f'ff08ULL; // intentionally 8-byte aligned (misaligned for 16B)
    const auto Res = FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, GuestSp, StackLimit, StackBase);
    CHECK(Res.Allowed);
    CHECK((Res.TargetSp & 15ULL) == 0);
    CHECK(Res.TargetSp == ((GuestSp & ~15ULL) - FEX::Windows::ARM64EC::WineExcStackLayoutSize));
  }

  // Exact headroom boundary: TargetSp - StackLimit == MinDirectDispatchStackHeadroom -> allowed.
  {
    const uint64_t ExactGuestSp = StackLimit + FEX::Windows::ARM64EC::MinDirectDispatchStackHeadroom + FEX::Windows::ARM64EC::WineExcStackLayoutSize;
    const auto Res = FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, ExactGuestSp, StackLimit, StackBase);
    CHECK(Res.Allowed);
    CHECK(Res.TargetSp == StackLimit + FEX::Windows::ARM64EC::MinDirectDispatchStackHeadroom);
  }

  // 16 bytes below headroom boundary -> rejected (falls back to NtRaiseExceptionNative for guard-page growth).
  {
    const uint64_t LowGuestSp =
      StackLimit + FEX::Windows::ARM64EC::MinDirectDispatchStackHeadroom + FEX::Windows::ARM64EC::WineExcStackLayoutSize - 16;
    const auto Res = FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, LowGuestSp, StackLimit, StackBase);
    CHECK_FALSE(Res.Allowed);
  }

  // Rejects second-chance, non-Wine, missing dispatcher, debugger attached, pending suspend doorbell.
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(false, true, true, false, 0, 0x1fff00, StackLimit, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, false, true, false, 0, 0x1fff00, StackLimit, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, false, false, 0, 0x1fff00, StackLimit, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, true, 0, 0x1fff00, StackLimit, StackBase).Allowed);
  CHECK_FALSE(
    FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0xffff'ffffU, 0x1fff00, StackLimit, StackBase).Allowed);

  // Rejects out-of-range guest stacks, inverted TEB limits, and near-zero/wraparound pointers.
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, StackBase + 16, StackLimit, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, StackLimit - 16, StackLimit, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, 0x100, 0, StackBase).Allowed);
  CHECK_FALSE(FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, 0x1fff00, StackBase, StackLimit).Allowed);
  CHECK_FALSE(
    FEX::Windows::ARM64EC::CheckDirectDispatchGuestException(true, true, true, false, 0, UINT64_MAX - 0x100, UINT64_MAX - 0x500, UINT64_MAX).Allowed);
}

TEST_CASE("Arm64ECExceptionDispatch: Wine CONTEXT_EX empty xstate layout", "[Arm64ECExceptionDispatch]") {
  MockWineExcStackLayout Layout {};
  FEX::Windows::ARM64EC::InitWineEmptyXState(
    Layout.ContextEx, static_cast<uint32_t>(sizeof(Layout.Context)),
    static_cast<int32_t>(offsetof(MockWineExcStackLayout, Redzone) - offsetof(MockWineExcStackLayout, ContextEx)));

  CHECK(Layout.ContextEx.Legacy.Length == 0x390U);
  CHECK(Layout.ContextEx.Legacy.Offset == -0x390);
  CHECK(Layout.ContextEx.XState.Length == 0U);
  CHECK(Layout.ContextEx.XState.Offset == 0xd0);
  CHECK(Layout.ContextEx.All.Length == 0x460U);
  CHECK(Layout.ContextEx.All.Offset == -0x390);
}

TEST_CASE("Arm64ECExceptionDispatch: PendingConsistentExceptionState match and nested-fault disarm", "[Arm64ECExceptionDispatch]") {
  FEX::Windows::ARM64EC::PendingConsistentExceptionState State {};

  // Unarmed consumes false.
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));

  // Exact match consumes true and disarms (second consume must fail).
  State.Arm(0x140001000ULL, 0x1fff00ULL, 0xC000001DU);
  CHECK(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));

  // Intervening nested host fault (different PC) returns false AND unconditionally disarms.
  State.Arm(0x140001000ULL, 0x1fff00ULL, 0xC000001DU);
  CHECK_FALSE(State.ConsumeIfMatch(0x7fff'1234'0000ULL, 0x1ff800ULL, 0xC0000005U));
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));

  // Mismatch on Sp or ExceptionCode also returns false and disarms.
  State.Arm(0x140001000ULL, 0x1fff00ULL, 0xC000001DU);
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff10ULL, 0xC000001DU));
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));

  State.Arm(0x140001000ULL, 0x1fff00ULL, 0xC000001DU);
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC0000005U));
  CHECK_FALSE(State.ConsumeIfMatch(0x140001000ULL, 0x1fff00ULL, 0xC000001DU));
}
