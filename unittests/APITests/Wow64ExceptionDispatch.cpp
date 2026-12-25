// SPDX-License-Identifier: MIT
#include "Windows/Common/Wow64ExceptionDispatch.h"

#include <FEXCore/Utils/FPState.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace {

struct FakeWow64Context {
  std::array<uint8_t, FEX::Windows::Wow64ExcContextSize> Bytes {};
};

FEX::Windows::DirectWow64ExceptionDispatchParams MakeValidDispatchParams() {
  return {
    .FirstChance = true,
    .IsWine = true,
    .BeingDebugged = false,
    .HasNestedExceptionRecord = false,
    .CanonicalDispatcherFrame = true,
    .KiUserExceptionDispatcher32 = 0x7BC4'1234U,
    .SuspendDoorbell = 0,
    .ExceptionFlags = 0,
    .NumberParameters = 2,
    .SegSs = 0x2BU,
    .DefaultSs32 = 0x2BU,
    .GuestEsp = 0x0019'F000U,
    .StackBase = 0x001A'0000U,
    .StackLimit = 0x0019'0000U,
  };
}

} // namespace

TEST_CASE("WineWow64ExcStackLayout matches Wine 32-bit exception frame geometry", "[Wow64]") {
  using Layout = FEX::Windows::WineWow64ExcStackLayout<FakeWow64Context>;

  CHECK(offsetof(Layout, RecPtr) == 0x00U);
  CHECK(offsetof(Layout, ContextPtr) == 0x04U);
  CHECK(offsetof(Layout, Rec) == 0x08U);
  CHECK(offsetof(Layout, Context) == FEX::Windows::Wow64ExcContextOffset);
  CHECK(offsetof(Layout, ContextEx) == FEX::Windows::Wow64ExcContextOffset + FEX::Windows::Wow64ExcContextSize);
  CHECK(sizeof(Layout) == FEX::Windows::Wow64ExcLayoutSize);
  CHECK(FEX::Windows::Wow64ExcExtendedContextLength == 0x2E7U);
  CHECK(FEX::Windows::Wow64ExcFrameReserve == 0x33FU);

  FEX::Windows::WineContextEx32 ContextEx {};
  FEX::Windows::InitWineWow64EmptyXState(ContextEx);
  CHECK(ContextEx.All.Offset == -static_cast<int32_t>(FEX::Windows::Wow64ExcContextSize));
  CHECK(ContextEx.All.Length == FEX::Windows::Wow64ExcContextSize + FEX::Windows::Wow64ExcContextExSize);
  CHECK(ContextEx.Legacy.Offset == -static_cast<int32_t>(FEX::Windows::Wow64ExcContextSize));
  CHECK(ContextEx.Legacy.Length == FEX::Windows::Wow64ExcContextSize);
  CHECK(ContextEx.XState.Offset == 25);
  CHECK(ContextEx.XState.Length == 0U);
}

TEST_CASE("CheckDirectDispatchWow64GuestException enforces all safety guards", "[Wow64]") {
  SECTION("Accepts canonical first-chance Wine exception and aligns TargetEsp") {
    auto Params = MakeValidDispatchParams();
    Params.GuestEsp = 0x0019'F003U;
    const auto Decision = FEX::Windows::CheckDirectDispatchWow64GuestException(Params);
    CHECK(Decision.Allowed);
    CHECK(Decision.TargetEsp == ((0x0019'F003U - FEX::Windows::Wow64ExcFrameReserve) & ~3U));
    CHECK((Decision.TargetEsp & 3U) == 0U);
  }

  SECTION("Rejects second-chance, non-Wine, debugged, nested, or non-canonical frames") {
    {
      auto Params = MakeValidDispatchParams();
      Params.FirstChance = false;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.IsWine = false;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.BeingDebugged = true;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.HasNestedExceptionRecord = true;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.CanonicalDispatcherFrame = false;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
  }

  SECTION("Rejects missing dispatcher, pending suspend doorbell, non-continuable, or excess parameters") {
    {
      auto Params = MakeValidDispatchParams();
      Params.KiUserExceptionDispatcher32 = 0;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.SuspendDoorbell = 1;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.ExceptionFlags = FEX::Windows::Wow64ExceptionNoncontinuableFlag;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.NumberParameters = FEX::Windows::Wow64MaxExceptionParameters + 1U;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.NumberParameters = FEX::Windows::Wow64MaxExceptionParameters;
      CHECK(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
  }

  SECTION("Rejects non-default stack segment or missing default SS") {
    {
      auto Params = MakeValidDispatchParams();
      Params.DefaultSs32 = 0;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.SegSs = 0x33U;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
  }

  SECTION("Enforces stack bounds, wraparound, and exact 8 KiB guard headroom") {
    {
      auto Params = MakeValidDispatchParams();
      Params.StackBase = Params.StackLimit;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.GuestEsp = Params.StackBase + 4U;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.GuestEsp = Params.StackLimit;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      auto Params = MakeValidDispatchParams();
      Params.StackLimit = 0x10U;
      Params.GuestEsp = FEX::Windows::Wow64ExcFrameReserve - 1U;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
    {
      // Exact 8 KiB headroom boundary: TargetEsp - StackLimit == Wow64ExcMinStackHeadroom passes;
      // one 4-byte slot lower fails.
      auto Params = MakeValidDispatchParams();
      Params.StackLimit = 0x0019'0000U;
      Params.GuestEsp = Params.StackLimit + FEX::Windows::Wow64ExcMinStackHeadroom + FEX::Windows::Wow64ExcFrameReserve + 1U;
      const auto PassDecision = FEX::Windows::CheckDirectDispatchWow64GuestException(Params);
      CHECK(PassDecision.Allowed);
      CHECK(PassDecision.TargetEsp - Params.StackLimit == FEX::Windows::Wow64ExcMinStackHeadroom);

      Params.GuestEsp -= 4U;
      CHECK_FALSE(FEX::Windows::CheckDirectDispatchWow64GuestException(Params).Allowed);
    }
  }
}

TEST_CASE("Wow64ThreadContextCache tracks FS GDT invalidation accurately", "[Wow64]") {
  FEX::Windows::Wow64ThreadContextCache Cache {};
  CHECK(Cache.ShouldRebuildFsGdt(0x53U, 0x7FFD'E000ULL));

  Cache.WowTEB = 0x7FFD'E000ULL;
  // Still rebuilds before first RecordFsGdt.
  CHECK(Cache.ShouldRebuildFsGdt(0x53U, 0x7FFD'E000ULL));

  Cache.RecordFsGdt(0x53U);
  CHECK_FALSE(Cache.ShouldRebuildFsGdt(0x53U, 0x7FFD'E000ULL));

  // Selector change or fs_cached drift triggers rebuild.
  CHECK(Cache.ShouldRebuildFsGdt(0x3BU, 0x7FFD'E000ULL));
  CHECK(Cache.ShouldRebuildFsGdt(0x53U, 0x7FFD'F000ULL));
  CHECK(Cache.ShouldRebuildFsGdt(0x53U, 0ULL));

  Cache.RecordFsGdt(0x3BU);
  CHECK_FALSE(Cache.ShouldRebuildFsGdt(0x3BU, 0x7FFD'E000ULL));
}

TEST_CASE("FPState::ConvertFromAbridgedFTW fast path and rotated tags", "[Wow64][FPState]") {
  uint64_t MM[8][2] {};

  SECTION("Empty AbridgedFTW returns 0xFFFF regardless of FSW or register contents") {
    MM[0][0] = 0x8000'0000'0000'0000ULL;
    MM[0][1] = 0x3FFFULL; // +1.0
    CHECK(FEXCore::FPState::ConvertFromAbridgedFTW(0U, MM, 0U) == 0xFFFFU);
    CHECK(FEXCore::FPState::ConvertFromAbridgedFTW(static_cast<uint16_t>(5U << 11), MM, 0U) == 0xFFFFU);
  }

  SECTION("Non-empty AbridgedFTW computes Valid, Zero, Special, and Empty tags with rotated StackTop") {
    // StackTop = 3: physical register i maps to MM[(i - 3) & 7].
    const uint16_t FSW = static_cast<uint16_t>(3U << 11);
    // Phys 3 -> MM[0]: Valid (+1.0: exp=0x3fff, JBit=1)
    MM[0][0] = 0x8000'0000'0000'0000ULL;
    MM[0][1] = 0x3FFFULL;
    // Phys 4 -> MM[1]: Zero (exp=0, mant=0)
    MM[1][0] = 0ULL;
    MM[1][1] = 0ULL;
    // Phys 5 -> MM[2]: Special (Inf: exp=0x7fff)
    MM[2][0] = 0x8000'0000'0000'0000ULL;
    MM[2][1] = 0x7FFFULL;
    // Phys 6 -> MM[3]: Special (pseudo-denormal / subnormal: exp=0, frac!=0)
    MM[3][0] = 1ULL;
    MM[3][1] = 0ULL;
    // Phys 7 -> MM[4]: Special (unnormal: exp!=0, JBit=0)
    MM[4][0] = 0x1234ULL;
    MM[4][1] = 0x4000ULL;

    const uint8_t Abridged = static_cast<uint8_t>((1U << 3) | (1U << 4) | (1U << 5) | (1U << 6) | (1U << 7));
    const uint16_t FTW = FEXCore::FPState::ConvertFromAbridgedFTW(FSW, MM, Abridged);

    auto TagAt = [FTW](uint32_t PhysReg) {
      return static_cast<FEXCore::FPState::X87Tag>((FTW >> (2U * PhysReg)) & 3U);
    };
    CHECK(TagAt(0) == FEXCore::FPState::X87Tag::Empty);
    CHECK(TagAt(1) == FEXCore::FPState::X87Tag::Empty);
    CHECK(TagAt(2) == FEXCore::FPState::X87Tag::Empty);
    CHECK(TagAt(3) == FEXCore::FPState::X87Tag::Valid);
    CHECK(TagAt(4) == FEXCore::FPState::X87Tag::Zero);
    CHECK(TagAt(5) == FEXCore::FPState::X87Tag::Special);
    CHECK(TagAt(6) == FEXCore::FPState::X87Tag::Special);
    CHECK(TagAt(7) == FEXCore::FPState::X87Tag::Special);
    CHECK(FEXCore::FPState::ConvertToAbridgedFTW(FTW) == Abridged);
  }
}
