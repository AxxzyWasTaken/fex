// SPDX-License-Identifier: MIT
#include "Common/HostFeatures.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstring>
#include <optional>

namespace {
class EmptyLayer final : public FEXCore::Config::Layer {
public:
  EmptyLayer()
    : FEXCore::Config::Layer(FEXCore::Config::LayerType::LAYER_MAIN) {}
  void Load() override {}
};

class DummySignalDelegator final : public FEXCore::SignalDelegator {};

class DummySyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}
  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, false};
  }
};

struct TestContext {
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  DummySignalDelegator SignalDelegation;
  DummySyscallHandler SyscallHandler;
  FEXCore::Core::InternalThreadState* Thread {};

  explicit TestContext(bool EnableAPFLG) {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");

    auto Features = FEX::FetchHostFeatures(true);
    Features.SupportsAPFLG = EnableAPFLG;
    CTX = FEXCore::Context::Context::CreateNewContext(Features);
    CTX->SetSignalDelegator(&SignalDelegation);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
    Thread = CTX->CreateThread();
  }

  ~TestContext() {
    CTX->DestroyThread(Thread);
    CTX.reset();
    FEXCore::Config::Shutdown();
  }
};
} // namespace

TEST_CASE("ReconstructCompactedEFLAGS does not leak RFLAG_NZCV_LOC or upper flag byte bits") {
  for (bool EnableAPFLG : {false, true}) {
    DYNAMIC_SECTION("SupportsAPFLG=" << EnableAPFLG) {
      TestContext Env(EnableAPFLG);
      auto* Frame = Env.Thread->CurrentFrame;

      // Populate valid x86 flags including CF, PF, AF, ZF, SF, DF, OF, and ID.
      constexpr uint32_t InputEFLAGS =
        (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_RESERVED_LOC) |
        (1U << FEXCore::X86State::RFLAG_PF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_AF_RAW_LOC) |
        (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) |
        (1U << FEXCore::X86State::RFLAG_IF_LOC) | (1U << FEXCore::X86State::RFLAG_DF_RAW_LOC) |
        (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_ID_LOC);

      Env.CTX->SetFlagsFromCompactedEFLAGS(Env.Thread, InputEFLAGS);

      // Verify Packed_NZCV in flags[24..27] is non-zero (especially byte 27 with N/Z/V/APFLG bits).
      uint32_t PackedNZCV {};
      memcpy(&PackedNZCV, &Frame->State.flags[FEXCore::X86State::RFLAG_NZCV_LOC], sizeof(PackedNZCV));
      REQUIRE(PackedNZCV != 0);

      // Set garbage upper bits in a 1-bit flag slot to verify & 1U masking prevents bit bleed.
      Frame->State.flags[FEXCore::X86State::RFLAG_ID_LOC] = 0xFF;

      const uint32_t Reconstructed = Env.CTX->ReconstructCompactedEFLAGS(Env.Thread, false, nullptr, 0);
      CHECK((Reconstructed & 0xFFC00000U) == 0);
      CHECK(Reconstructed == InputEFLAGS);
    }
  }
}

TEST_CASE("SetFlagsFromCompactedEFLAGS stops at RFLAG_ID_LOC and ignores bits 22..31") {
  for (bool EnableAPFLG : {false, true}) {
    DYNAMIC_SECTION("SupportsAPFLG=" << EnableAPFLG) {
      TestContext Env(EnableAPFLG);
      auto* Frame = Env.Thread->CurrentFrame;

      // Clear reserved slots 22..23 and 28..31 before setting EFLAGS with all high bits set.
      Frame->State.flags[22] = 0;
      Frame->State.flags[23] = 0;
      for (size_t i = 28; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
        Frame->State.flags[i] = 0;
      }

      Env.CTX->SetFlagsFromCompactedEFLAGS(Env.Thread, 0xFFFF'FFFFU);

      CHECK(Frame->State.flags[22] == 0);
      CHECK(Frame->State.flags[23] == 0);
      for (size_t i = 28; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
        CHECK(Frame->State.flags[i] == 0);
      }

      const uint32_t Reconstructed = Env.CTX->ReconstructCompactedEFLAGS(Env.Thread, false, nullptr, 0);
      CHECK((Reconstructed & 0xFFC00000U) == 0);
      CHECK((Reconstructed & (1U << FEXCore::X86State::RFLAG_ID_LOC)) != 0);
    }
  }
}
