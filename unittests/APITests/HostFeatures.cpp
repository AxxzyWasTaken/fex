// SPDX-License-Identifier: MIT
#include "Common/HostFeatures.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/fextl/fmt.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>

namespace {
class EmptyLayer final : public FEXCore::Config::Layer {
public:
  EmptyLayer()
    : FEXCore::Config::Layer(FEXCore::Config::LayerType::LAYER_MAIN) { }

  void Load() override { }
};

class TestCPUFeatures final : public FEX::CPUFeatures {
public:
  void Enable(Feature Feat) {
    SetFeature(Feat);
  }
};

struct ConfigScope {
  ConfigScope() {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
  }

  ~ConfigScope() {
    FEXCore::Config::Shutdown();
  }
};

FEXCore::HostFeatures FetchWithOverrides(TestCPUFeatures& CPUFeats, uint64_t HostFeatureOverrides) {
  ConfigScope Scope;
  FEXCore::Config::Set(FEXCore::Config::CONFIG_HOSTFEATURES, fextl::fmt::format("{}", HostFeatureOverrides));

  FEXCore::HostFeatures HostFeatures {};
  FEX::FetchHostFeatures(CPUFeats, HostFeatures, true, 0, 0);
  return HostFeatures;
}
} // namespace

TEST_CASE("HostFeatures - RPRES requires AFP") {
  using HF = FEXCore::Config::HostFeatures;

  TestCPUFeatures WithAFPAndRPRES;
  WithAFPAndRPRES.Enable(FEX::CPUFeatures::Feature::AFP);
  WithAFPAndRPRES.Enable(FEX::CPUFeatures::Feature::RPRES);

  TestCPUFeatures WithRPRESOnly;
  WithRPRESOnly.Enable(FEX::CPUFeatures::Feature::RPRES);

  TestCPUFeatures Empty;

  // Disabling AFP must also disable RPRES even if RPRES is enabled on the host or via HostFeatures.
  {
    const auto Features = FetchWithOverrides(WithAFPAndRPRES, static_cast<uint64_t>(HF::DISABLEAFP) | static_cast<uint64_t>(HF::ENABLERPRES));
    CHECK_FALSE(Features.SupportsAFP);
    CHECK_FALSE(Features.SupportsRPRES);
  }

#if !defined(ARCHITECTURE_x86_64) || defined(VIXL_SIMULATOR)
  // Enabling RPRES without AFP must not leave SupportsRPRES set.
  {
    const auto Features = FetchWithOverrides(Empty, static_cast<uint64_t>(HF::ENABLERPRES));
    CHECK_FALSE(Features.SupportsAFP);
    CHECK_FALSE(Features.SupportsRPRES);
  }
#endif

  // Enabling both AFP and RPRES succeeds.
  {
    const auto Features = FetchWithOverrides(Empty, static_cast<uint64_t>(HF::ENABLEAFP) | static_cast<uint64_t>(HF::ENABLERPRES));
    CHECK(Features.SupportsAFP);
    CHECK(Features.SupportsRPRES);
  }

  // Disabling RPRES while AFP stays enabled is valid.
  {
    const auto Features = FetchWithOverrides(Empty, static_cast<uint64_t>(HF::ENABLEAFP) | static_cast<uint64_t>(HF::DISABLERPRES));
    CHECK(Features.SupportsAFP);
    CHECK_FALSE(Features.SupportsRPRES);
  }

#if !defined(VIXL_SIMULATOR) && !defined(ARCHITECTURE_x86_64)
  // On non-simulator ARM64 hosts, verify raw hardware feature bits and disableafp directly.
  {
    const auto Features = FetchWithOverrides(WithAFPAndRPRES, static_cast<uint64_t>(HF::OFF));
    CHECK(Features.SupportsAFP);
    CHECK(Features.SupportsRPRES);
  }

  {
    const auto Features = FetchWithOverrides(WithAFPAndRPRES, static_cast<uint64_t>(HF::DISABLEAFP));
    CHECK_FALSE(Features.SupportsAFP);
    CHECK_FALSE(Features.SupportsRPRES);
  }

  {
    const auto Features = FetchWithOverrides(WithRPRESOnly, static_cast<uint64_t>(HF::OFF));
    CHECK_FALSE(Features.SupportsAFP);
    CHECK_FALSE(Features.SupportsRPRES);
  }
#endif
}

TEST_CASE("HostFeatures - MUL VL depends on the full vector length") {
  ConfigScope Scope;
  TestCPUFeatures CPUFeats;
  CPUFeats.Enable(FEX::CPUFeatures::Feature::SVE2);

  const auto Fetch = [&](uint32_t Bits) {
    CPUFeats.SVEVL.SetReg(Bits);
    FEXCore::Config::Set(FEXCore::Config::CONFIG_FORCESVEWIDTH, fextl::fmt::format("{}", Bits));
    FEXCore::HostFeatures Features {};
    FEX::FetchHostFeatures(CPUFeats, Features, true, 0, 0);
    return Features;
  };

  const auto Narrow = Fetch(256);
  const auto Wide = Fetch(512);
  CHECK(Narrow.SupportsSVE256());
  CHECK(Wide.SupportsSVE256());
  CHECK(Narrow.SVEVectorLengthInBytes == 32);
  CHECK(Wide.SVEVectorLengthInBytes == 64);
  CHECK(Narrow.HashForCaching().HostFeaturesHash != Wide.HashForCaching().HostFeaturesHash);
  CHECK(Fetch(2048).SVEVectorLengthInBytes == 256);
}

TEST_CASE("HostFeatures - Slow vector pair loads on M1") {
  ConfigScope Scope;
  auto Fetch = [](uint32_t Implementer, uint32_t PartNum) {
    TestCPUFeatures CPUFeats;
    FEXCore::HostFeatures Features {};
    FEX::FetchHostFeatures(CPUFeats, Features, true, 0, (Implementer << 24) | (PartNum << 4));
    return Features;
  };

  constexpr uint32_t Apple = 0x61;
  const auto M1Pro = Fetch(Apple, 0x24);
  CHECK(Fetch(Apple, 0x22).HasSlowVectorPairLoads);
  CHECK(M1Pro.HasSlowVectorPairLoads);
  CHECK(Fetch(Apple, 0x29).HasSlowVectorPairLoads);

  const auto M2 = Fetch(Apple, 0x32);
  CHECK_FALSE(M2.HasSlowVectorPairLoads);
  // The A14 wasn't measured.
  CHECK_FALSE(Fetch(Apple, 0x21).HasSlowVectorPairLoads);
  CHECK_FALSE(Fetch(/*Arm=*/0x41, 0x24).HasSlowVectorPairLoads);

  // Cached code depends on it.
  CHECK(M1Pro.HashForCaching().HostFeaturesHash != M2.HashForCaching().HostFeaturesHash);
}

TEST_CASE("HostFeatures - CPUFeatures ID register bitfield decoding") {
  using F = FEX::CPUFeatures::Feature;

  class RawRegCPUFeatures final : public FEX::CPUFeatures {
  public:
    void Decode() {
      FillFeatureFlags();
    }
  };

  // All-zero ID registers must not enable any decoded feature.
  {
    RawRegCPUFeatures Empty;
    Empty.Decode();
    CHECK_FALSE(Empty.Supports(F::WFxt));
    CHECK_FALSE(Empty.Supports(F::RPRES));
    CHECK_FALSE(Empty.Supports(F::MOPS));
    CHECK_FALSE(Empty.Supports(F::HBC));
    CHECK_FALSE(Empty.Supports(F::CSSC));
    CHECK_FALSE(Empty.Supports(F::ECV));
    CHECK_FALSE(Empty.Supports(F::AFP));
    CHECK_FALSE(Empty.Supports(F::LSE2));
    CHECK_FALSE(Empty.Supports(F::FlagM));
    CHECK_FALSE(Empty.Supports(F::FlagM2));
  }

  // Below-threshold nibble values: WFxt requires 0b0010, ECV requires 0b0010, FlagM2 requires 0b0010.
  {
    RawRegCPUFeatures SubThreshold;
    SubThreshold.ISAR2.SetReg(0b0001ULL << 0);  // WFxt = 1 (needs >= 2)
    SubThreshold.MMFR0.SetReg(0b0001ULL << 60); // ECV = 1 (needs >= 2 for CNTVCTSS_EL0)
    SubThreshold.ISAR0.SetReg(0b0001ULL << 52); // TS = 1 (FlagM only, not FlagM2)
    SubThreshold.Decode();
    CHECK_FALSE(SubThreshold.Supports(F::WFxt));
    CHECK_FALSE(SubThreshold.Supports(F::ECV));
    CHECK(SubThreshold.Supports(F::FlagM));
    CHECK_FALSE(SubThreshold.Supports(F::FlagM2));
  }

  // Exact Apple Silicon / ARMv8.7-v9 feature register nibbles.
  {
    RawRegCPUFeatures Full;
    Full.ISAR0.SetReg((0b0010ULL << 20) | // Atomic = LSE
                      (0b0001ULL << 28) | // RDM
                      (0b0001ULL << 32) | // SHA3
                      (0b0001ULL << 44) | // DP (DotProd)
                      (0b0010ULL << 52)); // TS = FlagM + FlagM2
    Full.ISAR1.SetReg((0b0001ULL << 16) | // FCMA
                      (0b0010ULL << 20) | // LRCPC + LRCPC2
                      (0b0001ULL << 32) | // FRINTTS
                      (0b0001ULL << 44) | // BF16
                      (0b0001ULL << 52)); // I8MM
    Full.ISAR2.SetReg((0b0010ULL << 0) |  // WFxt
                      (0b0001ULL << 4) |  // RPRES
                      (0b0001ULL << 16) | // MOPS
                      (0b0001ULL << 20) | // BC (HBC)
                      (0b0001ULL << 52)); // CSSC
    Full.MMFR0.SetReg(0b0010ULL << 60);   // ECV >= 2
    Full.MMFR1.SetReg(0b0001ULL << 44);   // AFP
    Full.MMFR2.SetReg(0b0001ULL << 32);   // AT (LSE2)
    Full.PFR0.SetReg(0b0001ULL << 32);    // SVE
    Full.ZFR0.SetReg((0b0001ULL << 0) |   // SVEver = SVE2
                     (0b0001ULL << 16));  // BitPerm
    Full.Decode();

    CHECK(Full.Supports(F::LSE));
    CHECK(Full.Supports(F::RDM));
    CHECK(Full.Supports(F::SHA3));
    CHECK(Full.Supports(F::DotProd));
    CHECK(Full.Supports(F::FlagM));
    CHECK(Full.Supports(F::FlagM2));
    CHECK(Full.Supports(F::FCMA));
    CHECK(Full.Supports(F::LRCPC));
    CHECK(Full.Supports(F::LRCPC2));
    CHECK(Full.Supports(F::FRINTTS));
    CHECK(Full.Supports(F::BF16));
    CHECK(Full.Supports(F::I8MM));
    CHECK(Full.Supports(F::WFxt));
    CHECK(Full.Supports(F::RPRES));
    CHECK(Full.Supports(F::MOPS));
    CHECK(Full.Supports(F::HBC));
    CHECK(Full.Supports(F::CSSC));
    CHECK(Full.Supports(F::ECV));
    CHECK(Full.Supports(F::AFP));
    CHECK(Full.Supports(F::LSE2));
    CHECK(Full.Supports(F::SVE));
    CHECK(Full.Supports(F::SVE2));
    CHECK(Full.Supports(F::SVE_BitPerm));
  }

  // SupportsHBC must participate in the cached code hash.
  {
    FEXCore::HostFeatures WithoutHBC {};
    WithoutHBC.SupportsMOPS = true;
    WithoutHBC.SupportsHBC = false;

    FEXCore::HostFeatures WithHBC = WithoutHBC;
    WithHBC.SupportsHBC = true;

    CHECK(WithoutHBC.HashForCaching().HostFeaturesHash != WithHBC.HashForCaching().HostFeaturesHash);
  }
}
