// SPDX-License-Identifier: MIT
#include "Disassembly.h"
#include "Common/HostFeatures.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/string.h>
#include <FEXCore/fextl/vector.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <optional>
#include <sys/mman.h>

namespace {
class EmptyLayer final : public FEXCore::Config::Layer {
public:
  EmptyLayer()
    : FEXCore::Config::Layer(FEXCore::Config::LayerType::LAYER_MAIN) { }

  void Load() override { }
};

class DummySignalDelegator final : public FEXCore::SignalDelegator { };

class DummySyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override { }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, true};
  }
};

struct JITEnv {
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  DummySignalDelegator SignalDelegation;
  DummySyscallHandler SyscallHandler;
  FEXCore::Core::InternalThreadState* Thread {};
  FEXCore::Core::CPUState::gdt_segment GDT[32] {};
  void* CodeBuf {};
  DisasmCapture Capture;
  static constexpr size_t CodeBufSize = 4096;

  explicit JITEnv(const std::function<void(FEXCore::HostFeatures&)>& ConfigureFeatures) {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISASSEMBLE,
                         fextl::fmt::format("{}", static_cast<uint64_t>(FEXCore::Config::Disassemble::BLOCKS)));
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLE_VIXL_INDIRECT_RUNTIME_CALLS, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_TSOENABLED, "0");

    auto HostFeatures = FEX::FetchHostFeatures(true);
    HostFeatures.IsInstCountCI = true;
    HostFeatures.ProcessFeatures.SupportsAVX = true;
    HostFeatures.ProcessFeatures.SupportsSVE128 = false;
    HostFeatures.ProcessFeatures.SupportsSVE256 = false;
    ConfigureFeatures(HostFeatures);

    CTX = FEXCore::Context::Context::CreateNewContext(HostFeatures);
    CTX->SetSignalDelegator(&SignalDelegation);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
    Thread = CTX->CreateThread();
    REQUIRE(Thread != nullptr);

    auto* Frame = Thread->CurrentFrame;
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &GDT[0];
    Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &GDT[0];
    Frame->State.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
    auto* CSGDT = FEXCore::Core::CPUState::GetSegmentFromIndex(Frame->State, Frame->State.cs_idx);
    FEXCore::Core::CPUState::SetGDTBase(CSGDT, 0);
    FEXCore::Core::CPUState::SetGDTLimit(CSGDT, 0xF'FFFFU);
    CSGDT->L = 1;
    CSGDT->D = 0;
    Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*CSGDT);

    CodeBuf = FEXCore::Allocator::mmap(nullptr, CodeBufSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(CodeBuf != MAP_FAILED);
  }

  ~JITEnv() {
    if (CodeBuf && CodeBuf != MAP_FAILED) {
      FEXCore::Allocator::munmap(CodeBuf, CodeBufSize);
    }
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  fextl::vector<fextl::string> CompileBytes(std::initializer_list<uint8_t> Bytes) {
    REQUIRE(Bytes.size() <= CodeBufSize);
    {
      auto CodeInvalidationlk = FEXCore::GuardSignalDeferringSection(CTX->GetCodeInvalidationMutex(), Thread);
      CTX->InvalidateCodeBuffersCodeRange(reinterpret_cast<uint64_t>(CodeBuf), CodeBufSize);
      CTX->InvalidateThreadCachedCodeRange(Thread, reinterpret_cast<uint64_t>(CodeBuf), CodeBufSize);
    }
    std::memcpy(CodeBuf, Bytes.begin(), Bytes.size());
    Capture.Compile(*CTX, Thread, reinterpret_cast<uint64_t>(CodeBuf));
    return Capture.Lines;
  }
};
} // namespace

TEST_CASE("TPAUSE - clamped WFET and CF reporting codegen") {
  RequireDisassembly();

  // tpause eax; setc al; ret
  const std::initializer_list<uint8_t> TPauseSetC = {
    0x66, 0x0F, 0xAE, 0xF0, // tpause eax
    0x0F, 0x92, 0xC0,       // setc al
    0xC3,                   // ret
  };

  SECTION("With FlagM and ECV") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsWFXT = true;
      HF.SupportsECV = true;
      HF.SupportsFlagM = true;
      HF.SupportsAPFLG = false;
    });
    const auto Lines = Env.CompileBytes(TPauseSetC);
    // Two self-synchronizing counter reads (before WFET and on clamped wake), no ISB needed.
    CHECK(CountContaining(Lines, "mrs x1, S3_3_c14_c0_6") == 2);
    CHECK(CountContaining(Lines, "isb") == 0);
    CHECK(CountContaining(Lines, "subs x2, x0, x1") == 1);
    CHECK(CountContaining(Lines, "b.ls") == 2);
    CHECK(CountContaining(Lines, "cmp x2, x3") == 1);
    CHECK(CountContaining(Lines, "add x0, x1, x3") == 1);
    CHECK(CountContaining(Lines, "clrex") == 2);
    CHECK(CountContaining(Lines, "wfet x0") == 2);
    CHECK(CountContaining(Lines, "cset ") >= 2);
    CHECK(CountContaining(Lines, ", hs") >= 1);
    CHECK(CountContaining(Lines, "rmif ") == 1);
  }

  SECTION("Without FlagM or ECV") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsWFXT = true;
      HF.SupportsECV = false;
      HF.SupportsFlagM = false;
      HF.SupportsAPFLG = false;
    });
    const auto Lines = Env.CompileBytes(TPauseSetC);
    CHECK(CountContaining(Lines, "isb") == 2);
    CHECK(CountContaining(Lines, "mrs x1, S3_3_c14_c0_2") == 2);
    CHECK(CountContaining(Lines, "wfet x0") == 2);
    CHECK(CountContaining(Lines, "rmif ") == 0);
    CHECK(CountContaining(Lines, "#29") >= 1);
  }

  SECTION("With FlagM and APFLG keeps PF zeroed alongside CF") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsWFXT = true;
      HF.SupportsECV = true;
      HF.SupportsFlagM = true;
      HF.SupportsAPFLG = true;
    });
    // tpause eax; setp al; setc cl; ret
    const auto Lines = Env.CompileBytes({
      0x66,
      0x0F,
      0xAE,
      0xF0, // tpause eax
      0x0F,
      0x9A,
      0xC0, // setp al
      0x0F,
      0x92,
      0xC1, // setc cl
      0xC3, // ret
    });
    CHECK(CountContaining(Lines, "wfet x0") == 2);
    // First rmif inserts TimedOut into C and clears N/Z/V; second rmif is StoreAPFLG zeroing APFLG PF/AF.
    CHECK(CountContaining(Lines, "rmif ") == 2);
    CHECK(CountContaining(Lines, "#63, #NZCV") == 1);
    CHECK(CountContaining(Lines, "#28, #NZCV") == 1);
    // PF is statically known 0 via LazyPF after ZeroPF_AF(), so setp al clears low byte of RAX without reading NZCV.
    CHECK(CountContaining(Lines, "bfi x4, xzr, #0, #8") + CountContaining(Lines, "and x4, x4, #0xffffffffffffff00") >= 1);
  }

  SECTION("UMWAIT after CMP clears CFInverted so CF reads as 0") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsWFXT = true;
      HF.SupportsFlagM = true;
      HF.SupportsAPFLG = false;
    });
    // cmp rax, rbx; umwait eax; setc al; ret
    const auto Lines = Env.CompileBytes({
      0x48,
      0x39,
      0xD8, // cmp rax, rbx (leaves CFInverted = true)
      0xF2,
      0x0F,
      0xAE,
      0xF0, // umwait eax
      0x0F,
      0x92,
      0xC0, // setc al
      0xC3, // ret
    });
    // ZeroNZCV() writes NZCV=0 and resets CFInverted=false, so setc must check hs/cs (reading 0), never lo/cc (which would read 1).
    CHECK(CountContaining(Lines, "msr nzcv, x") == 1);
    CHECK(CountContaining(Lines, "cset ") == 1);
    CHECK(CountContaining(Lines, ", hs") + CountContaining(Lines, ", cs") == 1);
    CHECK(CountContaining(Lines, ", lo") + CountContaining(Lines, ", cc") == 0);
  }
}

TEST_CASE("RepMovs - FEAT_HBC gates bc.lt emission under FEAT_MOPS") {
  RequireDisassembly();

  // rep movsb; ret
  const std::initializer_list<uint8_t> RepMovsb = {
    0xF3,
    0xA4, // rep movsb
    0xC3, // ret
  };

  SECTION("MOPS without HBC emits b.lt and never bc.lt") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsMOPS = true;
      HF.SupportsHBC = false;
    });
    const auto Lines = Env.CompileBytes(RepMovsb);
    CHECK(CountContaining(Lines, "cpyfp ") == 2);
    CHECK(CountContaining(Lines, "cpyfm ") == 2);
    CHECK(CountContaining(Lines, "cpyfe ") == 2);
    CHECK(CountContaining(Lines, "b.lt ") == 2);
    CHECK(CountContaining(Lines, "bc.lt ") == 0);
  }

  SECTION("MOPS with HBC emits bc.lt") {
    JITEnv Env([](FEXCore::HostFeatures& HF) {
      HF.SupportsMOPS = true;
      HF.SupportsHBC = true;
    });
    const auto Lines = Env.CompileBytes(RepMovsb);
    CHECK(CountContaining(Lines, "cpyfp ") == 2);
    CHECK(CountContaining(Lines, "cpyfm ") == 2);
    CHECK(CountContaining(Lines, "cpyfe ") == 2);
    CHECK(CountContaining(Lines, "bc.lt ") == 2);
  }
}
