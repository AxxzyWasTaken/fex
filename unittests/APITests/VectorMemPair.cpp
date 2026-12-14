// SPDX-License-Identifier: MIT
#include "Common/HostFeatures.h"
#include "Interface/Context/Context.h"
#include "Interface/Core/Dispatcher/Dispatcher.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/JIT/DebugData.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/fextl/vector.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <sys/mman.h>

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
    return {0, UINT64_MAX, true};
  }
};

struct QMemCounts {
  size_t LdpQ {};
  size_t StpQ {};
  size_t SingleLoadQ {};
  size_t SingleStoreQ {};
};

QMemCounts CountQMemInsns(const FEXCore::CPU::CPUBackend::CompiledCode& Code, uint64_t GuestRIP) {
  REQUIRE(Code.BlockBegin != nullptr);
  REQUIRE(Code.EntryPoints.contains(GuestRIP));
  const auto* Header = reinterpret_cast<const FEXCore::CPU::CPUBackend::JITCodeHeader*>(Code.BlockBegin);
  const uint8_t* EntryPtr = Code.EntryPoints.at(GuestRIP);
  const uint8_t* CodeEnd = Code.BlockBegin + Header->OffsetToBlockTail;
  REQUIRE(CodeEnd > EntryPtr);

  const uint32_t* Insns = reinterpret_cast<const uint32_t*>(EntryPtr);
  const size_t Count = static_cast<size_t>(CodeEnd - EntryPtr) / 4;
  QMemCounts Res {};
  for (size_t i = 0; i < Count; ++i) {
    const uint32_t W = Insns[i];
    if ((W & 0xFFC00000U) == 0xAD400000U) {
      ++Res.LdpQ; // ldp qT1, qT2, [Xn, #simm7*16]
    } else if ((W & 0xFFC00000U) == 0xAD000000U) {
      ++Res.StpQ; // stp qT1, qT2, [Xn, #simm7*16]
    } else if ((W & 0xFFE00C00U) == 0x3CC00000U || (W & 0xFFC00000U) == 0x3DC00000U) {
      ++Res.SingleLoadQ; // ldur q / ldr q
    } else if ((W & 0xFFE00C00U) == 0x3C800000U || (W & 0xFFC00000U) == 0x3D800000U) {
      ++Res.SingleStoreQ; // stur q / str q
    }
  }
  return Res;
}

void AppendMovupsMemToXmm(fextl::vector<uint8_t>& Out, uint8_t Xmm, uint8_t BaseReg, int32_t Disp) {
  // BaseReg: 4=rsp, 5=rbp, 7=rdi
  const uint8_t Rex = (Xmm >= 8 ? 0x44 : 0x00) | (BaseReg >= 8 ? 0x41 : 0x00);
  if (Rex) {
    Out.push_back(Rex);
  }
  Out.push_back(0x0F);
  Out.push_back(0x10);
  if (Disp >= -128 && Disp <= 127) {
    Out.push_back(static_cast<uint8_t>(0x40 | ((Xmm & 7) << 3) | (BaseReg & 7)));
    if ((BaseReg & 7) == 4) {
      Out.push_back(0x24); // SIB for rsp/r12 base with no index
    }
    Out.push_back(static_cast<uint8_t>(static_cast<int8_t>(Disp)));
  } else {
    Out.push_back(static_cast<uint8_t>(0x80 | ((Xmm & 7) << 3) | (BaseReg & 7)));
    if ((BaseReg & 7) == 4) {
      Out.push_back(0x24); // SIB for rsp/r12 base with no index
    }
    for (int i = 0; i < 4; ++i) {
      Out.push_back(static_cast<uint8_t>((static_cast<uint32_t>(Disp) >> (i * 8)) & 0xFF));
    }
  }
}

void AppendMovupsXmmToMem(fextl::vector<uint8_t>& Out, uint8_t BaseReg, int32_t Disp, uint8_t Xmm) {
  const uint8_t Rex = (Xmm >= 8 ? 0x44 : 0x00) | (BaseReg >= 8 ? 0x41 : 0x00);
  if (Rex) {
    Out.push_back(Rex);
  }
  Out.push_back(0x0F);
  Out.push_back(0x11);
  if (Disp >= -128 && Disp <= 127) {
    Out.push_back(static_cast<uint8_t>(0x40 | ((Xmm & 7) << 3) | (BaseReg & 7)));
    if ((BaseReg & 7) == 4) {
      Out.push_back(0x24); // SIB for rsp/r12 base with no index
    }
    Out.push_back(static_cast<uint8_t>(static_cast<int8_t>(Disp)));
  } else {
    Out.push_back(static_cast<uint8_t>(0x80 | ((Xmm & 7) << 3) | (BaseReg & 7)));
    if ((BaseReg & 7) == 4) {
      Out.push_back(0x24); // SIB for rsp/r12 base with no index
    }
    for (int i = 0; i < 4; ++i) {
      Out.push_back(static_cast<uint8_t>((static_cast<uint32_t>(Disp) >> (i * 8)) & 0xFF));
    }
  }
}

struct VectorMemPairEnv {
  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  DummySignalDelegator SignalDelegation;
  DummySyscallHandler SyscallHandler;
  FEXCore::Core::InternalThreadState* Thread {};
  FEXCore::Core::CPUState::gdt_segment GDT[32] {};
  uint8_t* Mem {};
  void* OwnedCallRetStack {};
  static constexpr size_t PageSize = 4096;
  static constexpr size_t TotalMemSize = PageSize * 4; // Page0: code, Page1-2: data buffer, Page3: stack
  static constexpr uint64_t SentinelStopRIP = 0x0000'7FFF'DEAD'0000ULL;

  explicit VectorMemPairEnv(bool EnableVectorTSO = false) {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_MULTIBLOCK, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_TSOENABLED, EnableVectorTSO ? "1" : "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_VECTORTSOENABLED, EnableVectorTSO ? "1" : "0");
#ifdef VIXL_SIMULATOR
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLE_VIXL_INDIRECT_RUNTIME_CALLS, "0");
#else
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLE_VIXL_INDIRECT_RUNTIME_CALLS, "1");
#endif

    auto HostFeatures = FEX::FetchHostFeatures(true);
    HostFeatures.IsInstCountCI = false;
    // Target 128-bit ASIMD + AVX128 (matching Apple Silicon M4 Max / ARM64EC without SVE256).
    HostFeatures.ProcessFeatures.SupportsSVE128 = false;
    HostFeatures.ProcessFeatures.SupportsSVE256 = false;
    HostFeatures.ProcessFeatures.SupportsAVX = true;

    CTX = FEXCore::Context::Context::CreateNewContext(HostFeatures);
    CTX->SetSignalDelegator(&SignalDelegation);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
    if (!EnableVectorTSO) {
      CTX->SetHardwareTSOSupport(true);
    }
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
    if (!Thread->CallRetStackBase) {
      OwnedCallRetStack = FEXCore::Allocator::mmap(nullptr, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE, PROT_READ | PROT_WRITE,
                                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      REQUIRE(OwnedCallRetStack != MAP_FAILED);
      Thread->CallRetStackBase = OwnedCallRetStack;
    }
    Frame->State.callret_sp =
      reinterpret_cast<uint64_t>(Thread->CallRetStackBase) + FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE / 2;

    Mem = static_cast<uint8_t*>(
      FEXCore::Allocator::mmap(nullptr, TotalMemSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(Mem != MAP_FAILED);
    std::memset(Mem, 0xCC, PageSize);
    std::memset(Mem + PageSize, 0, PageSize * 3);

    const auto SigCfg = Impl()->Dispatcher->MakeSignalDelegatorConfig();
    Thread->LookupCache->AddBlockMapping(Thread, SentinelStopRIP, {},
                                         reinterpret_cast<void*>(SigCfg.ThreadStopHandlerAddressSpillSRA));
  }

  ~VectorMemPairEnv() {
    if (Mem && Mem != MAP_FAILED) {
      FEXCore::Allocator::munmap(Mem, TotalMemSize);
    }
    if (Thread) {
      CTX->DestroyThread(Thread);
    }
    if (OwnedCallRetStack && OwnedCallRetStack != MAP_FAILED) {
      FEXCore::Allocator::munmap(OwnedCallRetStack, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
    }
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  FEXCore::Context::ContextImpl* Impl() const {
    return static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
  }

  uint64_t CodeRIP() const {
    return reinterpret_cast<uint64_t>(Mem);
  }

  uint8_t* DataMid() const {
    return Mem + PageSize * 2; // +/- 4096 bytes valid around DataMid
  }

  QMemCounts CompileAndCount(const fextl::vector<uint8_t>& Bytes) {
    std::memset(Mem, 0xCC, PageSize);
    std::memcpy(Mem, Bytes.data(), Bytes.size());
    Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, CodeRIP(), 256, false, false);
    auto Res = Impl()->CompileCode(Thread, CodeRIP(), 256);
    return CountQMemInsns(Res.CompiledCode, CodeRIP());
  }

  void RunGuest(const fextl::vector<uint8_t>& Bytes, uint64_t BasePtr) {
    std::memset(Mem, 0xCC, PageSize);
    std::memcpy(Mem, Bytes.data(), Bytes.size());
    auto* Frame = Thread->CurrentFrame;
    *reinterpret_cast<uint64_t*>(BasePtr) = SentinelStopRIP;
    Frame->State.gregs[FEXCore::X86State::REG_RSP] = BasePtr;
    Frame->State.gregs[FEXCore::X86State::REG_RBP] = BasePtr;
    Frame->State.gregs[FEXCore::X86State::REG_RDI] = BasePtr;
    Frame->State.rip = CodeRIP();
    CTX->ExecuteThread(Thread);
  }
};
} // namespace

TEST_CASE("VectorMemPair - Negative-offset 7x xmm epilogue and prologue pair into ldp/stp q") {
  SECTION("7x descending negative-offset epilogue (xmm6..xmm12 from [rsp - 32 .. -128])") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    for (int i = 0; i < 7; ++i) {
      AppendMovupsMemToXmm(Code, static_cast<uint8_t>(6 + i), /*rsp=*/4, -32 - i * 16);
    }
    Code.push_back(0xC3); // ret

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.LdpQ == 3);
    CHECK(Counts.SingleLoadQ == 1);

#ifdef VIXL_SIMULATOR
    uint8_t* Base = Env.DataMid();
    for (int i = 0; i < 7; ++i) {
      const uint64_t Lo = 0x1111'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x1010101ULL;
      const uint64_t Hi = 0x2222'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x2020202ULL;
      std::memcpy(Base - 32 - i * 16, &Lo, 8);
      std::memcpy(Base - 32 - i * 16 + 8, &Hi, 8);
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][0] = 0;
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][1] = 0;
    }

    Env.RunGuest(Code, reinterpret_cast<uint64_t>(Base));

    for (int i = 0; i < 7; ++i) {
      const uint64_t ExpectedLo = 0x1111'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x1010101ULL;
      const uint64_t ExpectedHi = 0x2222'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x2020202ULL;
      CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][0] == ExpectedLo);
      CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][1] == ExpectedHi);
    }
#endif
  }

  SECTION("7x descending negative-offset prologue (xmm6..xmm12 to [rsp - 32 .. -128])") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    for (int i = 0; i < 7; ++i) {
      AppendMovupsXmmToMem(Code, /*rsp=*/4, -32 - i * 16, static_cast<uint8_t>(6 + i));
    }
    Code.push_back(0xC3); // ret

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.StpQ == 3);
    CHECK(Counts.SingleStoreQ == 1);

#ifdef VIXL_SIMULATOR
    uint8_t* Base = Env.DataMid();
    std::memset(Base - 256, 0xA5, 256);
    for (int i = 0; i < 7; ++i) {
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][0] = 0x3333'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x3030303ULL;
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][1] = 0x4444'0000'0000'0000ULL + static_cast<uint64_t>(i) * 0x4040404ULL;
    }

    Env.RunGuest(Code, reinterpret_cast<uint64_t>(Base));

    for (int i = 0; i < 7; ++i) {
      uint64_t GotLo = 0;
      uint64_t GotHi = 0;
      std::memcpy(&GotLo, Base - 32 - i * 16, 8);
      std::memcpy(&GotHi, Base - 32 - i * 16 + 8, 8);
      CHECK(GotLo == Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][0]);
      CHECK(GotHi == Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][1]);
    }
#endif
  }

  SECTION("8x ascending positive-offset stack round-trip halves load/store instruction counts") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    for (int i = 0; i < 8; ++i) {
      AppendMovupsXmmToMem(Code, /*rsp=*/4, 32 + i * 16, static_cast<uint8_t>(6 + i));
    }
    for (int i = 0; i < 8; ++i) {
      AppendMovupsMemToXmm(Code, static_cast<uint8_t>(i), /*rsp=*/4, 32 + i * 16);
    }
    Code.push_back(0xC3); // ret

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.StpQ == 4);
    CHECK(Counts.SingleStoreQ == 0);
    CHECK(Counts.LdpQ == 4);
    CHECK(Counts.SingleLoadQ == 0);

#ifdef VIXL_SIMULATOR
    uint8_t* Base = Env.DataMid();
    std::array<uint64_t, 8> ExpectedLo {};
    std::array<uint64_t, 8> ExpectedHi {};
    for (int i = 0; i < 8; ++i) {
      ExpectedLo[i] = 0x5555'0000'0000'0000ULL + static_cast<uint64_t>(i) * 17;
      ExpectedHi[i] = 0x6666'0000'0000'0000ULL + static_cast<uint64_t>(i) * 31;
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][0] = ExpectedLo[i];
      Env.Thread->CurrentFrame->State.xmm.sse.data[6 + i][1] = ExpectedHi[i];
      if (i < 6) {
        Env.Thread->CurrentFrame->State.xmm.sse.data[i][0] = 0;
        Env.Thread->CurrentFrame->State.xmm.sse.data[i][1] = 0;
      }
    }

    Env.RunGuest(Code, reinterpret_cast<uint64_t>(Base));

    for (int i = 0; i < 8; ++i) {
      CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[i][0] == ExpectedLo[i]);
      CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[i][1] == ExpectedHi[i]);
    }
#endif
  }
}

TEST_CASE("VectorMemPair - Range, alignment, aliasing, and VectorTSO safety guards") {
  SECTION("Duplicate destination register is never paired into ldp q") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    AppendMovupsMemToXmm(Code, 6, /*rsp=*/4, -32);
    AppendMovupsMemToXmm(Code, 6, /*rsp=*/4, -48);
    Code.push_back(0xC3);

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.LdpQ == 0);
    CHECK(Counts.SingleLoadQ == 2);

#ifdef VIXL_SIMULATOR
    uint8_t* Base = Env.DataMid();
    const uint64_t First[2] = {0xAAAA'AAAA'AAAA'AAAAULL, 0xBBBB'BBBB'BBBB'BBBBULL};
    const uint64_t Second[2] = {0xCCCC'CCCC'CCCC'CCCCULL, 0xDDDD'DDDD'DDDD'DDDDULL};
    std::memcpy(Base - 32, First, 16);
    std::memcpy(Base - 48, Second, 16);
    Env.RunGuest(Code, reinterpret_cast<uint64_t>(Base));
    CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[6][0] == Second[0]);
    CHECK(Env.Thread->CurrentFrame->State.xmm.sse.data[6][1] == Second[1]);
#endif
  }

  SECTION("Unaligned 16-byte offsets and out-of-range offsets are not paired") {
    VectorMemPairEnv Env;
    // Unaligned: -40 and -56
    fextl::vector<uint8_t> Unaligned;
    AppendMovupsMemToXmm(Unaligned, 6, /*rsp=*/4, -40);
    AppendMovupsMemToXmm(Unaligned, 7, /*rsp=*/4, -56);
    Unaligned.push_back(0xC3);
    const auto UnalignedCounts = Env.CompileAndCount(Unaligned);
    CHECK(UnalignedCounts.LdpQ == 0);
    CHECK(UnalignedCounts.SingleLoadQ == 2);

    // Boundary positive in-range: +1008 and +1024 -> ldp q6, q7, [rsp, #1008]
    fextl::vector<uint8_t> MaxInRange;
    AppendMovupsMemToXmm(MaxInRange, 6, /*rsp=*/4, 1008);
    AppendMovupsMemToXmm(MaxInRange, 7, /*rsp=*/4, 1024);
    MaxInRange.push_back(0xC3);
    const auto MaxInCounts = Env.CompileAndCount(MaxInRange);
    CHECK(MaxInCounts.LdpQ == 1);
    CHECK(MaxInCounts.SingleLoadQ == 0);

    // Out-of-range positive: +1024 and +1040 (> +1008)
    fextl::vector<uint8_t> OutRange;
    AppendMovupsMemToXmm(OutRange, 6, /*rsp=*/4, 1024);
    AppendMovupsMemToXmm(OutRange, 7, /*rsp=*/4, 1040);
    OutRange.push_back(0xC3);
    const auto OutCounts = Env.CompileAndCount(OutRange);
    CHECK(OutCounts.LdpQ == 0);
    CHECK(OutCounts.SingleLoadQ == 2);
  }

  SECTION("RBP base register is never paired across instructions under HW-TSO") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    AppendMovupsMemToXmm(Code, 6, /*rbp=*/5, -32);
    AppendMovupsMemToXmm(Code, 7, /*rbp=*/5, -48);
    AppendMovupsXmmToMem(Code, /*rbp=*/5, 32, 6);
    AppendMovupsXmmToMem(Code, /*rbp=*/5, 48, 7);
    Code.push_back(0xC3);

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.LdpQ == 0);
    CHECK(Counts.StpQ == 0);
    CHECK(Counts.SingleLoadQ == 2);
    CHECK(Counts.SingleStoreQ == 2);
  }

  SECTION("Non-stack base register (rdi) is never paired across instructions under HW-TSO") {
    VectorMemPairEnv Env;
    fextl::vector<uint8_t> Code;
    AppendMovupsMemToXmm(Code, 6, /*rdi=*/7, 32);
    AppendMovupsMemToXmm(Code, 7, /*rdi=*/7, 48);
    AppendMovupsXmmToMem(Code, /*rdi=*/7, 64, 6);
    AppendMovupsXmmToMem(Code, /*rdi=*/7, 80, 7);
    Code.push_back(0xC3);

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.LdpQ == 0);
    CHECK(Counts.StpQ == 0);
    CHECK(Counts.SingleLoadQ == 2);
    CHECK(Counts.SingleStoreQ == 2);
  }

  SECTION("Software VectorTSO (LoadMemTSO/StoreMemTSO) on non-stack base is never paired") {
    VectorMemPairEnv Env(/*EnableVectorTSO=*/true);
    fextl::vector<uint8_t> Code;
    AppendMovupsMemToXmm(Code, 6, /*rdi=*/7, 32);
    AppendMovupsMemToXmm(Code, 7, /*rdi=*/7, 48);
    AppendMovupsXmmToMem(Code, /*rdi=*/7, 64, 6);
    AppendMovupsXmmToMem(Code, /*rdi=*/7, 80, 7);
    Code.push_back(0xC3);

    const auto Counts = Env.CompileAndCount(Code);
    CHECK(Counts.LdpQ == 0);
    CHECK(Counts.StpQ == 0);
    CHECK(Counts.SingleLoadQ == 2);
    CHECK(Counts.SingleStoreQ == 2);
  }
}
