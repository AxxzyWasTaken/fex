// SPDX-License-Identifier: MIT
#include "Common/HostFeatures.h"
#include "Interface/Context/Context.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/Dispatcher/Arm64ECFastLeaves.h"
#include "Interface/Core/LookupCache.h"

#include <CodeEmitter/Emitter.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/fextl/memory.h>

#include <catch2/catch_test_macros.hpp>

#ifdef VIXL_SIMULATOR
#include <aarch64/decoder-aarch64.h>
#include <aarch64/simulator-aarch64.h>
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <pthread.h>
#include <shared_mutex>
#include <sys/mman.h>
#include <unordered_map>

namespace {

// ---------------------------------------------------------------------------
// Mock frame/TEB/PEB layout for VIXL simulator tests & COM vtable benchmark
// ---------------------------------------------------------------------------
struct alignas(64) MockIndirectFrame {
  // Match Arm64ECFastLeafOffsets + Arm64ECIndirectTrampolineOffsets + L1 lookup fields
  uint64_t L1Pointer {};
  uint64_t L1Mask {};
  uint64_t CallRetSP {};
  uint64_t StateRIP {};
  uint32_t SuspendDoorbell {};
  uint8_t AFPActive {};
  uint8_t Pad0[3] {};
  uint64_t ExitFunctionEC {};
  uint64_t ExitFunctionECDirect {};
  uint64_t ExitFunctionECReturn {};
  uint64_t DispatcherLoopTop {};
  uint64_t WineQpcArm64Info {};
  uint64_t DirectCallECLeaf0Arg {};
  uint64_t DirectCallECLeaf1Arg {};
  uint64_t FastLeafQPC {};
  uint64_t FastLeafEnterCS {};
  uint64_t FastLeafLeaveCS {};
  uint64_t FastLeafAcquireSRWEx {};
  uint64_t FastLeafAcquireSRWSh {};
  uint64_t FastLeafReleaseSRWSh {};
  uint64_t FastLeafReleaseSRWEx {};
};

struct alignas(64) MockPEB {
  uint8_t Pad[0x368] {};
  uint64_t* EcCodeBitMap {}; // +0x368
};
static_assert(offsetof(MockPEB, EcCodeBitMap) == 0x368);

struct alignas(64) MockCPUArea {
  uint8_t InSimulation {}; // +0x00
  uint8_t Pad0[7] {};
  uint64_t EmulatorStackBase {}; // +0x08
};
static_assert(offsetof(MockCPUArea, InSimulation) == 0x00);
static_assert(offsetof(MockCPUArea, EmulatorStackBase) == 0x08);

struct alignas(64) MockTEB {
  uint8_t Pad0[0x48] {};
  uint32_t UniqueThread {}; // +0x48
  uint8_t Pad1[0x60 - 0x4C] {};
  MockPEB* Peb {}; // +0x60
  uint8_t Pad2[0x1788 - 0x68] {};
  MockCPUArea* CpuArea {}; // +0x1788
};
static_assert(offsetof(MockTEB, UniqueThread) == 0x48);
static_assert(offsetof(MockTEB, Peb) == 0x60);
static_assert(offsetof(MockTEB, CpuArea) == 0x1788);

struct MockCriticalSection {
  uint64_t DebugInfo {};
  int32_t LockCount {-1};
  int32_t RecursionCount {0};
  uint64_t OwningThread {0};
  uint64_t LockSemaphore {0};
  uint64_t SpinCount {0};
};

FEXCore::CPU::Arm64ECFastLeafOffsets MakeMockFastLeafOffsets() {
  return {
    .SuspendDoorbell = offsetof(MockIndirectFrame, SuspendDoorbell),
    .CallRetSP = offsetof(MockIndirectFrame, CallRetSP),
    .StateRIP = offsetof(MockIndirectFrame, StateRIP),
    .ExitFunctionEC = offsetof(MockIndirectFrame, ExitFunctionEC),
    .DispatcherLoopTop = offsetof(MockIndirectFrame, DispatcherLoopTop),
    .WineQpcArm64Info = offsetof(MockIndirectFrame, WineQpcArm64Info),
  };
}

FEXCore::CPU::Arm64ECIndirectTrampolineOffsets MakeMockTrampolineOffsets() {
  return {
    .CallRetSP = offsetof(MockIndirectFrame, CallRetSP),
    .ExitFunctionECDirect = offsetof(MockIndirectFrame, ExitFunctionECDirect),
    .ExitFunctionECReturn = offsetof(MockIndirectFrame, ExitFunctionECReturn),
    .DirectCallECLeaf0Arg = offsetof(MockIndirectFrame, DirectCallECLeaf0Arg),
    .DirectCallECLeaf1Arg = offsetof(MockIndirectFrame, DirectCallECLeaf1Arg),
    .FastLeafQPC = offsetof(MockIndirectFrame, FastLeafQPC),
    .FastLeafEnterCS = offsetof(MockIndirectFrame, FastLeafEnterCS),
    .FastLeafLeaveCS = offsetof(MockIndirectFrame, FastLeafLeaveCS),
    .FastLeafAcquireSRWEx = offsetof(MockIndirectFrame, FastLeafAcquireSRWEx),
    .FastLeafAcquireSRWSh = offsetof(MockIndirectFrame, FastLeafAcquireSRWSh),
    .FastLeafReleaseSRWSh = offsetof(MockIndirectFrame, FastLeafReleaseSRWSh),
    .FastLeafReleaseSRWEx = offsetof(MockIndirectFrame, FastLeafReleaseSRWEx),
  };
}

#ifdef VIXL_SIMULATOR
class CountingSimulator final : public vixl::aarch64::Simulator {
public:
  explicit CountingSimulator(vixl::aarch64::Decoder* Decoder)
    : vixl::aarch64::Simulator(Decoder, stdout, vixl::aarch64::SimStack(256 * 1024).Allocate()) {
    DisableGCSCheck();
  }

  uint64_t InsnCount {0};
  uint64_t SimulatedCNTVCT {0};

  void Visit(vixl::aarch64::Metadata* metadata, const vixl::aarch64::Instruction* instr) override {
    ++InsnCount;
    const uint32_t Bits = instr->GetInstructionBits();
    if ((Bits & 0xFFFFFFE0U) == 0xD53BE0C0U) {
      WriteXRegister(Bits & 0x1FU, SimulatedCNTVCT);
      return;
    }
    if ((Bits & 0xFFFFFFE0U) == 0xD53BE040U) {
      WriteXRegister(Bits & 0x1FU, SimulatedCNTVCT);
      return;
    }
    vixl::aarch64::Simulator::Visit(metadata, instr);
  }
};

struct TrampolineSimHarness {
  static constexpr size_t CodeBufSize = 32768;
  static constexpr uint64_t GuestReturnRIP = 0x0000'7FF6'1234'5678ULL;

  uint8_t* CodeBuf {};
  FEXCore::Arm64ECFastLeafAddresses Addrs {};
  uint64_t ExitECSentinelPC {};
  uint64_t ExitECDirectSentinelPC {};
  uint64_t ExitECReturnSentinelPC {};
  uint64_t HostReturnSentinelPC {};
  uint64_t DispatcherLoopTopSentinelPC {};
  uint64_t NativeLeaf0ArgPC {};
  uint64_t TrampolineRegionOffset {};

  MockIndirectFrame Frame {};
  MockTEB TEB {};
  MockCPUArea CpuArea {};
  std::array<uint64_t, 32> GuestStack {};
  std::array<uint64_t, 32> CallRetStack {};

  enum class Outcome : uint64_t {
    None = 0,
    ExitEC = 1,
    ExitECDirect = 2,
    ExitECReturn = 3,
    HostReturn = 4,
    DispatcherLoopTop = 5,
  };

  TrampolineSimHarness() {
    CodeBuf = static_cast<uint8_t*>(mmap(nullptr, CodeBufSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(CodeBuf != MAP_FAILED);

    ARMEmitter::Emitter Emit(CodeBuf, CodeBufSize);
    Addrs = FEXCore::CPU::EmitArm64ECFastLeaves(Emit, MakeMockFastLeafOffsets(), /*SupportsAtomics=*/true);

    const auto AlignCode16 = [&]() {
      while ((Emit.GetCursorAddress<uintptr_t>() & 0xFU) != 0) {
        Emit.nop();
      }
    };

    AlignCode16();
    ExitECSentinelPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x20, static_cast<uint32_t>(Outcome::ExitEC));
    Emit.br(ARMEmitter::XReg::x21);

    AlignCode16();
    ExitECDirectSentinelPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x20, static_cast<uint32_t>(Outcome::ExitECDirect));
    Emit.br(ARMEmitter::XReg::x21);

    AlignCode16();
    ExitECReturnSentinelPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x20, static_cast<uint32_t>(Outcome::ExitECReturn));
    Emit.br(ARMEmitter::XReg::x21);

    AlignCode16();
    HostReturnSentinelPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x20, static_cast<uint32_t>(Outcome::HostReturn));
    Emit.br(ARMEmitter::XReg::x21);

    AlignCode16();
    DispatcherLoopTopSentinelPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x20, static_cast<uint32_t>(Outcome::DispatcherLoopTop));
    Emit.br(ARMEmitter::XReg::x21);

    AlignCode16();
    NativeLeaf0ArgPC = Emit.GetCursorAddress<uint64_t>();
    Emit.movz(ARMEmitter::XReg::x0, 0x5A5A);
    Emit.ret();

    AlignCode16();
    TrampolineRegionOffset = Emit.GetCursorAddress<uintptr_t>() - reinterpret_cast<uintptr_t>(CodeBuf);

    Frame.ExitFunctionEC = ExitECSentinelPC;
    Frame.ExitFunctionECDirect = ExitECDirectSentinelPC;
    Frame.ExitFunctionECReturn = ExitECReturnSentinelPC;
    Frame.DispatcherLoopTop = DispatcherLoopTopSentinelPC;
    Frame.DirectCallECLeaf0Arg = Addrs.DirectCallECLeaf0Arg;
    Frame.DirectCallECLeaf1Arg = Addrs.DirectCallECLeaf1Arg;
    Frame.FastLeafQPC = Addrs.FastLeafQPC;
    Frame.FastLeafEnterCS = Addrs.FastLeafEnterCS;
    Frame.FastLeafLeaveCS = Addrs.FastLeafLeaveCS;
    Frame.FastLeafAcquireSRWEx = Addrs.FastLeafAcquireSRWEx;
    Frame.FastLeafAcquireSRWSh = Addrs.FastLeafAcquireSRWSh;
    Frame.FastLeafReleaseSRWSh = Addrs.FastLeafReleaseSRWSh;
    Frame.FastLeafReleaseSRWEx = Addrs.FastLeafReleaseSRWEx;

    TEB.UniqueThread = 0x1337;
    TEB.CpuArea = &CpuArea;
    CpuArea.InSimulation = 1;
  }

  ~TrampolineSimHarness() {
    if (CodeBuf && CodeBuf != MAP_FAILED) {
      munmap(CodeBuf, CodeBufSize);
    }
  }

  struct RunResult {
    Outcome Out {Outcome::None};
    uint64_t X0 {};
    uint64_t X1 {};
    uint64_t X8 {};
    uint64_t X9 {};
    uint64_t X10 {};
    uint64_t X17 {};
    uint64_t X23 {};
    uint64_t SP {};
    uint64_t SavedCallRetSP {};
    uint64_t SavedRIP {};
    uint64_t InitialX23 {};
    uint64_t InitialX17 {};
    uint64_t InitialSP {};
    uint64_t InsnCount {};
  };

  RunResult RunTrampoline(uint64_t TrampolinePC, uint64_t Arg0 = 0x1111, uint64_t Arg1 = 0x2222,
                          uint64_t GuestRet = GuestReturnRIP, uint64_t CallRetGuest = GuestReturnRIP,
                          uint64_t CallRetHost = ~0ULL) {
    vixl::aarch64::Decoder Decoder;
    CountingSimulator Sim(&Decoder);

    GuestStack.fill(0);
    CallRetStack.fill(0);
    const uint64_t InitialX23 = reinterpret_cast<uint64_t>(&GuestStack[16]);
    GuestStack[16] = GuestRet;

    const uint64_t InitialX17 = reinterpret_cast<uint64_t>(&CallRetStack[16]);
    CallRetStack[16] = CallRetGuest;
    CallRetStack[17] = (CallRetHost == ~0ULL) ? HostReturnSentinelPC : CallRetHost;

    Frame.CallRetSP = 0;
    Frame.StateRIP = 0;

    const uint64_t InitialSP = static_cast<uint64_t>(Sim.ReadXRegister(31, vixl::aarch64::Reg31IsStackPointer));
    Sim.WriteXRegister(0, Arg0);
    Sim.WriteXRegister(1, Arg1);
    Sim.WriteXRegister(8, 0xCAFE);
    Sim.WriteXRegister(9, 0xBAD0);
    Sim.WriteXRegister(10, 0xBAD1);
    Sim.WriteXRegister(17, InitialX17);
    Sim.WriteXRegister(18, reinterpret_cast<uint64_t>(&TEB));
    Sim.WriteXRegister(20, 0);
    Sim.WriteXRegister(21, reinterpret_cast<uint64_t>(vixl::aarch64::Simulator::kEndOfSimAddress));
    Sim.WriteXRegister(23, InitialX23);
    Sim.WriteXRegister(28, reinterpret_cast<uint64_t>(&Frame));
    Sim.WriteLr(HostReturnSentinelPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(TrampolinePC));

    return {
      .Out = static_cast<Outcome>(Sim.ReadXRegister(20)),
      .X0 = static_cast<uint64_t>(Sim.ReadXRegister(0)),
      .X1 = static_cast<uint64_t>(Sim.ReadXRegister(1)),
      .X8 = static_cast<uint64_t>(Sim.ReadXRegister(8)),
      .X9 = static_cast<uint64_t>(Sim.ReadXRegister(9)),
      .X10 = static_cast<uint64_t>(Sim.ReadXRegister(10)),
      .X17 = static_cast<uint64_t>(Sim.ReadXRegister(17)),
      .X23 = static_cast<uint64_t>(Sim.ReadXRegister(23)),
      .SP = static_cast<uint64_t>(Sim.ReadXRegister(31, vixl::aarch64::Reg31IsStackPointer)),
      .SavedCallRetSP = Frame.CallRetSP,
      .SavedRIP = Frame.StateRIP,
      .InitialX23 = InitialX23,
      .InitialX17 = InitialX17,
      .InitialSP = InitialSP,
      .InsnCount = Sim.InsnCount,
    };
  }
};
#endif

// ---------------------------------------------------------------------------
// Real ContextImpl + LookupCache + CodeBuffer + Mock SyscallHandler harness
// ---------------------------------------------------------------------------
class EmptyLayer final : public FEXCore::Config::Layer {
public:
  EmptyLayer()
    : FEXCore::Config::Layer(FEXCore::Config::LayerType::LAYER_MAIN) {}
  void Load() override {}
};

class DummySignalDelegator final : public FEXCore::SignalDelegator {};

class MockECSyscallHandler final : public FEXCore::HLE::SyscallHandler {
public:
  std::unordered_map<uint64_t, FEXCore::HLE::Arm64ECIndirectTarget> Targets;
  mutable std::atomic<uint64_t> ResolveCalls {0};
  mutable std::atomic<uint64_t> SectionLookupCalls {0};

  void HandleSyscall(FEXCore::Core::CpuStateFrame*) override {}
  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    SectionLookupCalls.fetch_add(1, std::memory_order_relaxed);
    return std::nullopt;
  }
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, false};
  }
  FEXCore::HLE::Arm64ECIndirectTarget ResolveArm64ECIndirectTarget(FEXCore::Core::InternalThreadState*,
                                                                   uint64_t NativeECAddress) const override {
    ResolveCalls.fetch_add(1, std::memory_order_relaxed);
    if (auto It = Targets.find(NativeECAddress); It != Targets.end()) {
      return It->second;
    }
    return {FEXCore::HLE::Arm64ECIndirectTargetKind::Uncacheable};
  }
};

class SimpleTestThread final : public FEXCore::Threads::Thread {
public:
  SimpleTestThread(FEXCore::Threads::ThreadFunc Func, void* Arg)
    : Joinable {pthread_create(&Handle, nullptr, Func, Arg) == 0} {}
  ~SimpleTestThread() override {
    if (Joinable) {
      pthread_join(Handle, nullptr);
    }
  }
  bool joinable() override {
    return Joinable;
  }
  bool join(void** ret) override {
    if (!Joinable) {
      return false;
    }
    Joinable = false;
    return pthread_join(Handle, ret) == 0;
  }
  bool detach() override {
    if (!Joinable) {
      return false;
    }
    Joinable = false;
    return pthread_detach(Handle) == 0;
  }
  bool IsSelf() override {
    return Joinable && pthread_equal(pthread_self(), Handle) != 0;
  }

private:
  pthread_t Handle {};
  bool Joinable {};
};

struct IndirectCacheEnv {
  fextl::unique_ptr<FEXCore::Context::Context> CTXBase;
  FEXCore::Context::ContextImpl* CTX {};
  DummySignalDelegator SignalDelegation;
  MockECSyscallHandler SyscallHandler;
  FEXCore::Core::InternalThreadState* Thread1 {};
  FEXCore::Core::InternalThreadState* Thread2 {};

  IndirectCacheEnv() {
    FEXCore::Threads::Thread::SetInternalPointers({
      .CreateThread = [](FEXCore::Threads::ThreadFunc Func, void* Arg, FEXCore::Threads::Flags,
                         const char*) -> fextl::unique_ptr<FEXCore::Threads::Thread> {
        return fextl::make_unique<SimpleTestThread>(Func, Arg);
      },
      .CleanupAfterFork = []() {},
    });
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");
    CTXBase = FEXCore::Context::Context::CreateNewContext(FEX::FetchHostFeatures(true));
    CTX = static_cast<FEXCore::Context::ContextImpl*>(CTXBase.get());
    CTX->SetSignalDelegator(&SignalDelegation);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
    Thread1 = CTX->CreateThread(nullptr);
    Thread2 = CTX->CreateThread(nullptr);
    REQUIRE(Thread1 != nullptr);
    REQUIRE(Thread2 != nullptr);
  }

  ~IndirectCacheEnv() {
    CTX->DestroyThread(Thread2);
    CTX->DestroyThread(Thread1);
    CTXBase.reset();
    FEXCore::Config::Shutdown();
  }

  void InvalidateRangeAllThreads(uint64_t Start, uint64_t Length) {
    auto lk = FEXCore::GuardSignalDeferringSection(CTX->GetCodeInvalidationMutex(), Thread1);
    const bool Dropped = CTX->InvalidateCodeBuffersCodeRange(Start, Length);
    CTX->InvalidateThreadCachedCodeRange(Thread1, Start, Length, Dropped);
    CTX->InvalidateThreadCachedCodeRange(Thread2, Start, Length, Dropped);
  }
};

} // namespace

#ifdef VIXL_SIMULATOR
TEST_CASE("ARM64EC indirect trampoline Case A/B/C codegen and execution", "[Arm64ECIndirectTrampoline]") {
  TrampolineSimHarness Env;
  const auto Offsets = MakeMockTrampolineOffsets();

  SECTION("Case A DirectEntryThunk: near positive/negative deltas and far 48-bit fallback") {
    constexpr uint64_t NativePC = 0x0000'7FF8'1234'5670ULL;
    const std::array<uint64_t, 5> ThunkAddrs {
      NativePC + 0x0012'3450ULL, // +Hi12 +Lo12 (9 insns)
      NativePC - 0x0008'2000ULL, // -Hi12 only (8 insns)
      NativePC + 0x0000'03C0ULL, // +Lo12 only (8 insns)
      NativePC - 0x0000'0180ULL, // -Lo12 only (8 insns)
      NativePC + 0x0200'0040ULL, // >= 16 MiB far fallback (10 insns)
    };

    for (uint64_t ThunkAddr : ThunkAddrs) {
      FEXCore::HLE::Arm64ECIndirectTarget Target {
        .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::DirectEntryThunk,
        .EntryThunk = ThunkAddr,
      };
      ARMEmitter::Emitter Emit(Env.CodeBuf + Env.TrampolineRegionOffset, 128);
      const size_t CodeBytes = FEXCore::CPU::EmitArm64ECIndirectTrampoline(Emit, Offsets, NativePC, Target);
      REQUIRE(CodeBytes >= 28);
      REQUIRE(CodeBytes <= 40);

      const auto Res = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset));
      CHECK(Res.Out == TrampolineSimHarness::Outcome::ExitECDirect);
      CHECK(Res.X9 == NativePC);
      CHECK(Res.X10 == ThunkAddr);
      CHECK(Res.SP == Res.InitialX23);
      CHECK(Res.SavedCallRetSP == Res.InitialX17);
      // Guest argument registers preserved untouched
      CHECK(Res.X0 == 0x1111);
      CHECK(Res.X1 == 0x2222);
    }
  }

  SECTION("Case B FastLeaf: Direct0Arg & EnterCS fast path, revocation, and {0,0} CallRetStack guard") {
    // Direct0Arg via Case B trampoline
    {
      FEXCore::HLE::Arm64ECIndirectTarget Target {
        .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf,
        .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::Direct0Arg,
        .NativeBodySize = 8,
      };
      ARMEmitter::Emitter Emit(Env.CodeBuf + Env.TrampolineRegionOffset, 128);
      const size_t CodeBytes = FEXCore::CPU::EmitArm64ECIndirectTrampoline(Emit, Offsets, Env.NativeLeaf0ArgPC, Target);
      REQUIRE(CodeBytes >= 16);
      REQUIRE(CodeBytes <= 20);

      const auto Res = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset));
      CHECK(Res.Out == TrampolineSimHarness::Outcome::HostReturn);
      CHECK(Res.X8 == 0x5A5A);
      CHECK(Res.X23 == Res.InitialX23 + 8);
      CHECK(Res.X17 == Res.InitialX17 + 16);
      CHECK(Res.SP == Res.InitialSP); // Stayed in InSimulation == 1 on EmulatorStackBase!
    }

    // FastEnterCS via Case B trampoline + dynamic revocation via Frame pointer update
    {
      constexpr uint64_t NativeEnterCS = 0x0000'7FF8'000D'EB30ULL;
      FEXCore::HLE::Arm64ECIndirectTarget Target {
        .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf,
        .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::FastEnterCS,
        .NativeBodySize = 32,
      };
      ARMEmitter::Emitter Emit(Env.CodeBuf + Env.TrampolineRegionOffset, 128);
      const size_t CodeBytes = FEXCore::CPU::EmitArm64ECIndirectTrampoline(Emit, Offsets, NativeEnterCS, Target);
      REQUIRE(CodeBytes == 20); // ldr + movz + movk + movk + br

      MockCriticalSection CS {};
      const auto Res = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset),
                                         reinterpret_cast<uint64_t>(&CS));
      CHECK(Res.Out == TrampolineSimHarness::Outcome::HostReturn);
      CHECK(Res.X8 == 0);
      CHECK(CS.LockCount == 0);
      CHECK(CS.RecursionCount == 1);
      CHECK(CS.OwningThread == 0x1337);

      // Truncated indirect CALL guard: CallRetStack has {0, 0} sentinel AND forged guest ret RIP == 0.
      // Must route to DispatcherLoopTop via l_CallRetMiss, NEVER executing `ret 0`!
      MockCriticalSection CS2 {};
      const auto TruncRes = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset),
                                              reinterpret_cast<uint64_t>(&CS2), 0, /*GuestRet=*/0, /*CallRetGuest=*/0, /*CallRetHost=*/0);
      CHECK(TruncRes.Out == TrampolineSimHarness::Outcome::DispatcherLoopTop);
      CHECK(TruncRes.SavedRIP == 0);
      CHECK(CS2.LockCount == 0);

      // Dynamic RevokedFastLeafMask revocation: Frame.FastLeafEnterCS -> LeafFallbackEC redirects
      // the already-cached Case B trampoline straight to ExitFunctionEC with x9 == NativeEnterCS!
      Env.Frame.FastLeafEnterCS = Env.Addrs.LeafFallbackEC;
      MockCriticalSection CS3 {};
      const auto RevokedRes = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset),
                                                reinterpret_cast<uint64_t>(&CS3));
      CHECK(RevokedRes.Out == TrampolineSimHarness::Outcome::ExitEC);
      CHECK(RevokedRes.X9 == NativeEnterCS);
      CHECK(RevokedRes.SP == RevokedRes.InitialX23);
      CHECK(RevokedRes.SavedCallRetSP == RevokedRes.InitialX17);
      CHECK(CS3.LockCount == -1); // Untouched before fallback!
    }
  }

  SECTION("Case C ExitThunkReturn (blr x16 return PC)") {
    constexpr uint64_t ExitThunkRetPC = 0x0000'7FF8'5566'7788ULL;
    FEXCore::HLE::Arm64ECIndirectTarget Target {
      .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::ExitThunkReturn,
    };
    ARMEmitter::Emitter Emit(Env.CodeBuf + Env.TrampolineRegionOffset, 128);
    const size_t CodeBytes = FEXCore::CPU::EmitArm64ECIndirectTrampoline(Emit, Offsets, ExitThunkRetPC, Target);
    REQUIRE(CodeBytes == 28); // ldr + str + add sp + movz + movk + movk + br

    const auto Res = Env.RunTrampoline(reinterpret_cast<uint64_t>(Env.CodeBuf + Env.TrampolineRegionOffset));
    CHECK(Res.Out == TrampolineSimHarness::Outcome::ExitECReturn);
    CHECK(Res.X9 == ExitThunkRetPC);
    CHECK(Res.SP == Res.InitialX23);
    CHECK(Res.SavedCallRetSP == Res.InitialX17);
  }
}
#endif

TEST_CASE("ARM64EC indirect trampoline ContextImpl caching, BlockStartBitmap, invalidation, and CodeBuffer turnover",
          "[Arm64ECIndirectTrampoline]") {
  IndirectCacheEnv Env;
  const auto Offsets = MakeMockTrampolineOffsets();

  // NativePC starts at page boundary 0x7FF8'1000'1000 so NativePC - 4 is on page 0x7FF8'1000'0000
  // and EntryThunk is on a third page 0x7FF8'1000'5000.
  constexpr uint64_t NativePagePrev = 0x0000'7FF8'1000'0000ULL;
  constexpr uint64_t NativePC = 0x0000'7FF8'1000'1000ULL;
  constexpr uint64_t EntryThunkPC = 0x0000'7FF8'1000'5040ULL;

  // FastLeaf whose 32-byte body straddles pages 0x7FF8'2000'1000 and 0x7FF8'2000'2000.
  constexpr uint64_t FastLeafPC = 0x0000'7FF8'2000'1FF0ULL;
  constexpr uint64_t FastLeafPage2 = 0x0000'7FF8'2000'2000ULL;

  // Uncacheable and Deferred targets.
  constexpr uint64_t UncacheablePC = 0x0000'7FF8'3000'0100ULL;
  constexpr uint64_t DeferredPC = 0x0000'7FF8'3000'1100ULL;

  Env.SyscallHandler.Targets[NativePC] = {
    .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::DirectEntryThunk,
    .EntryThunk = EntryThunkPC,
    .NativeBodySize = 4,
  };
  Env.SyscallHandler.Targets[FastLeafPC] = {
    .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf,
    .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::FastEnterCS,
    .NativeBodySize = 32,
  };
  Env.SyscallHandler.Targets[UncacheablePC] = {
    .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::Uncacheable,
  };
  Env.SyscallHandler.Targets[DeferredPC] = {
    .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::Deferred,
  };

  SECTION("Multi-thread L1/L3 sharing, BlockStartBitmap metadata, and DiskCache exclusion") {
    uint64_t LastUncacheable = 0;
    const uintptr_t Host1 =
      Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets, &LastUncacheable);
    REQUIRE(Host1 != 0);
    CHECK(LastUncacheable == 0);
    CHECK(Env.SyscallHandler.ResolveCalls.load() == 1);
    // DiskCache path must never be touched (no LookupExecutableFileSection call).
    CHECK(Env.SyscallHandler.SectionLookupCalls.load() == 0);

    // Thread 1 L1 hit immediately on 2nd call without re-resolving.
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == Host1);
    const uintptr_t Host1Again =
      Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets, &LastUncacheable);
    CHECK(Host1Again == Host1);
    CHECK(Env.SyscallHandler.ResolveCalls.load() == 1);

    // Thread 2 misses L1 once, finds Thread 1's shared trampoline in L3 without re-emitting or re-resolving.
    CHECK(Env.Thread2->LookupCache->LookupL1(NativePC) == 0);
    const uintptr_t Host2 =
      Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread2->CurrentFrame, NativePC, Offsets, &LastUncacheable);
    CHECK(Host2 == Host1);
    CHECK(Env.Thread2->LookupCache->LookupL1(NativePC) == Host1);
    CHECK(Env.SyscallHandler.ResolveCalls.load() == 1);

    // BlockStartBitmap, GetBlockInfoFromHostPC, and RestoreRIPFromHostPC work for every PC in the trampoline.
    for (uint64_t Off = 0; Off < 28; Off += 4) {
      const auto Info = Env.CTX->GetBlockInfoFromHostPC(Env.Thread1, Host1 + Off);
      REQUIRE(Info.InlineHeader != nullptr);
      REQUIRE(Info.InlineTail != nullptr);
      CHECK(Info.InlineTail->RIP == NativePC);
      CHECK(Env.CTX->RestoreRIPFromHostPC(Env.Thread1, Host1 + Off) == NativePC);
      CHECK_FALSE(Env.CTX->IsCurrentBlockSingleInst(Env.Thread1, Host1 + Off));
      CHECK(Env.CTX->GetBlockStackSize(Env.Thread1, Host1 + Off) == 0);
    }
  }

  SECTION("Invalidating NativePC, NativePC-4 page, EntryThunk page, or FastLeaf 2nd page purges L1 and L3") {
    // 1. Invalidate ONLY EntryThunk's separate page -> purges NativePC from both threads' L1 and L3.
    const uintptr_t HostA = Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets);
    REQUIRE(HostA != 0);
    REQUIRE(Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread2->CurrentFrame, NativePC, Offsets) == HostA);

    Env.InvalidateRangeAllThreads(EntryThunkPC & FEXCore::Utils::FEX_PAGE_MASK, FEXCore::Utils::FEX_PAGE_SIZE);
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == 0);
    CHECK(Env.Thread2->LookupCache->LookupL1(NativePC) == 0);
    CHECK(Env.Thread1->LookupCache->FindBlock(Env.Thread1, NativePC) == 0);

    // 2. Re-cache, then invalidate ONLY NativePC - 4's previous page -> purges NativePC!
    const uintptr_t HostB = Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets);
    REQUIRE(HostB != 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == HostB);

    Env.InvalidateRangeAllThreads(NativePagePrev, FEXCore::Utils::FEX_PAGE_SIZE);
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == 0);
    CHECK(Env.Thread1->LookupCache->FindBlock(Env.Thread1, NativePC) == 0);

    // 3. FastLeaf straddling two pages: invalidating ONLY the second page purges the Case B trampoline!
    const uintptr_t FastHost = Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, FastLeafPC, Offsets);
    REQUIRE(FastHost != 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(FastLeafPC) == FastHost);

    Env.InvalidateRangeAllThreads(FastLeafPage2, FEXCore::Utils::FEX_PAGE_SIZE);
    CHECK(Env.Thread1->LookupCache->LookupL1(FastLeafPC) == 0);
    CHECK(Env.Thread1->LookupCache->FindBlock(Env.Thread1, FastLeafPC) == 0);
  }

  SECTION("Uncacheable sets LastUncacheableOut; Deferred stays retryable without caching") {
    uint64_t LastUncacheable = 0;
    CHECK(Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, UncacheablePC, Offsets, &LastUncacheable) == 0);
    CHECK(LastUncacheable == UncacheablePC);
    CHECK(Env.Thread1->LookupCache->LookupL1(UncacheablePC) == 0);

    uint64_t DeferredUncacheable = 0;
    CHECK(Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, DeferredPC, Offsets, &DeferredUncacheable) == 0);
    CHECK(DeferredUncacheable == 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(DeferredPC) == 0);

    // Once Deferred target becomes ready, caching succeeds cleanly.
    Env.SyscallHandler.Targets[DeferredPC] = {
      .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf,
      .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::FastQPC,
      .NativeBodySize = 16,
    };
    const uintptr_t Upgraded =
      Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, DeferredPC, Offsets, &DeferredUncacheable);
    CHECK(Upgraded != 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(DeferredPC) == Upgraded);
  }

  SECTION("CodeBuffer turnover drops non-reusable trampolines cleanly without stale L1 or ReuseTables entries") {
    const uintptr_t HostBefore = Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets);
    REQUIRE(HostBefore != 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == HostBefore);

    // Verify trampoline is NOT in SurvivingBlocks (BlockBegin == 0).
    {
      auto* SharedMap = Env.Thread1->LookupCache->Shared;
      auto lk = FEXCore::GuardSignalDeferringSection(Env.CTX->GetCodeInvalidationMutex(), Env.Thread1);
      FEXCore::GuestToHostMap::SurvivorSearch Search(*SharedMap, 1024 * 1024);
      Search.Run([](auto&& Step) { return Step(); });
      CHECK(Search.NumFound() == 0);
    }

    // Verify a standalone GuestToHostMap holding a non-reusable (BlockBegin == 0) trampoline
    // never exposes it through TakeReusableBlock after Retire().
    {
      FEXCore::GuestToHostMap StandaloneMap;
      const uint64_t Page = NativePC & FEXCore::Utils::FEX_PAGE_MASK;
      {
        auto WriteLk = StandaloneMap.AcquireWriteLock();
        StandaloneMap.AddBlockMapping(NativePC, {&Page, 1}, reinterpret_cast<void*>(HostBefore), WriteLk, /*BlockBegin=*/0, /*Counted=*/false);
        (void)StandaloneMap.Retire(WriteLk);
        (void)StandaloneMap.LinksSevered(WriteLk);
        CHECK_FALSE(StandaloneMap.TakeReusableBlock(NativePC, WriteLk).has_value());
      }
    }

    // Perform real CodeBuffer turnover on Thread1 via ClearCodeCache(NewCodeBuffer=true) and
    // verify L1 is cleared and the next miss cleanly re-emits a fresh trampoline.
    {
      auto lk = FEXCore::GuardSignalDeferringSection(Env.CTX->GetCodeInvalidationMutex(), Env.Thread1);
      Env.CTX->ClearCodeCache(Env.Thread1, /*NewCodeBuffer=*/true);
    }
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == 0);

    const uintptr_t HostAfter = Env.CTX->CacheArm64ECNativeTrampolineWithOffsets(Env.Thread1->CurrentFrame, NativePC, Offsets);
    REQUIRE(HostAfter != 0);
    CHECK(Env.Thread1->LookupCache->LookupL1(NativePC) == HostAfter);
  }
}

#ifdef VIXL_SIMULATOR
TEST_CASE("ARM64EC indirect COM vtable microbenchmark (baseline #370 vs L1 trampoline fast path)", "[Arm64ECIndirectTrampoline]") {
  using namespace ARMEmitter;

  // Model 32 hot ID3D12GraphicsCommandList COM vtable methods called via indirect call
  // (`call qword ptr [rax + vtable_off]`) in a tight recording loop.
  constexpr size_t NumMethods = 32;
  constexpr size_t IterationsPerMethod = 500;
  constexpr size_t TotalCalls = NumMethods * IterationsPerMethod;
  constexpr size_t CodeBufSize = 256 * 1024;

  uint8_t* CodeBuf = static_cast<uint8_t*>(mmap(nullptr, CodeBufSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  REQUIRE(CodeBuf != MAP_FAILED);

  // Allocate 2-way L1 cache (4096 sets = 128 KiB) + EcCodeBitMap covering our mock native DLL VA range.
  constexpr size_t L1NumSets = 4096;
  std::vector<FEXCore::LookupCache::L1Set> L1Sets(L1NumSets);
  std::memset(L1Sets.data(), 0, L1Sets.size() * sizeof(FEXCore::LookupCache::L1Set));

  // Mock EcCodeBitMap: index = addr >> 18 (qword), bit = (addr >> 12) & 63.
  // Adjust the bitmap base pointer by `-(CodeBase >> 18)` so the exact 4-load
  // DispatcherLoopTop bitmap walk indexes directly into BitmapStorage.
  const uint64_t CodeBase = reinterpret_cast<uint64_t>(CodeBuf);
  std::array<uint64_t, 64> BitmapStorage {};
  BitmapStorage.fill(~0ULL);
  const uint64_t BaseQwordIdx = CodeBase >> 18;
  uint64_t* AdjustedBitmap = BitmapStorage.data() - BaseQwordIdx;

  MockIndirectFrame Frame {};
  MockPEB Peb {};
  Peb.EcCodeBitMap = AdjustedBitmap;
  MockCPUArea CpuArea {};
  MockTEB Teb {};
  Teb.UniqueThread = 0x42;
  Teb.Peb = &Peb;
  Teb.CpuArea = &CpuArea;

  std::array<uint64_t, 64> GuestStack {};
  std::array<uint64_t, 64> CallRetStack {};
  std::array<uint64_t, 64> EmulatorStack {};
  CpuArea.EmulatorStackBase = reinterpret_cast<uint64_t>(&EmulatorStack[48]);
  CpuArea.InSimulation = 1;

  Frame.L1Pointer = reinterpret_cast<uint64_t>(L1Sets.data());
  Frame.L1Mask = (L1NumSets - 1) << FEXCore::ilog2(sizeof(FEXCore::LookupCache::L1Set));

  ARMEmitter::Emitter Emit(CodeBuf, CodeBufSize);
  const auto Align16 = [&]() {
    while ((Emit.GetCursorAddress<uintptr_t>() & 0xFU) != 0) {
      Emit.nop();
    }
  };

  // Emit real FastLeaf stubs too for Case B comparison.
  const auto FastAddrs = FEXCore::CPU::EmitArm64ECFastLeaves(Emit, MakeMockFastLeafOffsets(), true);
  Frame.FastLeafEnterCS = FastAddrs.FastLeafEnterCS;
  Frame.FastLeafLeaveCS = FastAddrs.FastLeafLeaveCS;

  // Emit exact Module.S-equivalent ExitFunctionEC, ExitFunctionECDirect, and RetToEntryThunk->DispatcherLoopTopEnterEC.
  Align16();
  const uint64_t DispatcherEnterECPC = Emit.GetCursorAddress<uint64_t>();
  {
    // Exact hot path of DispatcherLoopTopEnterEC (CallRetStack hit -> ret TMP2):
    // Entry: x9 = GuestReturnRIP, x17 = CpuArea, sp = GuestRSP
    Emit.str(XReg::x9, XReg::x28, offsetof(MockIndirectFrame, StateRIP));
    Emit.ldr(XReg::x10, XReg::x17, offsetof(MockCPUArea, EmulatorStackBase));
    Emit.add(Size::i64Bit, Reg::r23, Reg::rsp, 0);
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r10, 0);
    Emit.ldr(XReg::x17, XReg::x28, offsetof(MockIndirectFrame, CallRetSP));
    Emit.ldp<IndexType::OFFSET>(XReg::x10, XReg::x11, XReg::x17, 0);
    Emit.sub(Size::i64Bit, Reg::r12, Reg::r9, Reg::r10);
    Emit.add(Size::i64Bit, Reg::r17, Reg::r17, 0x10);
    Emit.ret(XReg::x11);
  }

  Align16();
  const uint64_t ExitFunctionECPC = Emit.GetCursorAddress<uint64_t>();
  {
    // Exact Module.S ExitFunctionEC hot path (AFPActive==0, SuspendDoorbell==0, aligned sp):
    ForwardLabel l_NoAfp;
    Emit.ldrb(WReg::w17, XReg::x28, offsetof(MockIndirectFrame, AFPActive));
    Emit.ldr(XReg::x16, XReg::x18, offsetof(MockTEB, CpuArea));
    (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoAfp);
    Emit.strb(WReg::zr, XReg::x28, offsetof(MockIndirectFrame, AFPActive));
    (void)Emit.Bind(&l_NoAfp);
    Emit.strb(WReg::zr, XReg::x16, offsetof(MockCPUArea, InSimulation));
    Emit.ldr(WReg::w17, XReg::x28, offsetof(MockIndirectFrame, SuspendDoorbell));
    // ExitFunctionSuspendResumePoint: [x9, #-4] decode + blr x16 check
    Emit.ldursw(XReg::x23, XReg::x9, -4);
    Emit.movz(WReg::w16, 0x0200);
    Emit.movk(WReg::w16, 0xd63f, 16);
    Emit.mov(XReg::x17, XReg::x9);
    Emit.cmp(Size::i32Bit, Reg::r23, Reg::r16);
    Emit.and_(Size::i64Bit, Reg::r23, Reg::r23, ~3ULL);
    Emit.add(Size::i64Bit, Reg::r17, Reg::r17, Reg::r23);
    Emit.add(Size::i64Bit, Reg::r4, Reg::rsp, 0);
    Emit.ldr<IndexType::POST>(XReg::lr, XReg::x4, 8);
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r4, 0);
    Emit.br(XReg::x17);
  }

  Align16();
  const uint64_t ExitFunctionECDirectPC = Emit.GetCursorAddress<uint64_t>();
  {
    // Exact Module.S ExitFunctionECDirect hot path (no [x9, #-4] load or blr x16 check):
    ForwardLabel l_NoAfp;
    Emit.ldrb(WReg::w17, XReg::x28, offsetof(MockIndirectFrame, AFPActive));
    Emit.ldr(XReg::x16, XReg::x18, offsetof(MockTEB, CpuArea));
    (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoAfp);
    Emit.strb(WReg::zr, XReg::x28, offsetof(MockIndirectFrame, AFPActive));
    (void)Emit.Bind(&l_NoAfp);
    Emit.strb(WReg::zr, XReg::x16, offsetof(MockCPUArea, InSimulation));
    Emit.ldr(WReg::w17, XReg::x28, offsetof(MockIndirectFrame, SuspendDoorbell));
    Emit.add(Size::i64Bit, Reg::r4, Reg::rsp, 0);
    Emit.ldr<IndexType::POST>(XReg::lr, XReg::x4, 8);
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r4, 0);
    Emit.br(XReg::x10);
  }

  Align16();
  const uint64_t DispatcherLoopTopPC = Emit.GetCursorAddress<uint64_t>();
  {
    // Exact DispatcherLoopTop + LoopTopECCheck + l_ExitToNativeEC hot path (baseline #370):
    Emit.ldr(XReg::x12, XReg::x28, offsetof(MockIndirectFrame, StateRIP));
    Emit.ldr(XReg::x10, XReg::x18, offsetof(MockTEB, Peb));
    Emit.ldr(XReg::x10, XReg::x10, offsetof(MockPEB, EcCodeBitMap));
    Emit.lsr(Size::i64Bit, Reg::r11, Reg::r12, 18);
    Emit.ldr(XReg::x10, XReg::x10, XReg::x11, ExtendedType::LSL_64, 3);
    Emit.lsr(Size::i64Bit, Reg::r11, Reg::r12, 12);
    Emit.lsrv(Size::i64Bit, Reg::r10, Reg::r10, Reg::r11);
    Emit.str(XReg::x17, XReg::x28, offsetof(MockIndirectFrame, CallRetSP));
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r23, 0);
    Emit.mov(XReg::x9, XReg::x12);
    Emit.ldr(XReg::x11, XReg::x28, offsetof(MockIndirectFrame, ExitFunctionEC));
    Emit.br(XReg::x11);
  }

  Frame.ExitFunctionEC = ExitFunctionECPC;
  Frame.ExitFunctionECDirect = ExitFunctionECDirectPC;
  Frame.DispatcherLoopTop = DispatcherLoopTopPC;

  // Emit 32 mock native ARM64EC COM methods + their $ientry_thunks (returning via DispatcherEnterECPC).
  std::array<uint64_t, NumMethods> Vtable {};
  std::array<uint64_t, NumMethods> EntryThunks {};

  for (size_t i = 0; i < NumMethods; ++i) {
    Align16();
    // Entry thunk: minimal stub simulating $ientry_thunk + 1-insn COM method + RetToEntryThunk -> DispatcherEnterECPC.
    EntryThunks[i] = Emit.GetCursorAddress<uint64_t>();
    Emit.add(Size::i64Bit, Reg::r8, Reg::r8, 1); // Simulated method work (increment RAX)
    // RetToEntryThunk fast return to x64 (re-enter simulation via DispatcherEnterECPC):
    Emit.ldr(XReg::x17, XReg::x18, offsetof(MockTEB, CpuArea));
    Emit.movz(WReg::w16, 1);
    Emit.strb(WReg::w16, XReg::x17, offsetof(MockCPUArea, InSimulation));
    Emit.mov(XReg::x9, XReg::lr);
    FEXCore::CPU::EmitArm64ECMovImm64(Emit, XReg::x16, DispatcherEnterECPC);
    Emit.br(XReg::x16);

    Align16();
    // Place 4-byte entry-thunk offset at [NativePC - 4], followed by NativePC.
    const uintptr_t HeaderAddr = Emit.GetCursorAddress<uintptr_t>();
    const uint64_t NativePC = HeaderAddr + 4;
    const int32_t OffsetWord = static_cast<int32_t>(static_cast<int64_t>(EntryThunks[i]) - static_cast<int64_t>(NativePC));
    Emit.dc32(static_cast<uint32_t>(OffsetWord));
    Vtable[i] = Emit.GetCursorAddress<uint64_t>();
    REQUIRE(Vtable[i] == NativePC);
    Emit.ret();
  }

  // Emit a real BranchOps.cpp-identical indirect CALL loop over the 32-entry vtable:
  //   for (iter = 0; iter < IterationsPerMethod; ++iter)
  //     for (m = 0; m < NumMethods; ++m)
  //       indirect_call(vtable[m])
  // Registers: x19 = vtable base, x20 = outer iter count, x22 = inner idx, x24 = guest ret rip,
  // x21 = end-of-sim address.
  Align16();
  const uint64_t LoopEntryPC = Emit.GetCursorAddress<uint64_t>();
  {
    BackwardLabel l_Loop;
    ForwardLabel l_ColdWay1;
    BackwardLabel l_Resume;
    ForwardLabel l_CallReturn;
    ForwardLabel l_Done;

    (void)Emit.Bind(&l_Loop);
    (void)Emit.cbz(Size::i64Bit, Reg::r20, &l_Done);
    Emit.and_(Size::i64Bit, Reg::r22, Reg::r20, NumMethods - 1);
    Emit.ldr(XReg::x1, XReg::x19, XReg::x22, ExtendedType::LSL_64, 3); // x1 = RipReg = vtable[m]

    // Push guest return RIP on guest stack (x86 CALL semantics)
    Emit.str<IndexType::PRE>(XReg::x24, XReg::x23, -8);

    // Exact BranchOps.cpp:427-452 2-way L1 probe + indirect CALL:
    Emit.ldp<IndexType::OFFSET>(XReg::x10, XReg::x11, XReg::x28, offsetof(MockIndirectFrame, L1Pointer));
    Emit.eor(Size::i64Bit, Reg::r12, Reg::r1, Reg::r1, ShiftType::LSR, FEXCore::LookupCache::L1_HASH_SHIFT);
    Emit.and_(Size::i64Bit, Reg::r11, Reg::r11, Reg::r12, ShiftType::LSL, FEXCore::ilog2(sizeof(FEXCore::LookupCache::L1Set)));
    Emit.add(Size::i64Bit, Reg::r10, Reg::r10, Reg::r11);
    Emit.ldp<IndexType::OFFSET>(XReg::x11, XReg::x12, XReg::x10, 0);
    Emit.sub(Size::i64Bit, Reg::r12, Reg::r12, Reg::r1);
    (void)Emit.cbnz(Size::i64Bit, Reg::r12, &l_ColdWay1);

    (void)Emit.Bind(&l_Resume);
    (void)Emit.adr(XReg::x10, &l_CallReturn);
    Emit.stp<IndexType::PRE>(XReg::x24, XReg::x10, XReg::x17, -0x10);
    Emit.blr(XReg::x11);
    (void)Emit.Bind(&l_CallReturn);

    Emit.sub(Size::i64Bit, Reg::r20, Reg::r20, 1);
    (void)Emit.b(&l_Loop);

    // Exact JIT.cpp PendingL1ColdStub (Way 1 probe -> miss -> State.rip + DispatcherLoopTop):
    (void)Emit.Bind(&l_ColdWay1);
    Emit.ldp<IndexType::OFFSET>(XReg::x11, XReg::x12, XReg::x10, sizeof(FEXCore::LookupCache::LookupCacheEntry));
    Emit.sub(Size::i64Bit, Reg::r12, Reg::r12, Reg::r1);
    (void)Emit.cbz(Size::i64Bit, Reg::r12, &l_Resume);
    Emit.ldr(XReg::x11, XReg::x28, offsetof(MockIndirectFrame, DispatcherLoopTop));
    Emit.str(XReg::x1, XReg::x28, offsetof(MockIndirectFrame, StateRIP));
    (void)Emit.b(&l_Resume);

    (void)Emit.Bind(&l_Done);
    Emit.br(XReg::x21);
  }

  const auto RunBench = [&](const std::array<uint64_t, NumMethods>& Table, uint64_t Arg0 = 0) {
    vixl::aarch64::Decoder Decoder;
    CountingSimulator Sim(&Decoder);
    GuestStack.fill(0);
    CallRetStack.fill(0);
    Sim.WriteXRegister(0, Arg0);
    Sim.WriteXRegister(8, 0);
    Sim.WriteXRegister(17, reinterpret_cast<uint64_t>(&CallRetStack[32]));
    Sim.WriteXRegister(18, reinterpret_cast<uint64_t>(&Teb));
    Sim.WriteXRegister(19, reinterpret_cast<uint64_t>(Table.data()));
    Sim.WriteXRegister(20, TotalCalls);
    Sim.WriteXRegister(21, reinterpret_cast<uint64_t>(vixl::aarch64::Simulator::kEndOfSimAddress));
    Sim.WriteXRegister(23, reinterpret_cast<uint64_t>(&GuestStack[32]));
    Sim.WriteXRegister(24, 0x0000'7FF6'0001'0000ULL);
    Sim.WriteXRegister(28, reinterpret_cast<uint64_t>(&Frame));

    const auto T0 = std::chrono::steady_clock::now();
    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(LoopEntryPC));
    const auto T1 = std::chrono::steady_clock::now();
    const double Ms = std::chrono::duration<double, std::milli>(T1 - T0).count();
    return std::tuple {Sim.InsnCount, Sim.ReadXRegister(8), Ms};
  };

  // 1. Baseline (#370): L1 empty for native EC targets -> 100% miss -> DispatcherLoopTop -> ExitFunctionEC.
  const auto [BaseInsns, BaseCalls, BaseMs] = RunBench(Vtable);
  REQUIRE(BaseCalls == TotalCalls);

  // 2. Lane F Case A: populate L1 with per-target Case A (DirectEntryThunk) trampolines for all 32 COM methods!
  const auto TrampOffsets = MakeMockTrampolineOffsets();
  for (size_t i = 0; i < NumMethods; ++i) {
    Align16();
    const uint64_t TrampPC = Emit.GetCursorAddress<uint64_t>();
    FEXCore::HLE::Arm64ECIndirectTarget Target {
      .Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::DirectEntryThunk,
      .EntryThunk = EntryThunks[i],
    };
    const size_t Bytes = FEXCore::CPU::EmitArm64ECIndirectTrampoline(Emit, TrampOffsets, Vtable[i], Target);
    REQUIRE(Bytes > 0);
    const size_t SetIdx = FEXCore::LookupCache::HashL1Index(Vtable[i]) & (L1NumSets - 1);
    auto& Set = L1Sets[SetIdx];
    if (Set.Ways[0].GuestCode == 0) {
      Set.Ways[0] = {TrampPC, Vtable[i]};
    } else {
      Set.Ways[1] = {TrampPC, Vtable[i]};
    }
  }

  const auto [FastAInsns, FastACalls, FastAMs] = RunBench(Vtable);
  REQUIRE(FastACalls == TotalCalls);

  // 3. Lane F Case B: indirect EnterCS + LeaveCS alternating through L1 FastLeaf trampolines!
  std::memset(L1Sets.data(), 0, L1Sets.size() * sizeof(FEXCore::LookupCache::L1Set));
  constexpr uint64_t MockEnterCSAddr = 0x0000'7FF8'9000'1000ULL;
  constexpr uint64_t MockLeaveCSAddr = 0x0000'7FF8'9000'2000ULL;
  Align16();
  const uint64_t EnterTrampPC = Emit.GetCursorAddress<uint64_t>();
  REQUIRE(FEXCore::CPU::EmitArm64ECIndirectTrampoline(
            Emit, TrampOffsets, MockEnterCSAddr,
            {.Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf, .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::FastEnterCS}) ==
          20);
  Align16();
  const uint64_t LeaveTrampPC = Emit.GetCursorAddress<uint64_t>();
  REQUIRE(FEXCore::CPU::EmitArm64ECIndirectTrampoline(
            Emit, TrampOffsets, MockLeaveCSAddr,
            {.Kind = FEXCore::HLE::Arm64ECIndirectTargetKind::FastLeaf, .FastLeafKind = FEXCore::HLE::Arm64ECFastLeafKind::FastLeaveCS}) ==
          20);
  L1Sets[FEXCore::LookupCache::HashL1Index(MockEnterCSAddr) & (L1NumSets - 1)].Ways[0] = {EnterTrampPC, MockEnterCSAddr};
  L1Sets[FEXCore::LookupCache::HashL1Index(MockLeaveCSAddr) & (L1NumSets - 1)].Ways[0] = {LeaveTrampPC, MockLeaveCSAddr};

  // Loop decrements x20 from TotalCalls down to 1, indexing (x20 & 31): odd -> Enter, even -> Leave.
  std::array<uint64_t, NumMethods> FastLeafTable {};
  for (size_t i = 0; i < NumMethods; ++i) {
    FastLeafTable[i] = (i & 1) ? MockLeaveCSAddr : MockEnterCSAddr;
  }
  // Because TotalCalls is even, first call has (x20 & 1) == 0 -> Enter, next (x20 & 1) == 1 -> Leave.
  MockCriticalSection BenchCS {};
  const auto [FastBInsns, FastBRax, FastBMs] = RunBench(FastLeafTable, reinterpret_cast<uint64_t>(&BenchCS));
  CHECK(FastBRax == 0);
  CHECK(BenchCS.LockCount == -1);
  CHECK(BenchCS.RecursionCount == 0);

  const double BasePerCall = static_cast<double>(BaseInsns) / static_cast<double>(TotalCalls);
  const double FastAPerCall = static_cast<double>(FastAInsns) / static_cast<double>(TotalCalls);
  const double FastBPerCall = static_cast<double>(FastBInsns) / static_cast<double>(TotalCalls);

  std::fprintf(stderr,
               "\n[Arm64ECIndirectTrampoline Bench] 32-method COM vtable x %zu calls:\n"
               "  Baseline #370 (L1 miss -> ColdStub -> Dispatcher -> EcCodeBitMap -> ExitEC): %.2f ARM64 insns/call (%.2f ms VIXL)\n"
               "  Lane F Case A (L1 hit -> DirectEntryThunk trampoline -> ExitECDirect):       %.2f ARM64 insns/call (%.2f ms VIXL, -%.1f%% insns)\n"
               "  Lane F Case B (L1 hit -> FastLeaf trampoline -> inline EnterCS/LeaveCS):     %.2f ARM64 insns/call (%.2f ms VIXL, -%.1f%% insns)\n",
               TotalCalls, BasePerCall, BaseMs, FastAPerCall, FastAMs, 100.0 * (1.0 - FastAPerCall / BasePerCall), FastBPerCall, FastBMs,
               100.0 * (1.0 - FastBPerCall / BasePerCall));

  // Verify material instruction reduction (>= 25% fewer total ARM64 instructions including the mock thunk & return!).
  CHECK(FastAInsns < BaseInsns);
  CHECK(FastAPerCall <= BasePerCall - 15.0);
  CHECK(FastBPerCall < FastAPerCall);

  munmap(CodeBuf, CodeBufSize);
}
#endif
