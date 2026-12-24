// SPDX-License-Identifier: MIT
// The whole move to a new code buffer, while other threads change code, run out of space or fork at any point of it.
#include "Common/HostFeatures.h"
#include "Interface/Context/Context.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/JIT/JITClass.h"
#include "Interface/Core/LookupCache.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/SignalScopeGuards.h>

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

using FEXCore::GuestToHostMap;
using FEXCore::Context::ExitFunctionLinkData;
using FEXCore::CPU::CodeBuffer;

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

// A process with a code buffer full of fake blocks, which never run. A quarter of them is hot: a thread has looked them up again.
struct Process {
  static constexpr size_t NumBlocks = 40000;
  static constexpr size_t BlockSize = 256;
  static constexpr size_t NumExits = 2;
  static constexpr size_t BufferSize = 16 * 1024 * 1024;
  static constexpr size_t CallRetStackSize = FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE;

  fextl::unique_ptr<FEXCore::Context::Context> CTX;
  FEXCore::Context::ContextImpl* Impl {};
  DummySignalDelegator SignalDelegation;
  DummySyscallHandler SyscallHandler;
  FEXCore::Core::InternalThreadState* Thread {};
  fextl::shared_ptr<CodeBuffer> Old;

  // Four blocks per guest page. All blocks of a page are hot, or none.
  static uint64_t Guest(size_t Block) {
    return 0x1'0000'0000 + Block * 0x400;
  }
  static uint64_t Page(size_t Block) {
    return Guest(Block) & ~0xFFFULL;
  }
  static bool IsHot(size_t Block) {
    return Block / 4 % 4 == 0;
  }
  // The exits of hot blocks lead to hot blocks, and the others to others.
  static size_t ExitTarget(size_t Block, size_t Exit) {
    size_t Target = (Exit ? Block * 7 + 16 : Block + 16) % NumBlocks;
    while (IsHot(Target) != IsHot(Block)) {
      Target = (Target + 1) % NumBlocks;
    }
    return Target;
  }
  static ExitFunctionLinkData* RecordOf(uint64_t Host, size_t Exit) {
    return reinterpret_cast<ExitFunctionLinkData*>(Host + 176 + Exit * 40);
  }
  static constexpr uint64_t EntryOffset = 16;

  // Where an exit leads to: host code, or 0 for the linker
  static uint64_t LinkedTo(const ExitFunctionLinkData* Record) {
    const auto Thunk = reinterpret_cast<uint64_t>(Record) - 0x10;
    const auto Caller = Thunk + Record->CallerOffset;
    const auto Branch = *reinterpret_cast<const uint32_t*>(Caller);
    CHECK(Branch >> 26 == 0b000101);
    const auto Target = Caller + (static_cast<int64_t>(static_cast<int32_t>(Branch << 6)) >> 4);
    if (Target != Thunk) {
      return Target;
    }
    return *reinterpret_cast<const uint32_t*>(Thunk) == 0x1400'0002 ? 0 : Record->HostCode;
  }

  auto SharedLock() {
    return FEXCore::GuardSignalDeferringSection<std::shared_lock>(CTX->GetCodeInvalidationMutex(), Thread);
  }

  Process() {
    FEXCore::Config::Shutdown();
    FEXCore::Config::Initialize();
    FEXCore::Config::AddLayer(fextl::make_unique<EmptyLayer>());
    FEXCore::Config::ReloadMetaLayer();
    FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISABLETELEMETRY, "1");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_DISKCACHE, "0");
    FEXCore::Config::Set(FEXCore::Config::CONFIG_INITIALCODEBUFFERSIZE, std::to_string(BufferSize));
    CTX = FEXCore::Context::Context::CreateNewContext(FEX::FetchHostFeatures(true));
    CTX->SetSignalDelegator(&SignalDelegation);
    CTX->SetSyscallHandler(&SyscallHandler);
    REQUIRE(CTX->InitCore());
    Impl = static_cast<FEXCore::Context::ContextImpl*>(CTX.get());
    Thread = CTX->CreateThread();
    REQUIRE(Thread != nullptr);
    Thread->CallRetStackBase = mmap(nullptr, CallRetStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE(Thread->CallRetStackBase != MAP_FAILED);

    Old = Impl->GetLatest();
    auto& Map = *Old->LookupCache;
    std::vector<uint64_t> Hosts(NumBlocks);
    for (size_t i = 0; i < NumBlocks; ++i) {
      auto* Host = Old->AtomicAllocateBuffer(BlockSize).BufferAllocationOffset;
      REQUIRE(Host != nullptr);
      memset(Host, 0, BlockSize);
      Hosts[i] = reinterpret_cast<uint64_t>(Host);
      const std::array<uint64_t, 1> Pages {Page(i)};
      const std::array<uint64_t, 1> Entries {Guest(i)};
      auto lk = Map.AcquireWriteLock();
      Map.AddBlockMapping(Guest(i), Pages, Host + EntryOffset, lk, Hosts[i]);
      Map.AddBlockExecutableRange(Entries, Page(i), 0x1000, lk);
      Map.AddBlockRecord(Hosts[i], BlockSize, Entries, lk);
      Old->MarkBlockStart(Host);
    }
    for (size_t i = 0; i < NumBlocks; ++i) {
      std::lock_guard lk(Map.BlockLinksLock);
      for (size_t Exit = 0; Exit < NumExits; ++Exit) {
        auto* Record = RecordOf(Hosts[i], Exit);
        const auto Target = ExitTarget(i, Exit);
        Record->GuestRIP = Guest(Target);
        Record->CallerOffset = static_cast<int64_t>(64 + Exit * 16) - static_cast<int64_t>(160 + Exit * 40);
        Map.AddBlockLinkLocked(Record->GuestRIP, Record, FEXCore::CPU::Arm64JITCore::LinkBlockExit(Record, Hosts[Target] + EntryOffset));
      }
    }
    auto lk = SharedLock();
    for (size_t i = 0; i < NumBlocks; ++i) {
      if (IsHot(i)) {
        REQUIRE(Thread->LookupCache->FindBlock(Thread, Guest(i)) == Hosts[i] + EntryOffset);
      }
    }
  }

  ~Process() {
    Old.reset();
    munmap(std::exchange(Thread->CallRetStackBase, nullptr), CallRetStackSize);
    CTX->DestroyThread(Thread);
    CTX.reset();
    FEXCore::Config::Shutdown();
  }

  // Has the old code buffer nearly fill up, and asks for the move
  void FillUp() {
    REQUIRE(Old->AtomicAllocateBuffer(Old->UsableSize() / 8 * 7 - Old->AllocatedSpaceUsed()).BufferAllocationOffset);
    Impl->RequestNextIfNearlyFull(*Old);
    REQUIRE(Impl->RetirePending.exchange(false));
  }

  // Moves to the next code buffer, while another thread takes CodeInvalidationMutex again and again, as one that changes code does. Work
  // gets how often it has had it before. Returns how often it got it.
  size_t MoveWhile(auto&& Work) {
    std::atomic<bool> Done {}, Started {};
    size_t Count {};
    std::thread Other([&] {
      while (!Done) {
        Work(Count++);
        Started = true;
        std::this_thread::sleep_for(std::chrono::microseconds(20));
      }
    });
    while (!Started) {
      std::this_thread::yield();
    }
    Impl->RetireOldCodeBuffers();
    Done = true;
    Other.join();
    return Count;
  }

  // Returns what is wrong after the move, if the code of the pages in Dropped was changed meanwhile. If it was Cut short, blocks can be
  // missing, and exits without a link.
  std::string FindMistake(const std::vector<bool>& Dropped, bool Cut = false) {
    const auto New = Impl->GetLatest();
    if (New == Old || !Old->Retired || New->Retired || New->UsableSize() != 2 * BufferSize) {
      return "not in the next code buffer";
    }
    auto& Map = *New->LookupCache;
    auto& OldMap = *Old->LookupCache;
    if (Map.CarryPending || !OldMap.BlockLinks->empty() || OldMap.ReuseBlocksLinked) {
      return "not done";
    }

    auto lk = Map.AcquireReadLock();
    const auto HostOf = [&](size_t Block) -> uint64_t {
      const auto* Entry = Map.FindBlock(Guest(Block), lk);
      return Entry ? Entry->HostCode : 0;
    };
    for (size_t i = 0; i < NumBlocks; ++i) {
      const auto Host = HostOf(i);
      const bool Expected = IsHot(i) && !Dropped[i / 4];
      if ((Host != 0) != Expected && !(Cut && !Host)) {
        return "block " + std::to_string(i) + (Host ? " is there" : " is missing");
      }
      if (OldMap.ReuseBlockList.contains(Guest(i)) == Dropped[i / 4]) {
        return "block " + std::to_string(i) + (Dropped[i / 4] ? " can be reused" : " can't be reused");
      }
      if (!Host) {
        continue;
      }
      if (New->FindBlockStart(Host) != Host - EntryOffset || (!Cut && Map.GetCarriedSnapshot()->Entries.at(Guest(i)).HostCode != Host)) {
        return "block " + std::to_string(i) + " isn't listed";
      }
      for (size_t Exit = 0; Exit < NumExits; ++Exit) {
        const auto* Record = RecordOf(Host - EntryOffset, Exit);
        const auto Target = ExitTarget(i, Exit);
        const auto Linked = LinkedTo(Record);
        if (Record->GuestRIP != Guest(Target) || (Linked != HostOf(Target) && !(Cut && !Linked))) {
          return "block " + std::to_string(i) + " leads to the wrong code";
        }
        if (Map.BlockLinks->contains({Guest(Target), const_cast<ExitFunctionLinkData*>(Record)}) != (Linked != 0)) {
          return "a link of block " + std::to_string(i) + " isn't recorded";
        }
      }
    }
    for (auto& [Begin, Block] : OldMap.ReuseBlocks) {
      for (size_t Exit = 0; Exit < NumExits; ++Exit) {
        if (LinkedTo(RecordOf(Begin, Exit))) {
          return "an old block is still linked";
        }
      }
    }
    return {};
  }
};
} // namespace

TEST_CASE("CodeBufferTurnover - threads go on in the old code buffer until the next one has their blocks") {
  Process P;
  P.Impl->RequestNextIfNearlyFull(*P.Old);
  CHECK_FALSE(P.Impl->RetirePending);
  P.FillUp();
  // Asking once is enough.
  P.Impl->RequestNextIfNearlyFull(*P.Old);
  CHECK_FALSE(P.Impl->RetirePending);

  const auto HostInOld = [&] {
    auto Lock = P.SharedLock();
    return P.Thread->LookupCache->FindBlock(P.Thread, Process::Guest(0));
  }();
  size_t NumInOld = 0;
  const auto Count = P.MoveWhile([&](size_t) {
    std::unique_lock lk(P.CTX->GetCodeInvalidationMutex());
    if (P.Impl->GetLatest() == P.Old) {
      ++NumInOld;
      // Also no thread is sent back to look up its code meanwhile.
      CHECK(!P.Old->Retired);
    }
  });
  // The other thread gets its turn between any two steps. If the move kept others out for all of its time, this would be one or two.
  CAPTURE(Count, NumInOld);
  CHECK(NumInOld > 20);
  CHECK(P.FindMistake(std::vector<bool>(Process::NumBlocks / 4)) == "");

  auto Lock = P.SharedLock();
  P.Thread->CPUBackend->LeaveRetiredCodeBuffer();
  const auto Host = P.Thread->LookupCache->FindBlock(P.Thread, Process::Guest(0));
  CHECK(Host != 0);
  CHECK(Host != HostInOld);
}

TEST_CASE("CodeBufferTurnover - code that threads change during the move isn't in the next code buffer") {
  Process P;
  P.FillUp();
  std::vector<bool> Dropped(Process::NumBlocks / 4);
  uint32_t Random = 1;
  P.MoveWhile([&](size_t) {
    std::unique_lock lk(P.CTX->GetCodeInvalidationMutex());
    Random = Random * 1103515245 + 12345;
    // Mostly hot code
    size_t Block = Random % Process::NumBlocks;
    if (Random & 0x1000'0000) {
      Block &= ~size_t {15};
    }
    if (!Dropped[Block / 4]) {
      CHECK(P.CTX->InvalidateCodeBuffersCodeRange(Process::Guest(Block), 1));
      Dropped[Block / 4] = true;
    }
  });
  CHECK(P.FindMistake(Dropped) == "");
}

TEST_CASE("CodeBufferTurnover - a thread that runs out of space during the move goes on in the next code buffer") {
  for (const size_t When : {0, 2, 10, 30}) {
    CAPTURE(When);
    Process P;
    P.FillUp();
    fextl::shared_ptr<CodeBuffer> New;
    P.MoveWhile([&](size_t Count) {
      std::shared_lock lk(P.CTX->GetCodeInvalidationMutex());
      if (Count == When && P.Impl->GetLatest() == P.Old) {
        New = P.Impl->StartLargerCodeBuffer(P.Old);
        CHECK(New->LookupCache->CarryPending);
        CHECK(P.Impl->GetLatest() == New);
      }
    });
    CHECK((!New || P.Impl->GetLatest() == New));
    CHECK(P.FindMistake(std::vector<bool>(Process::NumBlocks / 4)) == "");
  }
}

TEST_CASE("CodeBufferTurnover - the old code buffer is full when the move is about to start") {
  Process P;
  P.FillUp();
  std::unique_lock lk(P.CTX->GetCodeInvalidationMutex());
  std::thread Mover([&] { P.Impl->RetireOldCodeBuffers(); });
  // It waits for the lock then.
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  const auto New = P.Impl->StartLargerCodeBuffer(P.Old);
  lk.unlock();
  Mover.join();
  CHECK_FALSE(New->LookupCache->LinksFrozen.load());
  CHECK(P.FindMistake(std::vector<bool>(Process::NumBlocks / 4)) == "");
}

namespace {
// Forks after the other thread has had its turn When times. With Full, a thread has run out of space right before.
void ForkDuringMove(size_t When, bool Full) {
  CAPTURE(When, Full);
  Process P;
  P.FillUp();
  int Status = -1;
  P.MoveWhile([&](size_t Count) {
    if (Count != When) {
      std::unique_lock lk(P.CTX->GetCodeInvalidationMutex());
      return;
    }
    if (Full) {
      std::shared_lock lk(P.CTX->GetCodeInvalidationMutex());
      P.Impl->StartLargerCodeBuffer(P.Old);
    }
    P.CTX->LockBeforeFork(P.Thread);
    const pid_t Child = ::fork();
    if (Child == 0) {
      ::alarm(60);
    }
    P.CTX->UnlockAfterFork(P.Thread, Child == 0);
    if (Child == 0) {
      // What the next compile does
      P.Impl->RequestNextIfNearlyFull(*P.Impl->GetLatest());
      if (P.Impl->RetirePending.exchange(false)) {
        P.Impl->RetireOldCodeBuffers();
      }
      // If threads use the new code buffer already, the child doesn't copy the rest at once, but takes it from the old one when it runs.
      const auto Mistake = P.FindMistake(std::vector<bool>(Process::NumBlocks / 4), Full && When);
      (void)!::write(STDERR_FILENO, Mistake.data(), Mistake.size());
      ::_exit(!Mistake.empty());
    }
    REQUIRE(Child > 0);
    REQUIRE(::waitpid(Child, &Status, 0) == Child);
  });
  CHECK(Status == 0);
  CHECK(P.FindMistake(std::vector<bool>(Process::NumBlocks / 4)) == "");
}
} // namespace

TEST_CASE("CodeBufferTurnover - a child that was forked during the move can do it as well") {
  for (const size_t When : {0, 1, 5, 20, 40}) {
    ForkDuringMove(When, false);
  }
}

TEST_CASE("CodeBufferTurnover - a child that was forked after the early switch to the next code buffer") {
  for (const size_t When : {0, 1, 5, 20, 40}) {
    ForkDuringMove(When, true);
  }
}
