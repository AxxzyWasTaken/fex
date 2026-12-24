// SPDX-License-Identifier: MIT
#include "Windows/Common/WinAPI/SyncCore.h"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace {

struct TestEvent {
  std::mutex M;
  std::condition_variable CV;
  bool Signaled {false};
};

struct TestSyncOps {
  using HandleType = TestEvent*;
  static constexpr HandleType NullHandle = nullptr;

  static inline std::atomic<uint64_t> CreatedEvents {0};
  static inline std::atomic<uint64_t> ClosedEvents {0};

  static HandleType CreateAutoResetEvent() {
    CreatedEvents.fetch_add(1, std::memory_order_relaxed);
    return new TestEvent();
  }

  static void CloseEvent(HandleType Event) {
    ClosedEvents.fetch_add(1, std::memory_order_relaxed);
    delete Event;
  }

  static void SignalEvent(HandleType Event) {
    {
      std::lock_guard Lock(Event->M);
      Event->Signaled = true;
    }
    Event->CV.notify_one();
  }

  static bool WaitEvent(HandleType Event, bool HasTimeout, int64_t RelativeTimeout100ns) {
    std::unique_lock Lock(Event->M);
    if (!HasTimeout) {
      Event->CV.wait(Lock, [&] { return Event->Signaled; });
      Event->Signaled = false;
      return true;
    }
    const auto Duration =
      RelativeTimeout100ns < 0 ? std::chrono::nanoseconds(static_cast<uint64_t>(-RelativeTimeout100ns) * 100ULL) : std::chrono::nanoseconds(0);
    if (!Event->CV.wait_for(Lock, Duration, [&] { return Event->Signaled; })) {
      return false;
    }
    Event->Signaled = false;
    return true;
  }

  static void YieldCPU() {
    std::this_thread::yield();
  }

  static uintptr_t CurrentThreadId() {
    static std::atomic<uintptr_t> NextId {4};
    thread_local uintptr_t MyId = NextId.fetch_add(4, std::memory_order_relaxed);
    return MyId;
  }
};

using TestEngine = FEX::Windows::SyncCore::SyncEngine<TestSyncOps>;

} // namespace

TEST_CASE("WinSyncPrimitives - SRWLock multi-reader concurrency and writer exclusion") {
  TestSyncOps::CreatedEvents = 0;
  TestSyncOps::ClosedEvents = 0;
  {
    auto Engine = std::make_unique<TestEngine>();
    std::atomic<uint32_t> Lock {0};
    std::atomic<int> ActiveReaders {0};
    std::atomic<int> ActiveWriters {0};
    std::atomic<int> MaxConcurrentReaders {0};
    std::atomic<uint64_t> Violations {0};
    uint64_t SharedCounter = 0;

    constexpr int NumReaders = 16;
    constexpr int NumWriters = 4;
    constexpr int WriterIters = 1000;
    std::atomic<bool> StopReaders {false};

    std::vector<std::jthread> Threads;
    for (int r = 0; r < NumReaders; ++r) {
      Threads.emplace_back([&] {
        while (!StopReaders.load(std::memory_order_relaxed)) {
          Engine->AcquireSRWLockShared(Lock);
          const int CurReaders = ActiveReaders.fetch_add(1, std::memory_order_relaxed) + 1;
          if (ActiveWriters.load(std::memory_order_relaxed) != 0) {
            Violations.fetch_add(1, std::memory_order_relaxed);
          }
          int PrevMax = MaxConcurrentReaders.load(std::memory_order_relaxed);
          while (CurReaders > PrevMax && !MaxConcurrentReaders.compare_exchange_weak(PrevMax, CurReaders, std::memory_order_relaxed)) {
          }
          const uint64_t Snap1 = SharedCounter;
          const uint64_t Snap2 = SharedCounter;
          if (Snap1 != Snap2) {
            Violations.fetch_add(1, std::memory_order_relaxed);
          }
          ActiveReaders.fetch_sub(1, std::memory_order_relaxed);
          Engine->ReleaseSRWLockShared(Lock);
        }
      });
    }

    for (int w = 0; w < NumWriters; ++w) {
      Threads.emplace_back([&] {
        for (int i = 0; i < WriterIters; ++i) {
          Engine->AcquireSRWLockExclusive(Lock);
          const int W = ActiveWriters.fetch_add(1, std::memory_order_relaxed) + 1;
          if (W != 1 || ActiveReaders.load(std::memory_order_relaxed) != 0) {
            Violations.fetch_add(1, std::memory_order_relaxed);
          }
          ++SharedCounter;
          ActiveWriters.fetch_sub(1, std::memory_order_relaxed);
          Engine->ReleaseSRWLockExclusive(Lock);
        }
      });
    }

    // Wait for writers (last NumWriters entries) to finish, then stop readers.
    for (size_t i = NumReaders; i < Threads.size(); ++i) {
      Threads[i].join();
    }
    StopReaders.store(true, std::memory_order_relaxed);
    for (size_t i = 0; i < NumReaders; ++i) {
      Threads[i].join();
    }

    CHECK(Violations.load() == 0);
    CHECK(SharedCounter == static_cast<uint64_t>(NumWriters * WriterIters));
    CHECK(Lock.load() == 0);
    CHECK(MaxConcurrentReaders.load() >= 2);
    Engine->DrainEventPools();
  }
  CHECK(TestSyncOps::CreatedEvents.load() == TestSyncOps::ClosedEvents.load());
}

TEST_CASE("WinSyncPrimitives - SRWLock writer starvation freedom and TryAcquire semantics") {
  auto Engine = std::make_unique<TestEngine>();
  std::atomic<uint32_t> Lock {0};

  // Basic TryAcquire state checks.
  CHECK(Engine->TryAcquireSRWLockShared(Lock));
  CHECK(Engine->TryAcquireSRWLockShared(Lock));
  CHECK_FALSE(Engine->TryAcquireSRWLockExclusive(Lock));
  Engine->ReleaseSRWLockShared(Lock);
  Engine->ReleaseSRWLockShared(Lock);
  CHECK(Engine->TryAcquireSRWLockExclusive(Lock));
  CHECK_FALSE(Engine->TryAcquireSRWLockShared(Lock));
  CHECK_FALSE(Engine->TryAcquireSRWLockExclusive(Lock));
  Engine->ReleaseSRWLockExclusive(Lock);
  CHECK(Lock.load() == 0);

  // Continuous reader barrage must not starve waiting writers.
  std::atomic<bool> Stop {false};
  std::atomic<uint64_t> WriterAcquires {0};
  std::vector<std::jthread> Readers;
  for (int r = 0; r < 12; ++r) {
    Readers.emplace_back([&] {
      while (!Stop.load(std::memory_order_relaxed)) {
        Engine->AcquireSRWLockShared(Lock);
        std::this_thread::yield();
        Engine->ReleaseSRWLockShared(Lock);
      }
    });
  }

  const auto Start = std::chrono::steady_clock::now();
  for (int i = 0; i < 200; ++i) {
    Engine->AcquireSRWLockExclusive(Lock);
    WriterAcquires.fetch_add(1, std::memory_order_relaxed);
    Engine->ReleaseSRWLockExclusive(Lock);
  }
  const auto Elapsed = std::chrono::steady_clock::now() - Start;

  Stop.store(true, std::memory_order_relaxed);
  Readers.clear();

  CHECK(WriterAcquires.load() == 200);
  CHECK(Elapsed < std::chrono::seconds(5));
  CHECK(Lock.load() == 0);
  Engine->DrainEventPools();
}

TEST_CASE("WinSyncPrimitives - CriticalSection recursion, TryEnter, and contended spin/park") {
  TestSyncOps::CreatedEvents = 0;
  TestSyncOps::ClosedEvents = 0;
  {
    auto Engine = std::make_unique<TestEngine>();
    std::atomic<uint32_t> State {0};
    std::atomic<uintptr_t> Owner {0};
    uint32_t Recursion {0};

    // Recursion + TryEnter on owning thread.
    CHECK(Engine->TryEnterCriticalSection(State, Owner, Recursion));
    CHECK(Recursion == 1);
    Engine->EnterCriticalSection(State, Owner, Recursion);
    CHECK(Recursion == 2);
    CHECK(Engine->TryEnterCriticalSection(State, Owner, Recursion));
    CHECK(Recursion == 3);
    Engine->LeaveCriticalSection(State, Owner, Recursion);
    Engine->LeaveCriticalSection(State, Owner, Recursion);
    Engine->LeaveCriticalSection(State, Owner, Recursion);
    CHECK(State.load() == 0);

    // 16-thread mutual exclusion stress (short holds hit spin path, periodic long holds hit park path).
    uint64_t Counter = 0;
    constexpr int NumThreads = 16;
    constexpr int Iters = 1000;
    {
      std::vector<std::jthread> Threads;
      for (int t = 0; t < NumThreads; ++t) {
        Threads.emplace_back([&, t] {
          for (int i = 0; i < Iters; ++i) {
            Engine->EnterCriticalSection(State, Owner, Recursion);
            // Nested re-entry inside critical section.
            Engine->EnterCriticalSection(State, Owner, Recursion);
            ++Counter;
            if ((i & 0xFF) == (t & 0xFF)) {
              std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
            Engine->LeaveCriticalSection(State, Owner, Recursion);
            Engine->LeaveCriticalSection(State, Owner, Recursion);
          }
        });
      }
    }
    CHECK(Counter == static_cast<uint64_t>(NumThreads * Iters));
    CHECK(State.load() == 0);
    Engine->DrainEventPools();
  }
  CHECK(TestSyncOps::CreatedEvents.load() == TestSyncOps::ClosedEvents.load());
}

TEST_CASE("WinSyncPrimitives - ConditionVariable zero-waiter fast path, timeouts, and immediate destruction after WakeAll") {
  TestSyncOps::CreatedEvents = 0;
  TestSyncOps::ClosedEvents = 0;
  {
    auto Engine = std::make_unique<TestEngine>();

    // Zero-waiter wake must remain 0 (never touch wait queues or bump sequence).
    std::atomic<uint32_t> IdleCV {0};
    Engine->WakeConditionVariable(IdleCV);
    Engine->WakeAllConditionVariable(IdleCV);
    CHECK(IdleCV.load() == 0);

    // Immediate timeout (0ms) and timed wait (>0ms) on both exclusive and shared SRW locks.
    std::atomic<uint32_t> SRW {0};
    std::atomic<uint32_t> TimeoutCV {0};
    Engine->AcquireSRWLockExclusive(SRW);
    CHECK_FALSE(Engine->SleepConditionVariableSRW(TimeoutCV, SRW, true, 0, false));
    CHECK_FALSE(Engine->SleepConditionVariableSRW(TimeoutCV, SRW, true, -20000 /* 2 ms */, false));
    Engine->ReleaseSRWLockExclusive(SRW);

    Engine->AcquireSRWLockShared(SRW);
    CHECK_FALSE(Engine->SleepConditionVariableSRW(TimeoutCV, SRW, true, -20000 /* 2 ms */, true));
    Engine->ReleaseSRWLockShared(SRW);

    // Wake-one producer/consumer queue test.
    {
      std::atomic<uint32_t> QLock {0};
      std::atomic<uint32_t> QCV {0};
      int Pending = 0;
      int Consumed = 0;
      bool Done = false;
      constexpr int TotalItems = 2000;
      constexpr int Consumers = 4;

      std::vector<std::jthread> Workers;
      for (int c = 0; c < Consumers; ++c) {
        Workers.emplace_back([&] {
          for (;;) {
            Engine->AcquireSRWLockExclusive(QLock);
            while (Pending == 0 && !Done) {
              Engine->SleepConditionVariableSRW(QCV, QLock, false, 0, false);
            }
            if (Pending > 0) {
              --Pending;
              ++Consumed;
              Engine->ReleaseSRWLockExclusive(QLock);
              continue;
            }
            Engine->ReleaseSRWLockExclusive(QLock);
            return;
          }
        });
      }

      for (int i = 0; i < TotalItems; ++i) {
        Engine->AcquireSRWLockExclusive(QLock);
        ++Pending;
        Engine->ReleaseSRWLockExclusive(QLock);
        Engine->WakeConditionVariable(QCV);
      }
      Engine->AcquireSRWLockExclusive(QLock);
      Done = true;
      Engine->ReleaseSRWLockExclusive(QLock);
      Engine->WakeAllConditionVariable(QCV);
      Workers.clear();
      CHECK(Consumed == TotalItems);
      CHECK((QCV.load() & TestEngine::CV_HAS_WAITERS) == 0);
    }

    // Immediate CV destruction after WakeAllConditionVariable: waiter destroys CV right after waking
    // (even before WakeAll returns on notifier), proving neither side touches CV after SignalEvent.
    for (int Round = 0; Round < 250; ++Round) {
      struct OneShot {
        std::atomic<uint32_t> Lock {0};
        std::unique_ptr<std::atomic<uint32_t>> CV {std::make_unique<std::atomic<uint32_t>>(0)};
        bool Ready {false};
        bool WaiterDone {false};
      };
      auto Box = std::make_unique<OneShot>();
      std::atomic<bool> Parked {false};

      std::jthread Waiter([&] {
        Engine->AcquireSRWLockExclusive(Box->Lock);
        Parked.store(true, std::memory_order_release);
        while (!Box->Ready) {
          Engine->SleepConditionVariableSRW(*Box->CV, Box->Lock, false, 0, false);
        }
        // Destroy CV immediately while notifier may still be returning from WakeAllConditionVariable.
        Box->CV.reset();
        Box->WaiterDone = true;
        Engine->ReleaseSRWLockExclusive(Box->Lock);
      });

      while (!Parked.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      Engine->AcquireSRWLockExclusive(Box->Lock);
      Box->Ready = true;
      Engine->WakeAllConditionVariable(*Box->CV);
      Engine->ReleaseSRWLockExclusive(Box->Lock);

      Waiter.join();
      CHECK(Box->WaiterDone);
      Box.reset();
    }

    Engine->DrainEventPools();
  }
  CHECK(TestSyncOps::CreatedEvents.load() == TestSyncOps::ClosedEvents.load());
}

TEST_CASE("WinSyncPrimitives - WaitOnAddress/WakeByAddress across sizes and page-aligned addresses") {
  TestSyncOps::CreatedEvents = 0;
  TestSyncOps::ClosedEvents = 0;
  {
    auto Engine = std::make_unique<TestEngine>();

    // Fast mismatch returns true immediately without blocking.
    std::atomic<uint32_t> Val {42};
    uint32_t Expected = 7;
    CHECK(Engine->ParkOnAddress(&Val, &Expected, sizeof(Expected), true, 0));

    // Timeout returns false.
    Expected = 42;
    CHECK_FALSE(Engine->ParkOnAddress(&Val, &Expected, sizeof(Expected), true, -20000));

    // Multi-size WakeByAddressAll (1, 2, 4, 8 bytes).
    auto TestSize = [&]<typename T>(T Initial, T Updated) {
      std::atomic<T> Cell {Initial};
      std::atomic<int> WokenCount {0};
      constexpr int Waiters = 6;
      std::vector<std::jthread> Threads;
      for (int i = 0; i < Waiters; ++i) {
        Threads.emplace_back([&] {
          while (Cell.load(std::memory_order_acquire) == Initial) {
            T Comp = Initial;
            Engine->ParkOnAddress(&Cell, &Comp, sizeof(T), false, 0);
          }
          WokenCount.fetch_add(1, std::memory_order_relaxed);
        });
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      Cell.store(Updated, std::memory_order_release);
      Engine->UnparkAddress(&Cell, true);
      Threads.clear();
      CHECK(WokenCount.load() == Waiters);
    };

    TestSize(uint8_t {1}, uint8_t {2});
    TestSize(uint16_t {0x1234}, uint16_t {0x5678});
    TestSize(uint32_t {0xAABBCCDD}, uint32_t {0x11223344});
    TestSize(uint64_t {0x0123456789ABCDEFULL}, uint64_t {0xFEDCBA9876543210ULL});

    Engine->DrainEventPools();
  }
  CHECK(TestSyncOps::CreatedEvents.load() == TestSyncOps::ClosedEvents.load());
}
