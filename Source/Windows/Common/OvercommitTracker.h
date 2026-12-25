// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/Utils/WinRuntimeHelpers.h>
#include <thread>
#include "SharedMutex.h"
#include <shared_mutex>


namespace FEX::Windows {
/**
 * @brief Emulates memory overcommit of reserved regions with exceptions
 */
class OvercommitTracker {
private:
  bool IsWine;
  FEXCore::IntervalList<uint64_t> OvercommitIntervals;
  SharedMutex OvercommitIntervalsMutex;

public:
  OvercommitTracker(bool IsWine)
    : IsWine {IsWine} {}

  void MarkRange(uint64_t Start, uint64_t Length) {
    uint64_t End = 0;
    if (!FEXCore::WinRuntime::TryMakeOvercommitInterval(Start, Length, End)) {
      return;
    }
    std::unique_lock Lock {OvercommitIntervalsMutex};
    OvercommitIntervals.Insert({Start, End});
  }

  void UnmarkRange(uint64_t Start, uint64_t Length) {
    uint64_t End = 0;
    if (!FEXCore::WinRuntime::TryMakeOvercommitInterval(Start, Length, End)) {
      return;
    }
    std::unique_lock Lock {OvercommitIntervalsMutex};
    OvercommitIntervals.Remove({Start, End});
  }

  bool HandleAccessViolation(uint64_t FaultAddress) {
    std::shared_lock Lock {OvercommitIntervalsMutex};
    auto Query = OvercommitIntervals.Query(FaultAddress);

    if (Query.Enclosed) {
      if (IsWine) {
        MEMORY_BASIC_INFORMATION Info {};
        if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(FaultAddress), MemoryBasicInformation, &Info,
                                             sizeof(Info), nullptr))) {
          return false;
        }
        size_t CommitSize = 0;
        if (!FEXCore::WinRuntime::ComputeWineOvercommitSize(reinterpret_cast<uintptr_t>(Info.AllocationBase),
                                                            reinterpret_cast<uintptr_t>(Info.BaseAddress), Info.RegionSize, CommitSize)) {
          return false;
        }
        return VirtualAlloc(Info.AllocationBase, CommitSize, MEM_COMMIT, PAGE_READWRITE) != nullptr;
      } else {
        static constexpr size_t MaxFaultCommitSize = 1024 * 64;
        uint64_t AlignedFaultAddress = 0;
        size_t CommitSize = 0;
        if (!FEXCore::WinRuntime::ComputeNativeOvercommitSize(FaultAddress, Query.Interval.End, FEXCore::Utils::FEX_PAGE_MASK,
                                                              MaxFaultCommitSize, AlignedFaultAddress, CommitSize)) {
          return false;
        }
        return VirtualAlloc(reinterpret_cast<void*>(AlignedFaultAddress), CommitSize, MEM_COMMIT, PAGE_READWRITE) != nullptr;
      }
    }
    return false;
  }
};
} // namespace FEX::Windows
