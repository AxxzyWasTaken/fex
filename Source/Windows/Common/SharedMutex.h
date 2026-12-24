// SPDX-License-Identifier: MIT
#pragma once

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <synchapi.h>
#else
#include <shared_mutex>
#endif

namespace FEX::Windows {
#ifdef _WIN32
// Direct SRWLOCK-backed SharedMutex.
// MinGW libc++ std::shared_mutex wraps a single exclusive mutex + condition variables,
// serializing concurrent readers on two exclusive lock/unlock cycles per shared hold.
// Backing SharedMutex directly with SRWLOCK uses Sync.cpp's wait-free multi-reader
// fast path in arm64ecfex/wow64fex and kernel32 SRWLOCK in FEXOfflineCompiler.
class SharedMutex {
public:
  constexpr SharedMutex() noexcept = default;
  SharedMutex(const SharedMutex&) = delete;
  SharedMutex& operator=(const SharedMutex&) = delete;

  void lock() noexcept {
    AcquireSRWLockExclusive(&Lock);
  }

  bool try_lock() noexcept {
    return TryAcquireSRWLockExclusive(&Lock) != 0;
  }

  void unlock() noexcept {
    ReleaseSRWLockExclusive(&Lock);
  }

  void lock_shared() noexcept {
    AcquireSRWLockShared(&Lock);
  }

  bool try_lock_shared() noexcept {
    return TryAcquireSRWLockShared(&Lock) != 0;
  }

  void unlock_shared() noexcept {
    ReleaseSRWLockShared(&Lock);
  }

private:
  SRWLOCK Lock = SRWLOCK_INIT;
};
#else
using SharedMutex = std::shared_mutex;
#endif
} // namespace FEX::Windows
