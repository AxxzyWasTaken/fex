// SPDX-License-Identifier: MIT
#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>

#ifndef _WIN32
#include <linux/futex.h>
#include <time.h>
#endif

namespace FEXCore::Utils::X32Compat {

// Host x86_64/arm64 Linux reserves 3 TLS GDT entries for 32-bit guests: 12, 13, 14.
inline constexpr uint32_t X32TLSEntryMin = 12;
inline constexpr uint32_t X32TLSEntryMax = 15; // exclusive

[[nodiscard]] constexpr bool IsValidX32TLSEntry(uint32_t Entry) {
  return Entry >= X32TLSEntryMin && Entry < X32TLSEntryMax;
}

[[nodiscard]] constexpr bool IsAllocateX32TLSEntry(uint32_t Entry) {
  return Entry == ~0U;
}

// Linux 5.14+ FUTEX_LOCK_PI2 (opcode 13) takes a struct timespec timeout argument
// just like FUTEX_WAIT / FUTEX_LOCK_PI / FUTEX_WAIT_BITSET / FUTEX_WAIT_REQUEUE_PI.
inline constexpr int X32FutexPrivateFlag = 128;
inline constexpr int X32FutexClockRealtime = 256;
// Linux 7.3+. Defined here because older kernel headers lack them, and FUTEX_CMD_MASK differs between header versions.
inline constexpr int X32FutexRobustUnlock = 512;
inline constexpr int X32FutexRobustList32 = 1024;
inline constexpr int X32FutexCmdMask = ~(X32FutexPrivateFlag | X32FutexClockRealtime | X32FutexRobustUnlock | X32FutexRobustList32);
inline constexpr int X32FutexWait = 0;
inline constexpr int X32FutexLockPI = 6;
inline constexpr int X32FutexWaitBitset = 9;
inline constexpr int X32FutexWaitRequeuePI = 11;
inline constexpr int X32FutexLockPI2 = 13;

#ifndef _WIN32
static_assert(FUTEX_PRIVATE_FLAG == X32FutexPrivateFlag);
static_assert(FUTEX_CLOCK_REALTIME == X32FutexClockRealtime);
#ifdef FUTEX_ROBUST_UNLOCK
static_assert(FUTEX_ROBUST_UNLOCK == X32FutexRobustUnlock);
#endif
#ifdef FUTEX_ROBUST_LIST32
static_assert(FUTEX_ROBUST_LIST32 == X32FutexRobustList32);
#endif
static_assert(FUTEX_WAIT == X32FutexWait);
static_assert(FUTEX_LOCK_PI == X32FutexLockPI);
static_assert(FUTEX_WAIT_BITSET == X32FutexWaitBitset);
static_assert(FUTEX_WAIT_REQUEUE_PI == X32FutexWaitRequeuePI);
#ifdef FUTEX_LOCK_PI2
static_assert(FUTEX_LOCK_PI2 == X32FutexLockPI2);
#endif
#endif

[[nodiscard]] constexpr bool FutexOpTakesTimespec(int FutexOp) {
  const int Cmd = FutexOp & X32FutexCmdMask;
  return Cmd == X32FutexWait || Cmd == X32FutexLockPI || Cmd == X32FutexLockPI2 ||
         Cmd == X32FutexWaitBitset || Cmd == X32FutexWaitRequeuePI;
}

// GuestSigTimedWait returns a positive signal number on success or -errno on error.
// The guest siginfo_t pointer is optional (may be null) and must only be written on success.
[[nodiscard]] constexpr bool ShouldWriteSigTimedWaitInfo(uint64_t Result, bool HasGuestInfo) {
  return HasGuestInfo && static_cast<int64_t>(Result) > 0;
}

// wait4 returns > 0 when a child state change was reaped, 0 for WNOHANG with no child,
// and -1 on error. Guest rusage is out-only and only populated when Result > 0.
[[nodiscard]] constexpr bool ShouldWriteWait4Rusage(uint64_t Result) {
  return static_cast<int64_t>(Result) > 0;
}

// waitid returns 0 on success. With WNOHANG and no waitable child, Linux leaves
// rusage untouched and zeroes siginfo_t (si_pid == 0). Passing a host siginfo_t
// unconditionally lets us detect whether a child was reported (si_pid != 0)
// before copying rusage back to the guest.
[[nodiscard]] constexpr bool ShouldWriteWaitidRusage(uint64_t Result, int32_t SiPid, bool HasGuestRusage) {
  return HasGuestRusage && Result == 0 && SiPid != 0;
}

inline constexpr uint64_t X32AddressSpaceLimit = 0x1'0000'0000ULL;

// Checks whether the Index-th 32-bit pointer entry of a guest pointer array
// (e.g. execve/execveat argv or envp) lies strictly within the 4 GiB x86-32
// address space without overflowing into host addresses.
[[nodiscard]] constexpr bool IsX32PtrArrayElemInBounds(uint64_t BaseAddr, size_t Index) {
  if (BaseAddr >= X32AddressSpaceLimit) {
    return false;
  }
  const uint64_t Remaining = X32AddressSpaceLimit - BaseAddr;
  return Index < (Remaining / sizeof(uint32_t));
}

// clock_nanosleep completely ignores remain when TIMER_ABSTIME is set.
[[nodiscard]] constexpr bool ShouldUseSleepRemain(int Flags, bool HasGuestRemain) {
#ifndef _WIN32
  return HasGuestRemain && (Flags & TIMER_ABSTIME) == 0;
#else
  return HasGuestRemain && (Flags & 1) == 0;
#endif
}

// nanosleep / clock_nanosleep only populate remain when interrupted by a signal (EINTR)
// and (for clock_nanosleep) TIMER_ABSTIME is not set.
[[nodiscard]] constexpr bool ShouldWriteSleepRemain(uint64_t Result, int SavedErrno, int Flags, bool HasGuestRemain) {
  return Result == static_cast<uint64_t>(-1) && SavedErrno == EINTR && ShouldUseSleepRemain(Flags, HasGuestRemain);
}

// Syscalls returning 0 on success and -1 on error should only write out-parameters on success.
[[nodiscard]] constexpr bool ShouldWriteOnSyscallSuccess(uint64_t Result, bool HasGuestOut) {
  return HasGuestOut && Result != static_cast<uint64_t>(-1);
}

} // namespace FEXCore::Utils::X32Compat
