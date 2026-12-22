// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include <FEXCore/Utils/X32ThreadSignalTimeHelpers.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

using namespace FEXCore::Utils::X32Compat;

TEST_CASE("X32Compat: TLS entry_number bounds prevent GDT OOB indexing") {
  CHECK(IsAllocateX32TLSEntry(static_cast<uint32_t>(-1)));
  CHECK_FALSE(IsAllocateX32TLSEntry(0));
  CHECK_FALSE(IsAllocateX32TLSEntry(12));
  CHECK_FALSE(IsAllocateX32TLSEntry(static_cast<uint32_t>(-2)));

  CHECK(IsValidX32TLSEntry(12));
  CHECK(IsValidX32TLSEntry(13));
  CHECK(IsValidX32TLSEntry(14));

  // Entries outside [12, 15) must be rejected with -EINVAL rather than indexing GDT OOB.
  CHECK_FALSE(IsValidX32TLSEntry(0));
  CHECK_FALSE(IsValidX32TLSEntry(6));
  CHECK_FALSE(IsValidX32TLSEntry(11));
  CHECK_FALSE(IsValidX32TLSEntry(15));
  CHECK_FALSE(IsValidX32TLSEntry(32));
  CHECK_FALSE(IsValidX32TLSEntry(100));
  CHECK_FALSE(IsValidX32TLSEntry(0x7FFFFFFFU));
  CHECK_FALSE(IsValidX32TLSEntry(static_cast<uint32_t>(-2)));
  CHECK_FALSE(IsValidX32TLSEntry(static_cast<uint32_t>(-1)));
}

TEST_CASE("X32Compat: FutexOpTakesTimespec includes FUTEX_LOCK_PI2 and flag combinations") {
  CHECK(FutexOpTakesTimespec(FUTEX_WAIT));
  CHECK(FutexOpTakesTimespec(FUTEX_WAIT | FUTEX_PRIVATE_FLAG));
  CHECK(FutexOpTakesTimespec(FUTEX_LOCK_PI));
  CHECK(FutexOpTakesTimespec(FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG));
  CHECK(FutexOpTakesTimespec(X32FutexLockPI2));
  CHECK(FutexOpTakesTimespec(X32FutexLockPI2 | FUTEX_PRIVATE_FLAG));
  CHECK(FutexOpTakesTimespec(X32FutexLockPI2 | FUTEX_CLOCK_REALTIME));
  CHECK(FutexOpTakesTimespec(FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME));
  CHECK(FutexOpTakesTimespec(FUTEX_WAIT_REQUEUE_PI | FUTEX_PRIVATE_FLAG));

  // The Linux 7.3 flags must not hide the command either.
  CHECK(FutexOpTakesTimespec(FUTEX_WAIT | X32FutexRobustUnlock));
  CHECK(FutexOpTakesTimespec(FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG | X32FutexRobustList32));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_WAKE | X32FutexRobustUnlock));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG | X32FutexRobustUnlock | X32FutexRobustList32));

  // Ops whose timeout parameter is an integer count or unused must not be dereferenced as timespec32.
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_WAKE));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_WAKE | FUTEX_PRIVATE_FLAG));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_REQUEUE));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_CMP_REQUEUE));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_UNLOCK_PI));
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_TRYLOCK_PI));
  // Unknown upper bits must not be masked away to match FUTEX_WAIT.
  CHECK_FALSE(FutexOpTakesTimespec(FUTEX_WAIT | 0x800));
}

TEST_CASE("X32Compat: rt_sigtimedwait handles negative -errno results and optional null info") {
  // Negative -errno returns from GuestSigTimedWait (notably -EAGAIN, -EINTR, -EINVAL) must never write info.
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(-EAGAIN), true));
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(-EINTR), true));
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(-EINVAL), true));
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(-1), true));
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(0, true));

  // Optional null info pointer must not be written even when a valid signal number is returned.
  CHECK_FALSE(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(SIGUSR1), false));
  CHECK(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(SIGUSR1), true));
  CHECK(ShouldWriteSigTimedWaitInfo(static_cast<uint64_t>(SIGTERM), true));

  // Live kernel check: rt_sigtimedwait accepts nullptr info on timeout (EAGAIN).
  sigset_t Set {};
  sigemptyset(&Set);
  sigaddset(&Set, SIGUSR2);
  struct timespec ZeroTimeout {0, 0};
  errno = 0;
  const long Ret = ::syscall(SYS_rt_sigtimedwait, &Set, nullptr, &ZeroTimeout, sizeof(uint64_t));
  CHECK(Ret == -1);
  CHECK(errno == EAGAIN);
}

TEST_CASE("X32Compat: sleep remain and syscall out-param write guards match Linux ABI") {
  // TIMER_ABSTIME ignores remain completely.
  CHECK(ShouldUseSleepRemain(0, true));
  CHECK_FALSE(ShouldUseSleepRemain(0, false));
  CHECK_FALSE(ShouldUseSleepRemain(TIMER_ABSTIME, true));

  // Remain is written only when interrupted by EINTR and TIMER_ABSTIME is clear.
  CHECK(ShouldWriteSleepRemain(static_cast<uint64_t>(-1), EINTR, 0, true));
  CHECK_FALSE(ShouldWriteSleepRemain(0, 0, 0, true));
  CHECK_FALSE(ShouldWriteSleepRemain(0, EINTR, 0, true));
  CHECK_FALSE(ShouldWriteSleepRemain(static_cast<uint64_t>(-1), EINVAL, 0, true));
  CHECK_FALSE(ShouldWriteSleepRemain(static_cast<uint64_t>(-1), EINTR, TIMER_ABSTIME, true));
  CHECK_FALSE(ShouldWriteSleepRemain(static_cast<uint64_t>(-1), EINTR, 0, false));

  // wait4 populates rusage only when a child was actually reaped (Result > 0).
  CHECK(ShouldWriteWait4Rusage(1234));
  CHECK_FALSE(ShouldWriteWait4Rusage(0));
  CHECK_FALSE(ShouldWriteWait4Rusage(static_cast<uint64_t>(-1)));

  // waitid with WNOHANG and no waitable child returns 0 with si_pid == 0 and leaves rusage untouched.
  CHECK(ShouldWriteWaitidRusage(0, 1234, true));
  CHECK_FALSE(ShouldWriteWaitidRusage(0, 0, true));
  CHECK_FALSE(ShouldWriteWaitidRusage(0, 1234, false));
  CHECK_FALSE(ShouldWriteWaitidRusage(static_cast<uint64_t>(-1), 1234, true));

  // execve/execveat 32-bit pointer arrays must stay within the 4 GiB guest address space.
  CHECK(IsX32PtrArrayElemInBounds(0x10000, 0));
  CHECK(IsX32PtrArrayElemInBounds(0xFFFF'FFFCULL, 0));
  CHECK_FALSE(IsX32PtrArrayElemInBounds(0xFFFF'FFFCULL, 1));
  CHECK_FALSE(IsX32PtrArrayElemInBounds(0xFFFF'FFFDULL, 0));
  CHECK_FALSE(IsX32PtrArrayElemInBounds(0x1'0000'0000ULL, 0));
  CHECK_FALSE(IsX32PtrArrayElemInBounds(0x10000, ~size_t {0}));

  // Out-params on time/sched syscalls are written only on non-error return.
  CHECK(ShouldWriteOnSyscallSuccess(0, true));
  CHECK(ShouldWriteOnSyscallSuccess(1700000000ULL, true));
  CHECK_FALSE(ShouldWriteOnSyscallSuccess(0, false));
  CHECK_FALSE(ShouldWriteOnSyscallSuccess(static_cast<uint64_t>(-1), true));

  // Live kernel check: clock_gettime(CLOCK_MONOTONIC, nullptr) returns EFAULT,
  // and clock_nanosleep(TIMER_ABSTIME) ignores a bogus non-null remain pointer.
  errno = 0;
  CHECK(::syscall(SYS_clock_gettime, CLOCK_MONOTONIC, nullptr) == -1);
  CHECK(errno == EFAULT);

  struct timespec Now {};
  REQUIRE(::syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &Now) == 0);
  auto* BogusRemain = reinterpret_cast<struct timespec*>(0x1000);
  CHECK(::syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME, &Now, BogusRemain) == 0);
}
