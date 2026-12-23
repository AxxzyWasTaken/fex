#include <catch2/catch_test_macros.hpp>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/time.h>
#include <ucontext.h>
#include <unistd.h>

// ppoll, pselect and epoll_pwait can allow a signal that is blocked otherwise. Its handler has to run before they return.

static volatile int Calls;
static uint64_t MaskInFrame;

static void Handler(int, siginfo_t*, void* Context) {
  Calls = Calls + 1;
  // The kernel only has 64 bits
  memcpy(&MaskInFrame, &static_cast<ucontext_t*>(Context)->uc_sigmask, sizeof(MaskInFrame));
}

template<typename F>
static void Check(F&& Wait) {
  struct sigaction Action {};
  Action.sa_sigaction = Handler;
  Action.sa_flags = SA_SIGINFO;
  REQUIRE(sigaction(SIGUSR1, &Action, nullptr) == 0);
  REQUIRE(sigaction(SIGALRM, &Action, nullptr) == 0);

  sigset_t Blocked, Empty, Now;
  sigemptyset(&Empty);
  sigemptyset(&Blocked);
  sigaddset(&Blocked, SIGUSR1);
  sigaddset(&Blocked, SIGALRM);
  REQUIRE(sigprocmask(SIG_SETMASK, &Blocked, nullptr) == 0);

  // One time a signal that is there already, and one time a signal that arrives during the call.
  for (int Signal : {SIGUSR1, SIGALRM}) {
    CAPTURE(Signal);
    Calls = 0;
    MaskInFrame = 0;
    if (Signal == SIGUSR1) {
      raise(Signal);
      CHECK(Calls == 0);
    } else {
      itimerval Timer {};
      Timer.it_value.tv_usec = 50'000;
      REQUIRE(setitimer(ITIMER_REAL, &Timer, nullptr) == 0);
    }

    const timespec Timeout {.tv_sec = 10, .tv_nsec = 0};
    errno = 0;
    CHECK(Wait(&Timeout, &Empty) == -1);
    CHECK(errno == EINTR);
    CHECK(Calls == 1);

    // The old mask is in the frame, and back after the handler.
    CHECK((MaskInFrame & (1ULL << (Signal - 1))) != 0);
    REQUIRE(sigprocmask(SIG_SETMASK, nullptr, &Now) == 0);
    CHECK(sigismember(&Now, SIGUSR1) == 1);
    CHECK(sigismember(&Now, SIGALRM) == 1);
    REQUIRE(sigpending(&Now) == 0);
    CHECK(sigismember(&Now, Signal) == 0);
  }

  REQUIRE(sigprocmask(SIG_SETMASK, &Empty, nullptr) == 0);
  CHECK(Calls == 1);
}

TEST_CASE("Signals: Mask of ppoll") {
  Check([](const timespec* Timeout, const sigset_t* Mask) { return ppoll(nullptr, 0, Timeout, Mask); });
}

TEST_CASE("Signals: Mask of pselect") {
  Check([](const timespec* Timeout, const sigset_t* Mask) { return pselect(0, nullptr, nullptr, nullptr, Timeout, Mask); });
}

TEST_CASE("Signals: Mask of epoll_pwait") {
  const int FD = epoll_create1(0);
  REQUIRE(FD >= 0);
  Check([FD](const timespec* Timeout, const sigset_t* Mask) {
    epoll_event Event {};
    return epoll_pwait(FD, &Event, 1, static_cast<int>(Timeout->tv_sec * 1000), Mask);
  });
  close(FD);
}
