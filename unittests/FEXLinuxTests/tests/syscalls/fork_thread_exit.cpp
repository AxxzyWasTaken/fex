// SPDX-License-Identifier: MIT
// Forks while other threads start and end. The child uses threads too, so it hangs if it got a copy of a locked mutex.
#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cerrno>
#include <csignal>
#include <pthread.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {
void* Nothing(void*) {
  return nullptr;
}

bool RunThread() {
  pthread_t Thread;
  return pthread_create(&Thread, nullptr, Nothing, nullptr) == 0 && pthread_join(Thread, nullptr) == 0;
}
} // namespace

TEST_CASE("fork while other threads start and end") {
  std::atomic<bool> Stop {};
  std::atomic<int> Failed {};
  std::vector<std::thread> Threads;
  for (int i = 0; i < 3; ++i) {
    Threads.emplace_back([&] {
      while (!Stop) {
        Failed += !RunThread();
      }
    });
  }

  int Hung = 0, Wrong = 0;
  for (int i = 0; i < 150 && !Hung; ++i) {
    const pid_t Child = ::fork();
    if (Child == 0) {
      // Ends the child if it hangs.
      ::alarm(10);
      const bool Ok = RunThread() && RunThread();
      ::_exit(Ok ? 0 : 1);
    }
    int Status = -1;
    while (Child > 0 && ::waitpid(Child, &Status, 0) == -1 && errno == EINTR) { }
    Hung += Child > 0 && WIFSIGNALED(Status) && WTERMSIG(Status) == SIGALRM;
    Wrong += Status != 0;
  }

  Stop = true;
  for (auto& Thread : Threads) {
    Thread.join();
  }
  CHECK(Hung == 0);
  CHECK(Wrong == 0);
  CHECK(Failed == 0);
}
