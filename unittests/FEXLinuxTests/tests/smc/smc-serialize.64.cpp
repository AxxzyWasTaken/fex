// SPDX-License-Identifier: MIT
// After another thread changed code, x86 runs the new code from the next serializing instruction on. On Linux, the return from a signal
// handler is one, too. That has to hold for a thread that is in the middle of the changed code.

#include <atomic>
#include <cpuid.h>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <sys/mman.h>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace {
constexpr size_t PAGE = 4096;

struct SharedFlags {
  std::atomic<uint32_t> Waiting;
  std::atomic<uint32_t> Written;
};

uint8_t* AllocateCode() {
  auto Page = static_cast<uint8_t*>(mmap(nullptr, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  REQUIRE(Page != MAP_FAILED);
  memset(Page, 0xCC, PAGE);
  return Page;
}

// Waits until SharedFlags::Written is set, runs Event, and returns Value
struct WaitingCode {
  uint8_t* Page = AllocateCode();
  uint8_t* Function;
  uint32_t* Value;

  explicit WaitingCode(std::vector<uint8_t> Event) {
    std::vector<uint8_t> Code {
      0x53,                               // push rbx
      0xC7, 0x07, 0x01, 0x00, 0x00, 0x00, // mov dword ptr [rdi], 1
      0xF3, 0x90,                         // pause
      0x83, 0x7F, 0x04, 0x00,             // cmp dword ptr [rdi + 4], 0
      0x74, 0xF8,                         // je -8
    };
    Code.insert(Code.end(), Event.begin(), Event.end());
    Code.push_back(0xB8); // mov eax, 1
    const auto ValueOffset = Code.size();
    Code.insert(Code.end(), {
                              0x01,
                              0x00,
                              0x00,
                              0x00,
                              0x5B, // pop rbx
                              0xC3, // ret
                            });
    // The value has to be aligned to be written at once
    Function = Page + 1024 - ValueOffset % 4;
    memcpy(Function, Code.data(), Code.size());
    Value = reinterpret_cast<uint32_t*>(Function + ValueOffset);
    REQUIRE(reinterpret_cast<uintptr_t>(Value) % alignof(uint32_t) == 0);
  }

  ~WaitingCode() {
    munmap(Page, PAGE);
  }

  // Changes the value while another thread waits in front of it. Returns what that thread got.
  template<typename F>
  uint32_t Run(SharedFlags& Flags, F&& AfterWrite) {
    uint32_t Result = 0;
    std::thread Runner([&] { Result = reinterpret_cast<uint32_t (*)(SharedFlags*)>(Function)(&Flags); });
    while (!Flags.Waiting.load()) { }
    std::atomic_ref(*Value).store(2);
    AfterWrite(Runner);
    Runner.join();
    return Result;
  }
};

SharedFlags SignalFlags;
} // namespace

TEST_CASE("SMC serialize: CPUID") {
  WaitingCode Code({0x31, 0xC0, 0x0F, 0xA2}); // xor eax, eax; cpuid
  SharedFlags Flags {};
  CHECK(Code.Run(Flags, [&](std::thread&) { Flags.Written.store(1); }) == 2);
}

TEST_CASE("SMC serialize: SERIALIZE") {
  uint32_t EAX {}, EBX {}, ECX {}, EDX {};
  if (!__get_cpuid_count(7, 0, &EAX, &EBX, &ECX, &EDX) || !(EDX & (1U << 14))) {
    WARN("The CPU doesn't have SERIALIZE");
    return;
  }
  WaitingCode Code({0x0F, 0x01, 0xE8}); // serialize
  SharedFlags Flags {};
  CHECK(Code.Run(Flags, [&](std::thread&) { Flags.Written.store(1); }) == 2);
}

TEST_CASE("SMC serialize: Return from a signal handler") {
  // Only the handler lets the thread go on
  struct sigaction Action {}, Old {};
  SECTION("Plain") {
    Action.sa_handler = [](int) {
      SignalFlags.Written.store(1);
    };
  }
  SECTION("The handler serializes itself") {
    Action.sa_handler = [](int) {
      uint32_t EAX {}, EBX {}, ECX {}, EDX {};
      __cpuid(0, EAX, EBX, ECX, EDX);
      SignalFlags.Written.store(1);
    };
  }
  REQUIRE(sigaction(SIGUSR1, &Action, &Old) == 0);
  SignalFlags.Waiting.store(0);
  SignalFlags.Written.store(0);
  WaitingCode Code(std::vector<uint8_t> {});
  CHECK(Code.Run(SignalFlags, [](std::thread& Runner) { pthread_kill(Runner.native_handle(), SIGUSR1); }) == 2);
  sigaction(SIGUSR1, &Old, nullptr);
}
