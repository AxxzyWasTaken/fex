// SPDX-License-Identifier: MIT
#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdint>
#include <thread>

// While it exists, another thread changes these two bytes.
class BusyBytes final {
public:
  BusyBytes(uint8_t* First, uint8_t* Second)
    : Thread {[=, this] {
      while (!Stop) {
        __asm__ volatile("inc byte ptr [%0]; inc byte ptr [%1];" : : "r"(First), "r"(Second) : "memory", "cc");
      }
    }} {}
  ~BusyBytes() {
    Stop = true;
    Thread.join();
  }

private:
  std::atomic<bool> Stop {};
  std::thread Thread;
};

// ARM CPUs can't do an atomic across 16 bytes, so FEX emulates it with two stores.
TEST_CASE("lock cmpxchg of a word across 16 bytes, while another thread changes its upper byte") {
  alignas(64) static uint8_t Memory[32];
  auto Word = reinterpret_cast<uint16_t*>(Memory + 15);

  // Only this thread changes the lower byte. After a success, that has to be the new one.
  bool Lost {};
  int Successes {};
  {
    const BusyBytes Busy(Memory + 16, Memory + 17);
    for (int Tries = 0; Tries < 1'500'000 && !Lost; ++Tries) {
      uint16_t Expected = *const_cast<volatile uint16_t*>(Word);
      const uint8_t NewLower = Expected + 1;
      const uint16_t Desired = (Expected & 0xFF00) | NewLower;
      bool Success;
      __asm__ volatile("lock cmpxchg word ptr [%[Word]], %[Desired];"
                       "sete %[Success];"
                       : "+a"(Expected), [Success] "=q"(Success)
                       : [Word] "r"(Word), [Desired] "r"(Desired)
                       : "memory", "cc");
      Successes += Success;
      Lost = Success && *const_cast<volatile uint8_t*>(Memory + 15) != NewLower;
    }
  }
  CHECK_FALSE(Lost);
  CHECK(Successes > 0);
}
