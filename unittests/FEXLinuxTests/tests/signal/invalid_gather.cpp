#include "invalid_util.h"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <signal.h>

// Gathers need a SIB byte and three different registers, or they are invalid. FEX ran them, or read from a wrong address.

#define BYTES_(...) #__VA_ARGS__
#define BYTES(...) BYTES_(__VA_ARGS__)

constexpr uint32_t VALUE = 0x12345678;

// The address is in EAX or RAX, the index in xmm1, the mask in xmm7, and the destination is xmm4. Result is 0 if the gather didn't run.
#define RUN(...)                                                          \
  struct sigaction act {};                                                \
  act.sa_sigaction = CapturingHandler;                                    \
  act.sa_flags = SA_SIGINFO;                                              \
  sigaction(SIGILL, &act, nullptr);                                       \
  sigaction(SIGSEGV, &act, nullptr);                                      \
                                                                          \
  from_handler.reset();                                                   \
  capturing_handler_skip = sizeof((const unsigned char[]) {__VA_ARGS__}); \
  const uint32_t Value = VALUE;                                           \
  uint32_t Result = 0;                                                    \
  __asm volatile("pxor %%xmm1, %%xmm1; pxor %%xmm4, %%xmm4;"              \
                 "pcmpeqd %%xmm7, %%xmm7;"                                \
                 ".byte " BYTES(__VA_ARGS__) "; movd %%xmm4, %0"          \
                 : "=r"(Result)                                           \
                 : "a"(&Value)                                            \
                 : "xmm1", "xmm4", "xmm7", "memory");

#define TEST_INVALID(name, ...)            \
  TEST_CASE("Signals: Gather, " name) {    \
    RUN(__VA_ARGS__)                       \
    REQUIRE(from_handler.has_value());     \
    CHECK(from_handler->signal == SIGILL); \
    CHECK(Result == 0);                    \
  }

TEST_CASE("Signals: Gather, valid") {
  if (!__builtin_cpu_supports("avx2")) {
    SKIP("Needs avx2");
  }
  // vpgatherdd xmm4, [rax + xmm1], xmm7
  RUN(0xc4, 0xe2, 0x41, 0x90, 0x24, 0x08)
  CHECK(!from_handler.has_value());
  CHECK(Result == VALUE);
}

TEST_INVALID("no SIB byte", 0xc4, 0xe2, 0x41, 0x90, 0x20)
TEST_INVALID("no SIB byte, with a displacement", 0xc4, 0xe2, 0x41, 0x92, 0x60, 0x00)
TEST_INVALID("no SIB byte, with the address size prefix", 0x67, 0xc4, 0xe2, 0x41, 0x90, 0x20)
TEST_INVALID("register", 0xc4, 0xe2, 0x41, 0x90, 0xe0)
TEST_INVALID("destination and index", 0xc4, 0xe2, 0x41, 0x90, 0x0c, 0x08)
TEST_INVALID("destination and mask", 0xc4, 0xe2, 0x59, 0x90, 0x24, 0x08)
TEST_INVALID("index and mask", 0xc4, 0xe2, 0x71, 0x90, 0x24, 0x08)
// vgatherqpd ymm4, [rax + ymm1], ymm4
TEST_INVALID("destination and mask, 256 bits", 0xc4, 0xe2, 0xdd, 0x93, 0x24, 0x08)

#ifndef __x86_64__
// 16-bit addresses have no SIB byte. This is [si] and a byte that isn't a part of the instruction, so the handler skips both.
TEST_INVALID("16-bit address", 0x67, 0xc4, 0xe2, 0x41, 0x90, 0x24, 0x08)
#endif
