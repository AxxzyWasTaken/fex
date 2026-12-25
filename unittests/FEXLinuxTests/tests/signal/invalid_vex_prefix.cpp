#include "invalid_util.h"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <signal.h>

// VEX has its own bits for what the prefixes 66, F2, F3 and REX mean. If one of them or LOCK is in front of it, the instruction is invalid.
// FEX ran it with all of them but LOCK.

#define VMOVD 0xc5, 0xf9, 0x7e, 0xc0      // vmovd eax, xmm0
#define ANDN 0xc4, 0xe2, 0x70, 0xf2, 0xc2 // andn eax, ecx, edx

#define BYTES_(...) #__VA_ARGS__
#define BYTES(...) BYTES_(__VA_ARGS__)

constexpr uint32_t ECX = 0x12345678;
constexpr uint32_t EDX = 0xffff0000;
constexpr uint32_t ANDN_RESULT = ~ECX & EDX;

// Result is 0 if the instruction didn't run.
#define RUN(...)                                                          \
  struct sigaction act {};                                                \
  act.sa_sigaction = CapturingHandler;                                    \
  act.sa_flags = SA_SIGINFO;                                              \
  sigaction(SIGILL, &act, nullptr);                                       \
                                                                          \
  from_handler.reset();                                                   \
  capturing_handler_skip = sizeof((const unsigned char[]) {__VA_ARGS__}); \
  uint32_t Result = 0;                                                    \
  /* movd xmm0, ecx */                                                    \
  __asm volatile(".byte 0x66, 0x0f, 0x6e, 0xc1, " BYTES(__VA_ARGS__) : "+a"(Result) : "c"(ECX), "d"(EDX) : "xmm0", "cc", "memory");

#define TEST_INVALID(name, ...)               \
  TEST_CASE("Signals: " name " before VEX") { \
    RUN(__VA_ARGS__)                          \
    REQUIRE(from_handler.has_value());        \
    CHECK(from_handler->signal == SIGILL);    \
    CHECK(Result == 0);                       \
  }

#define TEST_VALID(name, feature, expected, ...) \
  TEST_CASE("Signals: " name " before VEX") {    \
    if (!__builtin_cpu_supports(feature)) {      \
      SKIP("Needs " feature);                    \
    }                                            \
    RUN(__VA_ARGS__)                             \
    CHECK(!from_handler.has_value());            \
    CHECK(Result == (expected));                 \
  }

TEST_INVALID("LOCK (2 bytes)", 0xf0, VMOVD)
TEST_INVALID("66 (2 bytes)", 0x66, VMOVD)
TEST_INVALID("F2 (2 bytes)", 0xf2, VMOVD)
TEST_INVALID("F3 (2 bytes)", 0xf3, VMOVD)
TEST_INVALID("LOCK (3 bytes)", 0xf0, ANDN)
TEST_INVALID("66 (3 bytes)", 0x66, ANDN)
TEST_INVALID("F2 (3 bytes)", 0xf2, ANDN)
TEST_INVALID("F3 (3 bytes)", 0xf3, ANDN)
// Also if it isn't the last one
TEST_INVALID("66 and a segment", 0x66, 0x2e, VMOVD)

TEST_VALID("nothing (2 bytes)", "avx", ECX, VMOVD)
TEST_VALID("nothing (3 bytes)", "bmi", ANDN_RESULT, ANDN)
TEST_VALID("CS", "avx", ECX, 0x2e, VMOVD)
TEST_VALID("FS", "avx", ECX, 0x64, VMOVD)
TEST_VALID("the address size", "bmi", ANDN_RESULT, 0x67, ANDN)

#ifdef __x86_64__
TEST_INVALID("REX (2 bytes)", 0x40, VMOVD)
TEST_INVALID("REX.W (2 bytes)", 0x48, VMOVD)
TEST_INVALID("REX.B (3 bytes)", 0x41, ANDN)

// Only the last prefix can be REX. It's ignored in front of another one.
TEST_VALID("REX and a segment", "avx", ECX, 0x40, 0x2e, VMOVD)
TEST_VALID("REX.W and the address size", "bmi", ANDN_RESULT, 0x48, 0x67, ANDN)
#endif
