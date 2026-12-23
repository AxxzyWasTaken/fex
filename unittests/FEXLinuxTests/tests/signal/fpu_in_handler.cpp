#include <catch2/catch_test_macros.hpp>

#include <cfloat>
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <ucontext.h>

// Linux starts a signal handler with the initial state of the FPU, whatever the interrupted code has set. That code gets its state back.

#ifndef REG_RIP
#define REG_RIP REG_EIP
#endif

#ifdef __x86_64__
#define ALL_XMM \
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"
#else
#define ALL_XMM "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"
#endif

constexpr uint32_t DefaultMXCSR = 0x1F80;
// Round up and flush to zero
constexpr uint32_t ChangedMXCSR = DefaultMXCSR | 0x4000 | 0x8000;

constexpr uint16_t DefaultFCW = 0x37F;
// Round up
constexpr uint16_t ChangedFCW = DefaultFCW | 0x800;
// One value on the stack, and C3 because it is zero
constexpr uint16_t ChangedFSW = (7 << 11) | (1 << 14);

struct FPU {
  uint32_t MXCSR;
  uint16_t FCW;
  uint16_t FSW;
  // 1.25 as an integer, from SSE2 and x87. This is 2 when rounding up.
  int Rounded;
  int X87Rounded;
  // Half of the smallest normal number. This is 0 with flush-to-zero.
  float Small;
};

[[gnu::always_inline]] static inline FPU GetFPU() {
  FPU Result;
  // First the registers, as the calculations set flags in them.
  __asm volatile("stmxcsr %0; fnstcw %1; fnstsw %2" : "=m"(Result.MXCSR), "=m"(Result.FCW), "=m"(Result.FSW));

  const double Value = 1.25;
  __asm volatile("cvtsd2si %0, %1" : "=r"(Result.Rounded) : "m"(Value));
  // Without a size for the operands, clang can't choose the instruction.
  __asm volatile("fld qword ptr [%0]; fistp dword ptr [%1]" : : "r"(&Value), "r"(&Result.X87Rounded) : "st", "memory");

  const float Smallest = FLT_MIN, Half = 0.5f;
  __asm volatile("movss xmm0, %1; mulss xmm0, %2; movss %0, xmm0" : "=m"(Result.Small) : "m"(Smallest), "m"(Half) : "xmm0");
  return Result;
}

static void SetMXCSR(uint32_t MXCSR) {
  __asm volatile("ldmxcsr %0" : : "m"(MXCSR));
}

static FPU InHandler;
static volatile bool Leave, RemoveFPU;
static sigjmp_buf LongJump;

static void Handler(int Signal, siginfo_t*, void* Context) {
  InHandler = GetFPU();
  if (Leave) {
    siglongjmp(LongJump, 1);
  }
  auto& MContext = static_cast<ucontext_t*>(Context)->uc_mcontext;
  if (Signal == SIGSEGV) {
    // Skip the hlt
    MContext.gregs[REG_RIP] += 1;
  }
  if (RemoveFPU) {
    MContext.fpregs = nullptr;
  }
}

static void SetHandlers() {
  struct sigaction Action {};
  Action.sa_sigaction = Handler;
  Action.sa_flags = SA_SIGINFO;
  REQUIRE(sigaction(SIGSEGV, &Action, nullptr) == 0);
  REQUIRE(sigaction(SIGUSR1, &Action, nullptr) == 0);
  InHandler = {};
  Leave = false;
  RemoveFPU = false;
}

static void CheckInitial(const FPU& State) {
  CHECK(State.MXCSR == DefaultMXCSR);
  CHECK(State.FCW == DefaultFCW);
  CHECK(State.FSW == 0);
  CHECK(State.Rounded == 1);
  CHECK(State.X87Rounded == 1);
  CHECK(State.Small == FLT_MIN / 2);
}

static void CheckHandler() {
  CheckInitial(InHandler);
}

TEST_CASE("Signals: FPU in the handler of a fault") {
  SetHandlers();

  __asm volatile("fninit; fldcw %0; fldz; ftst; ldmxcsr %1; hlt" : : "m"(ChangedFCW), "m"(ChangedMXCSR) : "memory");
  const auto After = GetFPU();
  __asm volatile("fninit; ldmxcsr %0" : : "m"(DefaultMXCSR));

  CheckHandler();
  CHECK(After.MXCSR == ChangedMXCSR);
  CHECK(After.FCW == ChangedFCW);
  CHECK(After.FSW == ChangedFSW);
  CHECK(After.Rounded == 2);
  CHECK(After.X87Rounded == 2);
  CHECK(After.Small == 0);
}

TEST_CASE("Signals: FPU after a handler that removes its state from the frame") {
  SetHandlers();
  RemoveFPU = true;

  uint32_t XMM[4] {1, 2, 3, 4};
  __asm volatile("fninit; fldcw %0; fldz; ftst; ldmxcsr %1; movups xmm1, [%2]; hlt; movups [%2], xmm1"
                 :
                 : "m"(ChangedFCW), "m"(ChangedMXCSR), "r"(XMM)
                 : "memory", ALL_XMM);
  const auto After = GetFPU();
  __asm volatile("fninit; ldmxcsr %0" : : "m"(DefaultMXCSR));

  // Linux doesn't keep the old state then, it starts from the initial one.
  CheckHandler();
  CheckInitial(After);
  for (uint32_t Value : XMM) {
    CHECK(Value == 0);
  }
}

TEST_CASE("Signals: MXCSR in the handler of a signal during a syscall") {
  SetHandlers();

  SetMXCSR(ChangedMXCSR);
  raise(SIGUSR1);
  const auto After = GetFPU();
  SetMXCSR(DefaultMXCSR);

  CheckHandler();
  CHECK(After.MXCSR == ChangedMXCSR);
  CHECK(After.Rounded == 2);
  CHECK(After.Small == 0);
}

TEST_CASE("Signals: MXCSR after a jump out of a handler") {
  SetHandlers();
  Leave = true;

  if (sigsetjmp(LongJump, 1) == 0) {
    SetMXCSR(ChangedMXCSR);
    __asm volatile("hlt" : : : "memory");
  }
  // longjmp doesn't change it
  const auto After = GetFPU();
  SetMXCSR(DefaultMXCSR);

  CheckHandler();
  CHECK((After.MXCSR & ~0x3F) == DefaultMXCSR);
  CHECK(After.Rounded == 1);
  CHECK(After.Small == FLT_MIN / 2);
}
