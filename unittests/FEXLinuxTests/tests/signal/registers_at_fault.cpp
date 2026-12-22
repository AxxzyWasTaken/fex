#include <catch2/catch_test_macros.hpp>

#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>

// A signal handler must see the registers from before the instruction that faulted: nothing that a later instruction writes, and everything
// that an earlier one wrote.

#ifdef __x86_64__
#define REG_INDEX REG_RDI
#define SI "rsi"
#else
#define REG_INDEX REG_EDI
#define SI "esi"
#endif

static constexpr size_t PageSize = 4096;
static uint8_t* Page;
static volatile int Faults;
static volatile uint32_t EDI;
static volatile uint32_t XMM2;

static void Handler(int, siginfo_t*, void* Context) {
  const auto& MContext = static_cast<ucontext_t*>(Context)->uc_mcontext;
  ++Faults;
  EDI = MContext.gregs[REG_INDEX];

  // In a 32-bit frame, the FXSAVE image follows the 112 bytes of the FSAVE image.
  const size_t FXSaveOffset = sizeof(void*) == 8 ? 0 : 112;
  uint32_t Value;
  memcpy(&Value, reinterpret_cast<const uint8_t*>(MContext.fpregs) + FXSaveOffset + 160 + 2 * 16, sizeof(Value));
  XMM2 = Value;

  mprotect(Page, PageSize, PROT_READ | PROT_WRITE);
}

// Runs the code with EAX = 5, EDI = 0x1111, XMM2 = 0x2222 and Page, which faults once, in ESI. The page before it can be written.
#define RUN(Code)                                                                                                                       \
  []() __attribute__((noinline)) {                                                                                                      \
    void* Address = Page;                                                                                                               \
    Faults = 0;                                                                                                                         \
    REQUIRE(mprotect(Page, PageSize, PROT_NONE) == 0);                                                                                  \
    __asm volatile("mov edi, 0x2222; movd xmm2, edi; mov edi, 0x1111; mov eax, 5; jmp 1f; 1:" Code                                      \
                   : "+S"(Address)::"eax", "ecx", "edx", "edi", "cc", "memory", "xmm0", "xmm1", "xmm2");                                \
    CHECK(Faults == 1);                                                                                                                 \
  }()

TEST_CASE("Signals: registers in the frame of a fault") {
  void* Pages = mmap(nullptr, PageSize * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE(Pages != MAP_FAILED);
  Page = static_cast<uint8_t*>(Pages) + PageSize;

  struct sigaction act {};
  act.sa_sigaction = Handler;
  act.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &act, nullptr);

  // Later writes of a value that is already known before the fault
  RUN("mov dword ptr [" SI " - 16], 0; mov ecx, [" SI "]; mov edi, 0;");
  CHECK(EDI == 0x1111);
  RUN("mov dword ptr [" SI " - 16], 0x1234567; mov [" SI "], eax; mov edi, 0x1234567;");
  CHECK(EDI == 0x1111);
  RUN("mov ecx, 0x1234567; add ecx, [" SI "]; mov edi, 0x1234567;");
  CHECK(EDI == 0x1111);
  RUN("shl dword ptr [" SI "], 3; mov edi, 3;");
  CHECK(EDI == 0x1111);
  RUN("lea ecx, [eax + eax * 2]; mov edx, [" SI "]; mov edi, ecx;");
  CHECK(EDI == 0x1111);
  RUN("movd xmm0, eax; paddd xmm0, xmm0; mov edx, [" SI "]; movdqa xmm2, xmm0;");
  CHECK(XMM2 == 0x2222);

  // Earlier writes of a register that the instruction overwrites
  RUN("mov edi, eax; mov edi, [" SI "];");
  CHECK(EDI == 5);
  RUN("movd xmm0, eax; movdqa xmm2, xmm0; movdqu xmm2, [" SI "];");
  CHECK(XMM2 == 5);

  if (__builtin_cpu_supports("avx2")) {
    // The upper half of YMM0 is known before the fault, and the lower half of YMM2 gets the same value after it.
    RUN("vmovd xmm0, eax; vpbroadcastd ymm0, xmm0; jmp 2f; 2: vmovdqu [" SI " - 32], ymm0; mov ecx, [" SI "]; vperm2i128 ymm2, ymm0, ymm0, 1;"
        "vzeroupper;");
    CHECK(XMM2 == 0x2222);
  }

  munmap(Pages, PageSize * 2);
}
