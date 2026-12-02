// An asynchronous signal must see a RIP that matches the registers, wherever FEX takes it. The .NET GC relies on it: it
// suspends a thread from its signal handler, looks up which registers hold references at the frame's RIP and rewrites them.
//
// Each round writes a fresh chain of blocks, `mov esi, k; call <block k + 1>; ret`, so every call goes to a block that isn't
// linked yet, while another thread signals constantly. ESI then says exactly where the thread is: k - 1 at the entry of block
// k, k at its call, -1 once the chain unwinds and outside it.

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>

constexpr uint32_t Blocks = 400;
constexpr size_t BlockSize = 11; // mov esi, imm32 (5) + call rel32 (5) + ret (1)
constexpr size_t ChainSize = Blocks * BlockSize + 6;
constexpr int Rounds = 150;
// Natively a round takes microseconds and few signals land in it: keep going until enough did, within a bound.
constexpr int MinChecked = 50;
constexpr int MaxRounds = 50000;
constexpr uint32_t Outside = ~0U;

static volatile uintptr_t ChainBase;
static volatile int InCall;
static volatile int Checked;
static volatile int Bad;
static volatile uintptr_t BadIp;
static volatile uint32_t BadEsi;

static void Handler(int, siginfo_t*, void* Context) {
  if (!InCall) {
    return;
  }

  auto& Regs = static_cast<ucontext_t*>(Context)->uc_mcontext.gregs;
#ifdef __x86_64__
  const uintptr_t Ip = Regs[REG_RIP];
  const uint32_t Esi = Regs[REG_RSI];
#else
  const uintptr_t Ip = Regs[REG_EIP];
  const uint32_t Esi = Regs[REG_ESI];
#endif

  bool Ok = Esi == Outside;
  const uintptr_t Base = ChainBase;
  if (Ip >= Base && Ip < Base + ChainSize) {
    const size_t Offset = Ip - Base;
    const uint32_t Block = Offset / BlockSize;
    switch (Offset % BlockSize) {
    case 0: Ok = Esi == (Block == 0 ? Outside : Block - 1); break;
    case 5: Ok = Esi == (Block == Blocks ? Outside : Block); break;
    case 10: Ok = Esi == Outside; break;
    default: Ok = false; break; // Not an instruction boundary
    }
    Checked = Checked + 1;
  }

  if (!Ok) {
    if (Bad == 0) {
      BadIp = Ip;
      BadEsi = Esi;
    }
    Bad = Bad + 1;
  }
}

static void WriteChain(uint8_t* Code) {
  for (uint32_t k = 0; k < Blocks; k++) {
    uint8_t* Block = Code + k * BlockSize;
    Block[0] = 0xBE; // mov esi, imm32
    memcpy(&Block[1], &k, 4);
    Block[5] = 0xE8; // call rel32 to the next block
    const int32_t Rel = BlockSize - 10;
    memcpy(&Block[6], &Rel, 4);
    Block[10] = 0xC3; // ret
  }
  uint8_t* Last = Code + Blocks * BlockSize;
  Last[0] = 0xBE; // mov esi, -1
  memcpy(&Last[1], &Outside, 4);
  Last[5] = 0xC3; // ret
}

static void RunChain(uint8_t* Code) {
  // ESI is set before InCall, so that the handler never sees a stale ESI while InCall is set.
#ifdef __x86_64__
  __asm volatile(R"(
    mov esi, -1
    mov dword ptr [%[InCall]], 1
    sub rsp, 128
    call %[Code]
    add rsp, 128
    mov dword ptr [%[InCall]], 0
  )"
                 :
                 : [Code] "r"(Code), [InCall] "r"(&InCall)
                 : "memory", "cc", "rsi");
#else
  __asm volatile(R"(
    mov esi, -1
    mov dword ptr [%[InCall]], 1
    call %[Code]
    mov dword ptr [%[InCall]], 0
  )"
                 :
                 : [Code] "r"(Code), [InCall] "r"(&InCall)
                 : "memory", "cc", "esi");
#endif
}

TEST_CASE("Signals: RIP matches the registers when a block exit is being linked") {
  struct sigaction act {};
  act.sa_sigaction = Handler;
  act.sa_flags = SA_SIGINFO | SA_RESTART;
  REQUIRE(sigaction(SIGUSR1, &act, nullptr) == 0);

  const pid_t Tid = ::gettid();
  std::atomic<bool> Done {};
  std::thread Sender([&] {
    while (!Done) {
      tgkill(::getpid(), Tid, SIGUSR1);
      usleep(10);
    }
  });

  for (int Round = 0; Round < Rounds || (Checked < MinChecked && Round < MaxRounds); Round++) {
    // A new mapping each round, so FEX has to translate and link every block again.
    auto* Code = static_cast<uint8_t*>(mmap(nullptr, ChainSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(Code != MAP_FAILED);
    WriteChain(Code);
    ChainBase = reinterpret_cast<uintptr_t>(Code);
    RunChain(Code);
    ChainBase = 0;
    munmap(Code, ChainSize);
  }

  Done = true;
  Sender.join();

  INFO("Signals in the chain: " << Checked << ", mismatches: " << Bad << ", first at " << std::hex << BadIp << " with ESI " << BadEsi);
  // Without signals inside the chain the test shows nothing.
  CHECK(Checked >= MinChecked);
  CHECK(Bad == 0);
}
