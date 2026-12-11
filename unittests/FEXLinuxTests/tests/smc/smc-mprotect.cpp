// mprotect has to drop translated code whenever a page in its range could run before or after the call: one that is
// executable, or readable under a READ_IMPLIES_EXEC persona. Each case below fails if one of those is missed.

#include <catch2/catch_test_macros.hpp>

#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/wait.h>
#include <unistd.h>

constexpr size_t Page = 4096;
constexpr int RX = PROT_READ | PROT_EXEC;
constexpr int RW = PROT_READ | PROT_WRITE;

static sigjmp_buf JumpBuffer;

static void SegvHandler(int) {
  siglongjmp(JumpBuffer, 1);
}

// Returns what the code at Code returns, or -1 if running it faults.
static int Call(uint8_t* Code) {
  struct sigaction Act {};
  Act.sa_handler = SegvHandler;
  sigaction(SIGSEGV, &Act, nullptr);
  if (sigsetjmp(JumpBuffer, 1)) {
    return -1;
  }
  return reinterpret_cast<int (*)()>(Code)();
}

// mov eax, Value; ret
static void Write(uint8_t* Code, uint8_t Value) {
  const uint8_t Inst[] = {0xB8, Value, 0, 0, 0, 0xC3};
  memcpy(Code, Inst, sizeof(Inst));
}

static uint8_t* Map(size_t Pages, int Prot = RW) {
  auto Code = static_cast<uint8_t*>(mmap(nullptr, Pages * Page, Prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
  REQUIRE(Code != MAP_FAILED);
  return Code;
}

TEST_CASE("mprotect: code rewritten while RW runs once RX again") {
  auto Code = Map(1);
  Write(Code, 1);
  mprotect(Code, Page, RX);
  CHECK(Call(Code) == 1);
  mprotect(Code, Page, RW);
  Write(Code, 2);
  mprotect(Code, Page, RX);
  CHECK(Call(Code) == 2);
  munmap(Code, Page);
}

TEST_CASE("mprotect: code made non-executable faults") {
  auto Code = Map(1);
  Write(Code, 1);
  mprotect(Code, Page, RX);
  CHECK(Call(Code) == 1);
  mprotect(Code, Page, PROT_READ);
  CHECK(Call(Code) == -1);
  munmap(Code, Page);
}

TEST_CASE("mprotect: a range over two mappings drops code of the second one") {
  auto Code = Map(2);
  Write(Code + Page, 1);
  mprotect(Code + Page, Page, RX);
  CHECK(Call(Code + Page) == 1);
  // Page 0 was never executable, page 1 was.
  mprotect(Code, 2 * Page, PROT_READ);
  CHECK(Call(Code + Page) == -1);
  munmap(Code, 2 * Page);
}

TEST_CASE("mprotect: an entry that faulted runs once its page is executable") {
  auto Code = Map(1);
  Write(Code, 3);
  CHECK(Call(Code) == -1);
  mprotect(Code, Page, RX);
  CHECK(Call(Code) == 3);
  munmap(Code, Page);
}

TEST_CASE("mprotect: an instruction that ran into a non-executable page runs once that page is executable") {
  auto Code = Map(2);
  // The immediate and the ret are on page 1.
  auto Entry = Code + Page - 3;
  Write(Entry, 4);
  mprotect(Code, Page, RX);
  CHECK(Call(Entry) == -1);
  mprotect(Code + Page, Page, RX);
  CHECK(Call(Entry) == 4);
  munmap(Code, 2 * Page);
}

TEST_CASE("mprotect: readable pages under READ_IMPLIES_EXEC") {
  // The persona stays with the process, so the other cases must not run under it.
  const pid_t Pid = fork();
  if (Pid == 0) {
    int Failed = 0;
    personality(READ_IMPLIES_EXEC);

    // A PROT_NONE entry faults, then runs once it is readable.
    auto Code = Map(1);
    Write(Code, 5);
    mprotect(Code, Page, PROT_NONE);
    Failed |= (Call(Code) != -1) << 0;
    mprotect(Code, Page, PROT_READ);
    Failed |= (Call(Code) != 5) << 1;

    // Readable code rewritten while RW runs once readable again.
    mprotect(Code, Page, RW);
    Write(Code, 6);
    mprotect(Code, Page, PROT_READ);
    Failed |= (Call(Code) != 6) << 2;
    _exit(Failed);
  }

  REQUIRE(Pid > 0);
  int Status {};
  REQUIRE(waitpid(Pid, &Status, 0) == Pid);
  REQUIRE(WIFEXITED(Status));
  CHECK(WEXITSTATUS(Status) == 0);
}
