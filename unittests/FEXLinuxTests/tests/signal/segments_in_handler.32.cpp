#include <catch2/catch_test_macros.hpp>

#include <asm/ldt.h>
#include <cstdint>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

// Linux starts a signal handler with the flat segment in DS and ES, and gives the interrupted code its own segments back. FS stays as it
// is. FEX started the handler with DS and ES of the interrupted code.

struct Segments {
  uint32_t DS, ES, FS;
  // What ES:&Values[0] reads
  uint32_t Value;
};

static uint32_t Values[2] = {1, 2};
static Segments InHandler;

static void Handler(int) {
  Segments S;
  __asm volatile("mov %%ds, %0; mov %%es, %1; mov %%fs, %2; mov %%es:(%4), %3; push %%ss; pop %%es"
                 : "=&r"(S.DS), "=&r"(S.ES), "=&r"(S.FS), "=&r"(S.Value)
                 : "r"(&Values[0]));
  InHandler = S;
}

static uint32_t CreateSegment(uint32_t Base) {
  struct user_desc Desc {};
  Desc.entry_number = -1;
  Desc.base_addr = Base;
  Desc.limit = 0xfffff;
  Desc.seg_32bit = 1;
  Desc.limit_in_pages = 1;
  Desc.useable = 1;
  REQUIRE(syscall(SYS_set_thread_area, &Desc) == 0);
  return Desc.entry_number * 8 + 3;
}

TEST_CASE("Signals: DS and ES in a handler") {
  // DS has the base 0 as well, because the compiler's code uses it. With ES, the address of the first value is the second one.
  const uint32_t DS = CreateSegment(0);
  const uint32_t ES = CreateSegment(sizeof(Values[0]));
  uint32_t Flat {};
  __asm volatile("mov %%ss, %0" : "=r"(Flat));

  // With and without SA_SIGINFO, the frame is a different one.
  for (const int Flags : {0, SA_SIGINFO}) {
    struct sigaction act {};
    act.sa_handler = Handler;
    act.sa_flags = Flags;
    REQUIRE(sigaction(SIGTRAP, &act, nullptr) == 0);

    InHandler = {};
    Segments After {};
    uint32_t Out[2];
    __asm volatile("push %%fs; mov %[ds], %%ds; mov %[es], %%es; mov %[es], %%fs; int3;"
                   "mov %%ds, %[ds]; mov %%es, %[es]; mov %%fs, %0; mov %%es:(%4), %1;"
                   "push %%ss; pop %%ds; push %%ss; pop %%es; pop %%fs"
                   : "=&r"(Out[0]), "=&r"(Out[1]), [ds] "=&r"(After.DS), [es] "=&r"(After.ES)
                   : "r"(&Values[0]), "2"(DS), "3"(ES)
                   : "memory");
    After.FS = Out[0];
    After.Value = Out[1];

    CHECK((InHandler.DS & 0xffff) == (Flat & 0xffff));
    CHECK((InHandler.ES & 0xffff) == (Flat & 0xffff));
    CHECK((InHandler.FS & 0xffff) == ES);
    CHECK(InHandler.Value == Values[0]);

    CHECK((After.DS & 0xffff) == DS);
    CHECK((After.ES & 0xffff) == ES);
    CHECK((After.FS & 0xffff) == ES);
    CHECK(After.Value == Values[1]);
  }
}
