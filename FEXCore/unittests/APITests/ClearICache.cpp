// SPDX-License-Identifier: MIT
#include <CodeEmitter/Buffer.h>

#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <cstdint>

#if !defined(_WIN32) && (defined(__aarch64__) || defined(_M_ARM64))
#include <sys/mman.h>
#endif

using ARMEmitter::Detail::ComputeICacheMaintenancePlan;

namespace {
constexpr uint64_t MakeCTR(uint32_t IminLine, uint32_t DminLine, bool IDC, bool DIC) {
  return (static_cast<uint64_t>(IminLine & 0xFU)) | (static_cast<uint64_t>(DminLine & 0xFU) << 16) |
         (IDC ? (1ULL << 28) : 0ULL) | (DIC ? (1ULL << 29) : 0ULL);
}
} // namespace

TEST_CASE("ClearICache - CTR_EL0 plan decodes IDC, DIC, and cache-line sizes") {
  // Zero-length range is always a no-op.
  {
    const auto Plan = ComputeICacheMaintenancePlan(MakeCTR(4, 4, false, false), 0x1004, 0);
    CHECK_FALSE(Plan.NeedsDClean);
    CHECK_FALSE(Plan.NeedsIInval);
    CHECK(Plan.End == 0);
  }

  // IDC=0, DIC=0 (64B D-line, 64B I-line), single 4-byte block-link patch.
  {
    const auto Plan = ComputeICacheMaintenancePlan(MakeCTR(4, 4, false, false), 0x10003c, 4);
    CHECK(Plan.NeedsDClean);
    CHECK(Plan.NeedsIInval);
    CHECK(Plan.DLineSize == 64);
    CHECK(Plan.ILineSize == 64);
    CHECK(Plan.DStart == 0x100000);
    CHECK(Plan.IStart == 0x100000);
    CHECK(Plan.End == 0x100040);
  }

  // IDC=1, DIC=0 (128B D-line, 32B I-line), line-straddling range.
  {
    const auto Plan = ComputeICacheMaintenancePlan(MakeCTR(3, 5, true, false), 0x20007c, 16);
    CHECK_FALSE(Plan.NeedsDClean);
    CHECK(Plan.NeedsIInval);
    CHECK(Plan.DLineSize == 128);
    CHECK(Plan.ILineSize == 32);
    CHECK(Plan.DStart == 0x200000);
    CHECK(Plan.IStart == 0x200060);
    CHECK(Plan.End == 0x20008c);
  }

  // IDC=0, DIC=1 (64B D-line, 128B I-line).
  {
    const auto Plan = ComputeICacheMaintenancePlan(MakeCTR(5, 4, false, true), 0x300044, 64);
    CHECK(Plan.NeedsDClean);
    CHECK_FALSE(Plan.NeedsIInval);
    CHECK(Plan.DLineSize == 64);
    CHECK(Plan.ILineSize == 128);
    CHECK(Plan.DStart == 0x300040);
    CHECK(Plan.IStart == 0x300000);
    CHECK(Plan.End == 0x300084);
  }

  // IDC=1, DIC=1 (no explicit dc cvau / ic ivau loops needed).
  {
    const auto Plan = ComputeICacheMaintenancePlan(MakeCTR(4, 4, true, true), 0x400018, 4);
    CHECK_FALSE(Plan.NeedsDClean);
    CHECK_FALSE(Plan.NeedsIInval);
    CHECK(Plan.DLineSize == 64);
    CHECK(Plan.ILineSize == 64);
    CHECK(Plan.End == 0x40001c);
  }
}

#if !defined(_WIN32) && (defined(__aarch64__) || defined(_M_ARM64))
TEST_CASE("ClearICache - live 4-byte self-modifying ARM64 code patch") {
  constexpr size_t AllocSize = 65536;
  void* Page = ::mmap(nullptr, AllocSize, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE(Page != MAP_FAILED);

  auto* Code = static_cast<uint32_t*>(Page);
  constexpr uint32_t MovW0_1 = 0x52800020U; // mov w0, #1
  constexpr uint32_t MovW0_2 = 0x52800040U; // mov w0, #2
  constexpr uint32_t RetInst = 0xd65f03c0U; // ret

  Code[0] = MovW0_1;
  Code[1] = RetInst;
  ARMEmitter::Buffer::ClearICache(Code, 8);

  using FnType = uint32_t (*)();
  auto Fn = reinterpret_cast<FnType>(Code);
  CHECK(Fn() == 1U);

  // Patch the first 4-byte instruction in place (matching ExitFunctionLink's 4-byte ClearICache).
  std::atomic_ref<uint32_t>(Code[0]).store(MovW0_2, std::memory_order_relaxed);
  ARMEmitter::Buffer::ClearICache(&Code[0], 4);
  CHECK(Fn() == 2U);

  // Zero-length flush must be safe.
  ARMEmitter::Buffer::ClearICache(&Code[0], 0);
  CHECK(Fn() == 2U);

  REQUIRE(::munmap(Page, AllocSize) == 0);
}
#endif
