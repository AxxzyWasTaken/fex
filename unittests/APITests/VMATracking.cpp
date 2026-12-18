// SPDX-License-Identifier: MIT
#include "LinuxSyscalls/SyscallsVMATracking.h"

#include <catch2/catch_test_macros.hpp>

#include <mutex>
#include <sys/mman.h>

TEST_CASE("VMATracking::ChangeProtectionFlags computes tail split file offset from split boundary") {
  FEX::HLE::VMATracking::VMATracking Tracking;
  std::unique_lock Lock(Tracking.Mutex);
  const auto RX = FEX::HLE::VMATracking::VMAProt::fromProt(PROT_READ | PROT_EXEC);
  const auto RW = FEX::HLE::VMATracking::VMAProt::fromProt(PROT_READ | PROT_WRITE);
  const auto Flags = FEX::HLE::VMATracking::VMAFlags::fromFlags(MAP_PRIVATE);

  // Two adjacent mappings with distinct file offsets:
  //   VMA 1: [0x10000, 0x12000) -> file offset 0x1000
  //   VMA 2: [0x12000, 0x16000) -> file offset 0x5000
  Tracking.TrackVMARange(nullptr, nullptr, 0x10000, 0x1000, 0x2000, Flags, RX);
  Tracking.TrackVMARange(nullptr, nullptr, 0x12000, 0x5000, 0x4000, Flags, RX);

  // mprotect [0x11000, 0x14000) to RW.
  // This exercises Merge strategy 4 on VMA 2 (Base < CurrentBase && Top < CurrentTop),
  // splitting VMA 2 into [0x12000, 0x14000) (RW, offset 0x5000) and tail [0x14000, 0x16000) (RX, offset 0x7000).
  Tracking.ChangeProtectionFlags(0x11000, 0x3000, RW);

  REQUIRE(Tracking.VMAs.size() == 4);

  auto It0 = Tracking.FindVMAEntry(0x10000);
  REQUIRE(It0 != Tracking.VMAs.end());
  CHECK(It0->second.Base == 0x10000);
  CHECK(It0->second.Length == 0x1000);
  CHECK(It0->second.Offset == 0x1000);
  CHECK(It0->second.Prot.All == RX.All);

  auto It1 = Tracking.FindVMAEntry(0x11000);
  REQUIRE(It1 != Tracking.VMAs.end());
  CHECK(It1->second.Base == 0x11000);
  CHECK(It1->second.Length == 0x1000);
  CHECK(It1->second.Offset == 0x2000);
  CHECK(It1->second.Prot.All == RW.All);

  auto It2 = Tracking.FindVMAEntry(0x12000);
  REQUIRE(It2 != Tracking.VMAs.end());
  CHECK(It2->second.Base == 0x12000);
  CHECK(It2->second.Length == 0x2000);
  CHECK(It2->second.Offset == 0x5000);
  CHECK(It2->second.Prot.All == RW.All);

  auto It3 = Tracking.FindVMAEntry(0x14000);
  REQUIRE(It3 != Tracking.VMAs.end());
  CHECK(It3->second.Base == 0x14000);
  CHECK(It3->second.Length == 0x2000);
  CHECK(It3->second.Offset == 0x7000);
  CHECK(It3->second.Prot.All == RX.All);
}
