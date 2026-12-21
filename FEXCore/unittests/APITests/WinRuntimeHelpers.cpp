// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/WinRuntimeHelpers.h>

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <limits>
#include <map>
#include <vector>

using namespace FEXCore::WinRuntime;

TEST_CASE("WinRuntime: PE LoadConfig and volatile metadata bounds", "[WinRuntime]") {
  // Reject directory smaller than LoadConfig->Size field itself.
  CHECK_FALSE(IsLoadConfigFieldPresent(0, 256, 120, 8));
  CHECK_FALSE(IsLoadConfigFieldPresent(3, 256, 120, 8));

  // Previously checked LoadConfig->Size <= FieldOffset, missing FieldSize and DirectorySize.
  CHECK_FALSE(IsLoadConfigFieldPresent(256, 120, 120, 8));
  CHECK_FALSE(IsLoadConfigFieldPresent(256, 124, 120, 8));
  CHECK_FALSE(IsLoadConfigFieldPresent(127, 256, 120, 8));
  CHECK(IsLoadConfigFieldPresent(128, 128, 120, 8));
  CHECK(IsLoadConfigFieldPresent(256, 128, 120, 8));

  // Address range checks: exact end boundary must succeed, overflow must fail.
  CHECK(IsAddressRangeWithinImage(0x10000, 0x20000, 0x1FFE0, 0x20));
  CHECK_FALSE(IsAddressRangeWithinImage(0x10000, 0x20000, 0x1FFE0, 0x21));
  CHECK_FALSE(IsAddressRangeWithinImage(0x10000, 0x20000, 0xFFFF, 0x10));
  CHECK_FALSE(IsAddressRangeWithinImage(0x10000, 0x20000, std::numeric_limits<uint64_t>::max() - 8, 16));
  CHECK_FALSE(IsAddressRangeWithinImage(0x20000, 0x10000, 0x15000, 8));

  // RVA range checks: exact end succeeds, overflow and OOB fail.
  CHECK(IsRvaRangeWithinImage(0x10000, 0xFF00, 0x100));
  CHECK_FALSE(IsRvaRangeWithinImage(0x10000, 0xFF00, 0x101));
  CHECK_FALSE(IsRvaRangeWithinImage(0x10000, 0x10001, 0));
  CHECK_FALSE(IsRvaRangeWithinImage(0x10000, std::numeric_limits<uint64_t>::max() - 4, 8));
}

TEST_CASE("WinRuntime: PE base relocation block parsing prevents underflow and OOB", "[WinRuntime]") {
  uint32_t EntryCount = 99;
  uint64_t NextOffset = 99;

  // Negative control: TotalSize < 8 previously underflowed Begin + Size - 8.
  CHECK_FALSE(ParseRelocationBlockHeader(0, 0, 8, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(0, 4, 8, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(0, 7, 8, EntryCount, NextOffset));

  // Zero or undersized SizeOfBlock (< 8) must terminate cleanly.
  CHECK_FALSE(ParseRelocationBlockHeader(0, 64, 0, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(0, 64, 4, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(0, 64, 7, EntryCount, NextOffset));

  // Oversized SizeOfBlock past directory end must fail.
  CHECK_FALSE(ParseRelocationBlockHeader(0, 16, 20, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(12, 16, 8, EntryCount, NextOffset));
  CHECK_FALSE(ParseRelocationBlockHeader(0, 16, std::numeric_limits<uint32_t>::max(), EntryCount, NextOffset));

  // Exact empty header block (SizeOfBlock == 8) at end of table.
  REQUIRE(ParseRelocationBlockHeader(0, 8, 8, EntryCount, NextOffset));
  CHECK(EntryCount == 0);
  CHECK(NextOffset == 8);

  // Normal multi-entry block.
  REQUIRE(ParseRelocationBlockHeader(0, 24, 16, EntryCount, NextOffset));
  CHECK(EntryCount == 4);
  CHECK(NextOffset == 16);

  // Odd trailing byte in SizeOfBlock: floor((13 - 8) / 2) = 2 entries, advances to exact SizeOfBlock.
  REQUIRE(ParseRelocationBlockHeader(0, 24, 13, EntryCount, NextOffset));
  CHECK(EntryCount == 2);
  CHECK(NextOffset == 13);
}

TEST_CASE("WinRuntime: overlapping image unmap collection", "[WinRuntime]") {
  struct DummySection {
    uint64_t EndVA;
  };
  std::map<uint64_t, DummySection> Images {
    {0x100000, {0x120000}},
    {0x200000, {0x250000}},
    {0x300000, {0x310000}},
  };
  auto GetEnd = [](const DummySection& S) { return S.EndVA; };
  std::vector<uint64_t> Keys;

  // Exact base match.
  CollectOverlappingImageKeys(Images, 0x200000, 0x50000, GetEnd, Keys);
  REQUIRE(Keys == std::vector<uint64_t> {0x200000});

  // Interior address with Size == 0 (Windows NtUnmapViewOfSection accepts interior addresses).
  CollectOverlappingImageKeys(Images, 0x223456, 0, GetEnd, Keys);
  REQUIRE(Keys == std::vector<uint64_t> {0x200000});

  // Interior address with non-zero size spanning two images.
  CollectOverlappingImageKeys(Images, 0x110000, 0x150000, GetEnd, Keys);
  REQUIRE(Keys == std::vector<uint64_t> {0x100000, 0x200000});

  // Gap between images produces no keys.
  CollectOverlappingImageKeys(Images, 0x120000, 0x10000, GetEnd, Keys);
  CHECK(Keys.empty());

  // Overflowing unmap size saturates to UINT64_MAX instead of wrapping.
  CollectOverlappingImageKeys(Images, 0x240000, std::numeric_limits<uint64_t>::max(), GetEnd, Keys);
  REQUIRE(Keys == std::vector<uint64_t> {0x200000, 0x300000});
}

TEST_CASE("WinRuntime: OvercommitTracker interval and commit size helpers", "[WinRuntime]") {
  uint64_t End = 0;
  CHECK_FALSE(TryMakeOvercommitInterval(0x1000, 0, End));
  CHECK_FALSE(TryMakeOvercommitInterval(std::numeric_limits<uint64_t>::max() - 0xFFF, 0x2000, End));
  REQUIRE(TryMakeOvercommitInterval(0x10000, 0x4000, End));
  CHECK(End == 0x14000);

  size_t CommitSize = 0;
  CHECK_FALSE(ComputeWineOvercommitSize(0x20000, 0x10000, 0x1000, CommitSize));
  CHECK_FALSE(ComputeWineOvercommitSize(0x10000, 0x10000, 0, CommitSize));
  CHECK_FALSE(ComputeWineOvercommitSize(0x10000, 0x20000, std::numeric_limits<size_t>::max(), CommitSize));
  REQUIRE(ComputeWineOvercommitSize(0x10000, 0x18000, 0x4000, CommitSize));
  CHECK(CommitSize == 0xC000);

  uint64_t Aligned = 0;
  constexpr uint64_t PageMask = ~0xFFFULL;
  CHECK_FALSE(ComputeNativeOvercommitSize(0x2000, 0x2000, PageMask, 65536, Aligned, CommitSize));
  CHECK_FALSE(ComputeNativeOvercommitSize(0x2000, 0x1000, PageMask, 65536, Aligned, CommitSize));
  // Unaligned fault inside 4 KiB page still commits the full page (not truncated to 1 byte).
  REQUIRE(ComputeNativeOvercommitSize(0x1FFF, 0x2000, PageMask, 65536, Aligned, CommitSize));
  CHECK(Aligned == 0x1000);
  CHECK(CommitSize == 0x1000);
  // Clamps to MaxFaultCommitSize.
  REQUIRE(ComputeNativeOvercommitSize(0x1234, 0x100000, PageMask, 65536, Aligned, CommitSize));
  CHECK(Aligned == 0x1000);
  CHECK(CommitSize == 65536);
}

TEST_CASE("WinRuntime: TLS slot and VirtualAlloc2 parameter validation", "[WinRuntime]") {
  CHECK(IsValidTlsSlot(0));
  CHECK(IsValidTlsSlot(63));
  CHECK_FALSE(IsValidTlsSlot(64));
  CHECK_FALSE(IsValidTlsSlot(0xFFFFFFFFU));

  int DummyParam = 0;
  CHECK(ValidateVirtualAlloc2Params(nullptr, 0));
  CHECK(ValidateVirtualAlloc2Params(&DummyParam, 1));
  CHECK(ValidateVirtualAlloc2Params(&DummyParam, MAX_EXTENDED_PARAMETERS));
  CHECK_FALSE(ValidateVirtualAlloc2Params(nullptr, 1));
  CHECK_FALSE(ValidateVirtualAlloc2Params(&DummyParam, MAX_EXTENDED_PARAMETERS + 1));
  CHECK_FALSE(ValidateVirtualAlloc2Params(&DummyParam, std::numeric_limits<uint32_t>::max()));
}

TEST_CASE("WinRuntime: MultiByte/WideChar argument validation", "[WinRuntime]") {
  uint32_t SrcBytes = 0;
  char NarrowBuf[16] = "hello";
  uint16_t WideBuf[16] = {'h', 'i', 0};

  // MultiByteToWideChar negative controls.
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(nullptr, -1, WideBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(NarrowBuf, 0, WideBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(NarrowBuf, -2, WideBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(NarrowBuf, 5, WideBuf, -1, SrcBytes));
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(NarrowBuf, 5, nullptr, 4, SrcBytes));
  CHECK_FALSE(ValidateMultiByteToWideCharArgs(NarrowBuf, 5, NarrowBuf, 4, SrcBytes));

  REQUIRE(ValidateMultiByteToWideCharArgs(NarrowBuf, -1, nullptr, 0, SrcBytes));
  CHECK(SrcBytes == 6);
  REQUIRE(ValidateMultiByteToWideCharArgs(NarrowBuf, 3, WideBuf, 16, SrcBytes));
  CHECK(SrcBytes == 3);

  // WideCharToMultiByte negative controls.
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(static_cast<const uint16_t*>(nullptr), -1, NarrowBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(WideBuf, 0, NarrowBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(WideBuf, -5, NarrowBuf, 16, SrcBytes));
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(WideBuf, 2, NarrowBuf, -1, SrcBytes));
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(WideBuf, 2, nullptr, 8, SrcBytes));
  CHECK_FALSE(ValidateWideCharToMultiByteArgs(WideBuf, 2, WideBuf, 8, SrcBytes));

  REQUIRE(ValidateWideCharToMultiByteArgs(WideBuf, -1, nullptr, 0, SrcBytes));
  CHECK(SrcBytes == 6); // 3 UTF-16 code units * 2 bytes
  REQUIRE(ValidateWideCharToMultiByteArgs(WideBuf, 2, NarrowBuf, 16, SrcBytes));
  CHECK(SrcBytes == 4);
}

TEST_CASE("WinRuntime: PEB UTF-16 environment sizing and case-insensitive lookup", "[WinRuntime]") {
  uint32_t Bytes = 99;
  CHECK_FALSE(MeasureUtf16EnvironmentBytes(static_cast<const uint16_t*>(nullptr), Bytes));
  CHECK(Bytes == 0);

  // Single-NUL empty environment block must not read index 1.
  const uint16_t SingleNul[1] = {0};
  REQUIRE(MeasureUtf16EnvironmentBytes(SingleNul, Bytes));
  CHECK(Bytes == 0);

  // Standard double-NUL terminated block: "A=1\0B=23\0\0" = 10 UTF-16 code units = 20 bytes.
  const uint16_t EnvW[] = {'A', '=', '1', 0, 'B', '=', '2', '3', 0, 0};
  REQUIRE(MeasureUtf16EnvironmentBytes(EnvW, Bytes));
  CHECK(Bytes == 20);

  // LookupEnvValue: null/empty guards + case-insensitive ASCII matching.
  const char EnvBlock[] = "LocalAppData=C:\\Users\\Test\\AppData\\Local\0PATH=C:\\Win\0\0";
  CHECK(LookupEnvValue(nullptr, "PATH") == nullptr);
  CHECK(LookupEnvValue(EnvBlock, nullptr) == nullptr);
  CHECK(LookupEnvValue(EnvBlock, "") == nullptr);
  CHECK(LookupEnvValue("", "PATH") == nullptr);

  const char* Val1 = LookupEnvValue(EnvBlock, "LOCALAPPDATA");
  REQUIRE(Val1 != nullptr);
  CHECK(std::string_view(Val1) == "C:\\Users\\Test\\AppData\\Local");

  const char* Val2 = LookupEnvValue(EnvBlock, "path");
  REQUIRE(Val2 != nullptr);
  CHECK(std::string_view(Val2) == "C:\\Win");

  CHECK(LookupEnvValue(EnvBlock, "LOC") == nullptr);
  CHECK(LookupEnvValue(EnvBlock, "LOCALAPPDATA_EXTRA") == nullptr);
}
