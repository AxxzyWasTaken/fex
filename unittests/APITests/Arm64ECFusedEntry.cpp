// SPDX-License-Identifier: MIT
#include "Interface/Core/Dispatcher/Arm64ECFastLeaves.h"

#include <CodeEmitter/Emitter.h>
#include <FEXCore/Core/Arm64ECEntryThunk.h>
#include <FEXCore/Core/CoreState.h>

#include <catch2/catch_test_macros.hpp>

#ifdef VIXL_SIMULATOR
#include <aarch64/decoder-aarch64.h>
#include <aarch64/simulator-aarch64.h>
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sys/mman.h>
#include <vector>

namespace {
using FEXCore::Arm64ECPureLeafSafety;
using FEXCore::Arm64ECStandardEntryThunkKind;
using FEXCore::IsUnmodifiedArm64ECFfs;
using FEXCore::ParsePeImageChpeDispatchRetRva;
using FEXCore::VerifyArm64ECEntryThunk;
using FEXCore::VerifyArm64ECPureLeafSafety;

// Helper to encode `adrp xRd, #page_delta` (PageDelta must be a multiple of 4096).
uint32_t EncodeAdrp(uint32_t Rd, int64_t PageDelta) {
  const int64_t Imm21 = PageDelta >> 12;
  const uint32_t Immlo = static_cast<uint32_t>(Imm21 & 3);
  const uint32_t Immhi = static_cast<uint32_t>((Imm21 >> 2) & 0x7FFFF);
  return 0x90000000U | (Immlo << 29U) | (Immhi << 5U) | (Rd & 0x1FU);
}

uint32_t EncodeLdrUImm64(uint32_t Rt, uint32_t Rn, uint32_t ByteOff) {
  return 0xF9400000U | (((ByteOff / 8U) & 0xFFFU) << 10U) | ((Rn & 0x1FU) << 5U) | (Rt & 0x1FU);
}

uint32_t EncodeLdpSImm64(uint32_t Rt, uint32_t Rt2, uint32_t Rn, int32_t ByteOff) {
  const uint32_t Imm7 = static_cast<uint32_t>((ByteOff / 8) & 0x7F);
  return 0xA9400000U | (Imm7 << 15U) | ((Rt2 & 0x1FU) << 10U) | ((Rn & 0x1FU) << 5U) | (Rt & 0x1FU);
}

uint32_t EncodeMovReg64(uint32_t Rd, uint32_t Rm) {
  return 0xAA0003E0U | ((Rm & 0x1FU) << 16U) | (Rd & 0x1FU);
}

uint32_t EncodeBr(uint32_t Rn) {
  return 0xD61F0000U | ((Rn & 0x1FU) << 5U);
}

std::vector<uint32_t> BuildStandardEntryThunk(uint64_t ThunkAddr, uint64_t GotSlotAddr, const std::vector<uint32_t>& ArgLoads, bool CopyRet,
                                              uint32_t AdrpReg, uint32_t DstReg, int MovRetPos = 0) {
  std::vector<uint32_t> Code = {
    0xADBA9FE6U, // stp q6,  q7,  [sp, #-176]!
    0xAD0127E8U, // stp q8,  q9,  [sp, #32]
    0xAD022FEAU, // stp q10, q11, [sp, #64]
    0xAD0337ECU, // stp q12, q13, [sp, #96]
    0xAD043FEEU, // stp q14, q15, [sp, #128]
    0xA90A7BFDU, // stp x29, x30, [sp, #160]
    0x910283FDU, // add x29, sp, #160
  };
  for (uint32_t W : ArgLoads) {
    Code.push_back(W);
  }
  Code.push_back(0xD63F0120U); // blr x9

  if (CopyRet && MovRetPos == 0) {
    Code.push_back(0xAA0003E8U); // mov x8, x0
  }
  const uint64_t AdrpPC = ThunkAddr + Code.size() * 4ULL;
  const int64_t PageDelta = static_cast<int64_t>((GotSlotAddr & ~0xFFFULL) - (AdrpPC & ~0xFFFULL));
  Code.push_back(EncodeAdrp(AdrpReg, PageDelta));
  if (CopyRet && MovRetPos == 1) {
    Code.push_back(0xAA0003E8U); // mov x8, x0
  }
  Code.push_back(EncodeLdrUImm64(DstReg, AdrpReg, static_cast<uint32_t>(GotSlotAddr & 0xFFFULL)));
  if (CopyRet && MovRetPos == 2) {
    Code.push_back(0xAA0003E8U); // mov x8, x0
  }

  Code.push_back(0xA94A7BFDU); // ldp x29, x30, [sp, #160]
  Code.push_back(0xAD443FEEU); // ldp q14, q15, [sp, #128]
  Code.push_back(0xAD4337ECU); // ldp q12, q13, [sp, #96]
  Code.push_back(0xAD422FEAU); // ldp q10, q11, [sp, #64]
  Code.push_back(0xAD4127E8U); // ldp q8,  q9,  [sp, #32]
  Code.push_back(0xACC59FE6U); // ldp q6,  q7,  [sp], #176
  Code.push_back(EncodeBr(DstReg));
  return Code;
}
} // namespace

TEST_CASE("Arm64ECEntryThunk - Verify all 10 standard LLVM and direct stack-arg shapes") {
  constexpr uint64_t ThunkAddr = 0x0000'0001'8001'2340ULL;
  constexpr uint64_t PosGotSlot = 0x0000'0001'8090'D458ULL;
  constexpr uint64_t NegGotSlot = 0x0000'0001'7FFF'0120ULL;

  struct CaseSpec {
    Arm64ECStandardEntryThunkKind Expected;
    std::vector<uint32_t> ArgLoads;
    bool CopyRet;
    uint32_t AdrpReg;
    uint32_t DstReg;
    uint64_t GotSlot;
    int MovRetPos;
  };

  const std::vector<CaseSpec> Cases = {
    // Real LLVM ARM64EC encodings observed in d3d12core.dll:
    {Arm64ECStandardEntryThunkKind::Void4, {}, false, 0, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int4, {}, true, 1, 1, PosGotSlot, 1},
    {Arm64ECStandardEntryThunkKind::Void5, {EncodeLdrUImm64(4, 4, 0x20)}, false, 0, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int5, {EncodeLdrUImm64(4, 4, 0x20)}, true, 1, 1, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Void6, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeMovReg64(4, 8)}, false, 0, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int6, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeMovReg64(4, 8)}, true, 1, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void7, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdrUImm64(6, 4, 0x30), EncodeMovReg64(4, 8)}, false, 0, 0, NegGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int7, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdrUImm64(6, 4, 0x30), EncodeMovReg64(4, 8)}, true, 1, 1, NegGotSlot, 1},
    {Arm64ECStandardEntryThunkKind::Void8, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdpSImm64(6, 7, 4, 0x30), EncodeMovReg64(4, 8)}, false, 0, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int8, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdpSImm64(6, 7, 4, 0x30), EncodeMovReg64(4, 8)}, true, 1, 1, PosGotSlot, 0},
    // Direct non-temp stack-arg shapes:
    {Arm64ECStandardEntryThunkKind::Int6, {EncodeLdpSImm64(4, 5, 4, 0x20)}, true, 16, 16, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int7, {EncodeLdrUImm64(6, 4, 0x30), EncodeLdpSImm64(4, 5, 4, 0x20)}, true, 16, 16, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void8, {EncodeLdpSImm64(6, 7, 4, 0x30), EncodeLdpSImm64(4, 5, 4, 0x20)}, false, 16, 16, NegGotSlot, 0},
    // Exact Wine / llvm-mingw ARM64EC encodings (`adrp x8; ldr x0/x1, [x8, #off]; mov x8, x0; ...; br x0/x1`):
    {Arm64ECStandardEntryThunkKind::Void4, {}, false, 8, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int4, {}, true, 8, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void5, {EncodeLdrUImm64(4, 4, 0x20)}, false, 8, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int5, {EncodeLdrUImm64(4, 4, 0x20)}, true, 8, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void6, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeMovReg64(4, 8)}, false, 8, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int6, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeMovReg64(4, 8)}, true, 8, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void7, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdrUImm64(6, 4, 0x30), EncodeMovReg64(4, 8)}, false, 8, 0, NegGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int7, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdrUImm64(6, 4, 0x30), EncodeMovReg64(4, 8)}, true, 8, 1, NegGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Void8, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdpSImm64(6, 7, 4, 0x30), EncodeMovReg64(4, 8)}, false, 8, 0, PosGotSlot, 0},
    {Arm64ECStandardEntryThunkKind::Int8, {EncodeLdpSImm64(8, 5, 4, 0x20), EncodeLdpSImm64(6, 7, 4, 0x30), EncodeMovReg64(4, 8)}, true, 8, 1, PosGotSlot, 2},
    // Scratch-base stack-arg shapes (`mov x16, x4; ldp/ldr ..., [x16, #0x20/0x30]`):
    {Arm64ECStandardEntryThunkKind::Int6, {EncodeMovReg64(16, 4), EncodeLdpSImm64(4, 5, 16, 0x20)}, true, 8, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Int7, {EncodeMovReg64(16, 4), EncodeLdpSImm64(4, 5, 16, 0x20), EncodeLdrUImm64(6, 16, 0x30)}, true, 8, 1, PosGotSlot, 2},
    {Arm64ECStandardEntryThunkKind::Int8, {EncodeMovReg64(16, 4), EncodeLdpSImm64(4, 5, 16, 0x20), EncodeLdpSImm64(6, 7, 16, 0x30)}, true, 8, 1, PosGotSlot, 2},
    // `mov x8, x0` before `adrp x0` is valid because `x0` is copied before clobber:
    {Arm64ECStandardEntryThunkKind::Int4, {}, true, 0, 0, PosGotSlot, 0},
  };

  for (const auto& C : Cases) {
    const auto Code = BuildStandardEntryThunk(ThunkAddr, C.GotSlot, C.ArgLoads, C.CopyRet, C.AdrpReg, C.DstReg, C.MovRetPos);
    const auto Res = VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr);
    CHECK(Res.Kind == C.Expected);
    CHECK(Res.GotSlotAddress == C.GotSlot);
    CHECK(Res.VerifiedBytes == Code.size() * sizeof(uint32_t));
  }
}

TEST_CASE("Arm64ECEntryThunk - Reject non-standard, float, sret, clobbered, and corrupt thunks") {
  constexpr uint64_t ThunkAddr = 0x0000'0001'8002'0000ULL;
  constexpr uint64_t GotSlot = 0x0000'0001'8090'D458ULL;

  // 1. Float/XMM stack arg load (`ldr d4, [x4, #0x20]` = 0xFD401084)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {0xFD401084U}, false, 0, 0);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 2. sret (`mov x8, x0` before `blr x9`)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {0xAA0003E8U}, false, 0, 0);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 3. Gap in stack args (loads x5 without x4)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {EncodeLdrUImm64(5, 4, 0x28)}, true, 1, 1);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 4. 9th arg offset [x4, #0x40]
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {EncodeLdrUImm64(4, 4, 0x40)}, true, 1, 1);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 5. Broken overwrite order (`ldp x4, x5, [x4, #0x20]; ldp x6, x7, [x4, #0x30]` clobbers x4 before 2nd load)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {EncodeLdpSImm64(4, 5, 4, 0x20), EncodeLdpSImm64(6, 7, 4, 0x30)}, true, 1, 1);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 6. `mov x8, x0` after `adrp x0` (clobbered return value!)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {}, true, 0, 0, /*MovRetPos=*/1);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 7. `mov x8, x0` after `ldr x8` (clobbered branch target!)
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {}, true, 1, 8, /*MovRetPos=*/2);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 8. Mismatched `br` register
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {}, false, 0, 0);
    Code.back() = EncodeBr(1);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
  // 9. Corrupt prologue or truncated buffer or misaligned ThunkAddr
  {
    auto Code = BuildStandardEntryThunk(ThunkAddr, GotSlot, {}, false, 0, 0);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size() - 1, ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr + 2).Kind == Arm64ECStandardEntryThunkKind::None);
    Code[0] ^= 1U;
    CHECK(VerifyArm64ECEntryThunk(Code.data(), Code.size(), ThunkAddr).Kind == Arm64ECStandardEntryThunkKind::None);
  }
}

TEST_CASE("Arm64ECEntryThunk - IsUnmodifiedArm64ECFfs validation") {
  auto MakeFFS = [](int32_t Rel32) {
    std::array<uint8_t, 14> Bytes = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5D, 0xE9, 0, 0, 0, 0};
    std::memcpy(Bytes.data() + 10, &Rel32, sizeof(Rel32));
    return Bytes;
  };

  uint64_t Target = 0;
  const auto PosBytes = MakeFFS(0x0012'3452);
  CHECK(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5000ULL, PosBytes.data(), Target));
  CHECK(Target == 0x0000'0001'807D'5000ULL + 14 + 0x0012'3452ULL);

  const auto NegBytes = MakeFFS(-0x0004'000E);
  CHECK(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5010ULL, NegBytes.data(), Target));
  CHECK(Target == 0x0000'0001'807D'5010ULL + 14 - 0x0004'000EULL);

  // Misaligned addresses rejected
  CHECK_FALSE(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5004ULL, PosBytes.data(), Target));
  CHECK_FALSE(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5008ULL, PosBytes.data(), Target));

  // Patched prefix rejected (Detours/overlay `e9` hook, `cc` int3, `90` nop)
  auto Patched = PosBytes;
  Patched[0] = 0xE9;
  CHECK_FALSE(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5000ULL, Patched.data(), Target));
  Patched[0] = 0xCC;
  CHECK_FALSE(IsUnmodifiedArm64ECFfs(0x0000'0001'807D'5000ULL, Patched.data(), Target));
}

TEST_CASE("Arm64ECEntryThunk - ParsePeImageChpeDispatchRetRva") {
  auto WriteU16 = [](std::vector<uint8_t>& Buf, size_t Off, uint16_t Val) {
    std::memcpy(Buf.data() + Off, &Val, sizeof(Val));
  };
  auto WriteU32 = [](std::vector<uint8_t>& Buf, size_t Off, uint32_t Val) {
    std::memcpy(Buf.data() + Off, &Val, sizeof(Val));
  };
  auto WriteU64 = [](std::vector<uint8_t>& Buf, size_t Off, uint64_t Val) {
    std::memcpy(Buf.data() + Off, &Val, sizeof(Val));
  };

  constexpr uint32_t PeOff = 0x80U;
  constexpr uint32_t OptOff = PeOff + 0x18U;
  constexpr uint32_t LoadCfgRva = 0x2000U;
  constexpr uint32_t ChpeRva = 0x2200U;
  constexpr uint32_t DispatchRetRva = 0x5018U;
  constexpr uint32_t ImageSize = 0x8000U;

  auto MakePeImage = [&](uint64_t ImageBase, uint32_t LoadCfgSize, uint32_t ChpeVersion) {
    std::vector<uint8_t> Img(ImageSize, 0);
    // DOS header
    WriteU16(Img, 0x00, 0x5A4DU);
    WriteU32(Img, 0x3C, PeOff);
    // NT signature + IMAGE_FILE_HEADER
    WriteU32(Img, PeOff + 0x00, 0x00004550U);
    WriteU16(Img, PeOff + 0x14, 0x00F0U); // SizeOfOptionalHeader (PE32+ standard 240B)
    // IMAGE_OPTIONAL_HEADER64
    WriteU16(Img, OptOff + 0x00, 0x020BU); // PE32+
    WriteU32(Img, OptOff + 0x38, ImageSize);
    WriteU32(Img, OptOff + 0x6C, 16U); // NumberOfRvaAndSizes
    // DataDirectory[10] = IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG
    WriteU32(Img, OptOff + 0x70 + 10U * 8U, LoadCfgRva);
    WriteU32(Img, OptOff + 0x70 + 10U * 8U + 4U, LoadCfgSize);
    // IMAGE_LOAD_CONFIG_DIRECTORY64
    WriteU32(Img, LoadCfgRva + 0x00, LoadCfgSize);
    WriteU64(Img, LoadCfgRva + 0xC8, ImageBase + ChpeRva);
    // IMAGE_ARM64EC_METADATA
    WriteU32(Img, ChpeRva + 0x00, ChpeVersion);
    WriteU32(Img, ChpeRva + 0x18, DispatchRetRva);
    return Img;
  };

  // 1. Valid Wine ARM64EC DLL (CHPE v2, LoadConfig 0x140, .data __os_arm64x_dispatch_ret slot).
  {
    constexpr uint64_t WineBase = 0x0000'6FFF'F000'0000ULL;
    const auto Img = MakePeImage(WineBase, 0x140U, 2U);
    uint32_t ParsedRva = 0;
    CHECK(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), WineBase, ParsedRva));
    CHECK(ParsedRva == DispatchRetRva);
    CHECK(WineBase + ParsedRva == WineBase + DispatchRetRva);
    CHECK(WineBase + ParsedRva != WineBase + DispatchRetRva + 8U);
  }

  // 2. Valid llvm-mingw ARM64EC DLL (CHPE v1, LoadConfig 0x138, relocated non-default base).
  {
    constexpr uint64_t RelocBase = 0x0000'7FFE'1234'0000ULL;
    const auto Img = MakePeImage(RelocBase, 0x138U, 1U);
    uint32_t ParsedRva = 0;
    CHECK(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), RelocBase, ParsedRva));
    CHECK(ParsedRva == DispatchRetRva);
  }

  // 3. Reject invalid DOS header, bad/small/wrapping e_lfanew, and null/zero args.
  {
    constexpr uint64_t Base = 0x0000'0001'8000'0000ULL;
    uint32_t ParsedRva = 0xDEADU;
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(nullptr, ImageSize, Base, ParsedRva));
    CHECK(ParsedRva == 0);

    auto Img = MakePeImage(Base, 0x140U, 2U);
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), 0, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU16(Img, 0x00, 0x4D5AU); // Wrong DOS magic
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, 0x3C, 0x20U); // e_lfanew overlaps DOS header
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, 0x3C, 0xFFFF'FF80U); // e_lfanew overflows 32-bit add
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, 0x3C, ImageSize - 0x40U); // NT header extends past image
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));
  }

  // 4. Reject invalid NT signature, PE32 (0x010B), small OptionalHeader, too few data directories, and bad LoadConfig directory.
  {
    constexpr uint64_t Base = 0x0000'0001'8000'0000ULL;
    uint32_t ParsedRva = 0;

    auto Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, PeOff + 0x00, 0x0000454EU); // Bad NT signature
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU16(Img, OptOff + 0x00, 0x010BU); // PE32 instead of PE32+
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU16(Img, PeOff + 0x14, 0x00C0U); // SizeOfOptionalHeader < 0xC8
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, OptOff + 0x6C, 10U); // NumberOfRvaAndSizes <= 10
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, OptOff + 0x70 + 10U * 8U, 0U); // Zero LoadConfig RVA
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, OptOff + 0x70 + 10U * 8U + 4U, 0xC8U); // LoadConfigDirSize < 0xD0
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, OptOff + 0x70 + 10U * 8U, ImageSize - 0x40U); // LoadConfig straddles SizeOfImage
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));
  }

  // 5. Reject short LoadConfig.Size, invalid CHPEMetadataPointer, CHPE Version == 0, and bad __os_arm64x_dispatch_ret RVA.
  {
    constexpr uint64_t Base = 0x0000'0001'8000'0000ULL;
    uint32_t ParsedRva = 0;

    auto Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, LoadCfgRva + 0x00, 0xC8U); // LoadConfig.Size < 0xD0
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU64(Img, LoadCfgRva + 0xC8, 0ULL); // Null CHPEMetadataPointer
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU64(Img, LoadCfgRva + 0xC8, Base); // CHPEMetadataPointer == ImageBase (RVA 0)
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU64(Img, LoadCfgRva + 0xC8, Base - 0x1000ULL); // Below ImageBase
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU64(Img, LoadCfgRva + 0xC8, Base + ImageSize - 0x10U); // CHPE metadata straddles SizeOfImage
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 0U); // Version == 0
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, ChpeRva + 0x18, 0U); // Zero dispatch_ret RVA
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, ChpeRva + 0x18, DispatchRetRva + 4U); // Misaligned (non-8B) dispatch_ret RVA
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));

    Img = MakePeImage(Base, 0x140U, 2U);
    WriteU32(Img, ChpeRva + 0x18, ImageSize - 4U); // dispatch_ret 8B slot extends past SizeOfImage
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), Img.size(), Base, ParsedRva));
  }

  // 6. Truncated buffer and fault-injecting ReadBytes callback failing at each of the 4 reads.
  {
    constexpr uint64_t Base = 0x0000'0001'8000'0000ULL;
    const auto Img = MakePeImage(Base, 0x140U, 2U);
    uint32_t ParsedRva = 0;

    // Truncated right before CHPE metadata ends.
    CHECK_FALSE(ParsePeImageChpeDispatchRetRva(Img.data(), ChpeRva + 0x18U, Base, ParsedRva));

    // Inject fault on each of the 4 sequential reads (0=DOS, 1=NT, 2=LoadConfig, 3=CHPE); succeed when FailOnRead == 4.
    for (int FailOnRead = 0; FailOnRead <= 4; ++FailOnRead) {
      int ReadIdx = 0;
      auto FaultingReader = [&](uint64_t Addr, void* Dst, size_t Len) -> bool {
        if (ReadIdx++ == FailOnRead) {
          return false;
        }
        if (Addr < Base || Addr - Base > Img.size() || Len > Img.size() - (Addr - Base)) {
          return false;
        }
        std::memcpy(Dst, Img.data() + (Addr - Base), Len);
        return true;
      };
      ParsedRva = 0xBADU;
      const bool Ok = ParsePeImageChpeDispatchRetRva(Base, FaultingReader, ParsedRva);
      if (FailOnRead < 4) {
        CHECK_FALSE(Ok);
        CHECK(ParsedRva == 0);
      } else {
        CHECK(Ok);
        CHECK(ParsedRva == DispatchRetRva);
      }
    }
  }
}

TEST_CASE("Arm64ECEntryThunk - VerifyArm64ECPureLeafSafety memory provenance") {
  // 1. PureNoUserMem: #d3d12_device_GetNodeCount (`mov w0, #1; ret`)
  {
    const uint32_t Code[] = {0x52800020U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 2);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureNoUserMem);
    CHECK(Res.VerifiedBytes == 8);
  }
  // 2. PureNoUserMem: TEB direct load (`ldr x0, [x18, #0x30]; ret`)
  {
    const uint32_t Code[] = {0xF9401A40U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 2);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureNoUserMem);
  }
  // 3. PureNoUserMem: PC-relative static read (`adrp x8, #0; ldr w0, [x8, #0x10]; ret`)
  {
    const uint32_t Code[] = {0x90000008U, 0xB9401100U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 3);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureNoUserMem);
  }
  // 4. PureSinglePtrX0: #d3d12_device_factory_AddRef
  //    add x8, x0, #0x10; mov w9, #1; ldaddal w9, w8, [x8]; add w0, w8, #1; ret
  {
    const uint32_t Code[] = {0x91004008U, 0x52800029U, 0xB8E90108U, 0x11000500U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 5);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureSinglePtrX0);
    CHECK(Res.VerifiedBytes == 20);
  }
  // 5. PureSinglePtrX0: #d3d12_command_list_GetType (`ldr w0, [x0, #0x14]; ret`)
  {
    const uint32_t Code[] = {0xB9401400U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 2);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureSinglePtrX0);
  }
  // 6. PureSinglePtrX0: #d3d12_device_factory_SetFlags (`str w1, [x0, #0x14]; mov w0, wzr; ret`)
  {
    const uint32_t Code[] = {0xB9001401U, 0x2A1F03E0U, 0xD65F03C0U};
    const auto Res = VerifyArm64ECPureLeafSafety(Code, 3);
    CHECK(Res.Safety == Arm64ECPureLeafSafety::PureSinglePtrX0);
  }
  // 7. Reject: offset > 0x1f (`add x8, x0, #0x30; mov w9, #1; ldaddal w9, w8, [x8]; add w0, w8, #1; ret`)
  {
    const uint32_t Code[] = {0x9100C008U, 0x52800029U, 0xB8E90108U, 0x11000500U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 5).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 8. Reject: 8-byte load straddling 32B span (`ldr x0, [x0, #0x18]` ok vs `[x0, #0x1c]` / `ldur x0, [x0, #0x1c]` unsafe)
  {
    const uint32_t OkCode[] = {0xF9400C00U, 0xD65F03C0U};  // ldr x0, [x0, #0x18] -> [24, 32)
    const uint32_t BadCode[] = {0xF841C000U, 0xD65F03C0U}; // ldur x0, [x0, #0x1c] -> [28, 36)
    CHECK(VerifyArm64ECPureLeafSafety(OkCode, 2).Safety == Arm64ECPureLeafSafety::PureSinglePtrX0);
    CHECK(VerifyArm64ECPureLeafSafety(BadCode, 2).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 9. Reject: dereferencing x1 (`ldr w0, [x1, #0x04]; ret`)
  {
    const uint32_t Code[] = {0xB9400420U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 2).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 10. Reject: pointer chasing from x0 (`ldr x8, [x0]; ldr w0, [x8]; ret`) or TEB (`ldr x8, [x18, #0x60]; ldr w0, [x8]; ret`)
  {
    const uint32_t ChaseX0[] = {0xF9400008U, 0xB9400100U, 0xD65F03C0U};
    const uint32_t ChaseTeb[] = {0xF9403248U, 0xB9400100U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(ChaseX0, 3).Safety == Arm64ECPureLeafSafety::Unsafe);
    CHECK(VerifyArm64ECPureLeafSafety(ChaseTeb, 3).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 11. Reject: two stores on same path (`str w1, [x0, #0x08]; str w2, [x0, #0x10]; ret`)
  {
    const uint32_t Code[] = {0xB9000801U, 0xB9001002U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 3).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 12. Reject: clobbering x1 before faulting x0 load (`mov w1, #1; ldr w0, [x0, #0x04]; ret`)
  {
    const uint32_t Code[] = {0x52800021U, 0xB9400400U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 3).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 13. Reject: unaligned atomic (`add x8, x0, #0x02; ldaddal w9, w8, [x8]; ret`)
  {
    const uint32_t Code[] = {0x91000808U, 0xB8E90108U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 3).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 14. Reject: backward branch / spin loop (`ldaxr w8, [x0]; add w8, w8, #1; stlxr w9, w8, [x0]; cbnz w9, -12; ret`)
  {
    const uint32_t Code[] = {0x885FFC08U, 0x11000508U, 0x8809FC08U, 0x35FFFFA9U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 5).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
  // 15. Reject: register-offset load (`ldr w0, [x0, x1, lsl #2]; ret`)
  {
    const uint32_t Code[] = {0xB8617800U, 0xD65F03C0U};
    CHECK(VerifyArm64ECPureLeafSafety(Code, 2).Safety == Arm64ECPureLeafSafety::Unsafe);
  }
}

#ifdef VIXL_SIMULATOR
namespace {
struct alignas(64) MockCpuArea {
  uint8_t InSimulation {};       // +0x00
  uint8_t Pad0[7] {};            // +0x01
  uint64_t EmulatorStackBase {}; // +0x08
  uint64_t Pad1[4] {};           // +0x10..0x2f
  uint64_t EmulatorData0 {};     // +0x30 (CpuStateFrame*)
};
static_assert(offsetof(MockCpuArea, InSimulation) == 0x0);
static_assert(offsetof(MockCpuArea, EmulatorStackBase) == 0x8);
static_assert(offsetof(MockCpuArea, EmulatorData0) == 0x30);

struct alignas(64) MockStateFrame {
  uint8_t Pad0[0xB0] {};
  uint64_t CallRetSP {}; // +0xB0
  uint8_t Pad1[0x530 - 0xB8] {};
  uint32_t SuspendDoorbell {}; // +0x530
  uint8_t AFPActive {};        // +0x534
  uint8_t Pad2[3] {};
  uint64_t StateRIP {};           // +0x538
  uint64_t ExitFunctionEC {};     // +0x540
  uint64_t DispatcherLoopTop {};  // +0x548
  uint64_t ExitFunctionECRet {};  // +0x550
  uint64_t DirectCallLeaf1Arg {}; // +0x558
};
static_assert(offsetof(MockStateFrame, CallRetSP) == 0xB0);
static_assert(offsetof(MockStateFrame, SuspendDoorbell) == 0x530);
static_assert(offsetof(MockStateFrame, AFPActive) == 0x534);

struct alignas(64) MockEC_TEB {
  uint8_t Pad[0x1788] {};
  uint64_t ChpeV2CpuAreaInfo {}; // +0x1788
};
static_assert(offsetof(MockEC_TEB, ChpeV2CpuAreaInfo) == 0x1788);

class CountingECSimulator final : public vixl::aarch64::Simulator {
public:
  explicit CountingECSimulator(vixl::aarch64::Decoder* Decoder)
    : vixl::aarch64::Simulator(Decoder, stdout, vixl::aarch64::SimStack(256 * 1024).Allocate()) {
    DisableGCSCheck();
  }

  uint64_t ExecutedInsns {};
  uint64_t IndirectBranches {};
  uint64_t FpcrWrites {};
  uint64_t SimulatedFPCR {};
  bool SawAFPActiveClearedBeforeInSimZero {true};
  uint64_t WatchAreaAddr {};
  uint64_t WatchStateAddr {};

  void ResetCounters() {
    ExecutedInsns = 0;
    IndirectBranches = 0;
    FpcrWrites = 0;
    SawAFPActiveClearedBeforeInSimZero = true;
  }

  void Visit(vixl::aarch64::Metadata* metadata, const vixl::aarch64::Instruction* instr) override {
    const uint32_t Bits = instr->GetInstructionBits();
    ++ExecutedInsns;

    // Count indirect branches: BR (0xD61F0000), BLR (0xD63F0000), RET (0xD65F0000)
    if ((Bits & 0xFFFFFC1FU) == 0xD61F0000U || (Bits & 0xFFFFFC1FU) == 0xD63F0000U || (Bits & 0xFFFFFC1FU) == 0xD65F0000U) {
      ++IndirectBranches;
    }

    // Intercept mrs xRt, fpcr (0xD53B4400 | Rt) and msr fpcr, xRt (0xD51B4400 | Rt)
    // so we can verify exact AFP bit masking (bits 2:1 cleared, bit 0 + rounding preserved).
    if ((Bits & 0xFFFFFFE0U) == 0xD53B4400U) {
      WriteXRegister(Bits & 0x1FU, SimulatedFPCR);
      return;
    }
    if ((Bits & 0xFFFFFFE0U) == 0xD51B4400U) {
      SimulatedFPCR = ReadXRegister(Bits & 0x1FU);
      ++FpcrWrites;
      return;
    }

    // Check AFP -> InSimulation ordering when `strb wzr, [xBase, #0]` clears InSimulation.
    if (WatchAreaAddr != 0 && WatchStateAddr != 0 && (Bits & 0xFFFFFC1FU) == 0x3900001FU) {
      const uint32_t Rn = (Bits >> 5U) & 0x1FU;
      if (ReadXRegister(Rn) == WatchAreaAddr) {
        const auto* St = reinterpret_cast<const MockStateFrame*>(WatchStateAddr);
        if (St->AFPActive != 0 || (SimulatedFPCR & 6ULL) != 0) {
          SawAFPActiveClearedBeforeInSimZero = false;
        }
      }
    }

    vixl::aarch64::Simulator::Visit(metadata, instr);
  }
};

struct FusedBoundaryHarness {
  static constexpr size_t CodeBufSize = 32768;
  static constexpr uint64_t GuestReturnRIP = 0x0000'7FF6'2233'4455ULL;

  enum class Outcome : uint64_t {
    None = 0,
    FastReturnHit = 1,
    SuspendPoint = 2,
    SuspendResumePoint = 3,
    CheckTargetEC = 4,
    ExitFuncECReturnSlow = 5,
    ExitReturnToECFast = 6,
  };

  uint8_t* CodeBuf {};
  uint64_t SentinelFastReturnHit {};
  uint64_t SentinelSuspendPoint {};
  uint64_t SentinelSuspendResumePoint {};
  uint64_t SentinelCheckTargetEC {};
  uint64_t SentinelExitFuncECReturnSlow {};
  uint64_t SentinelExitReturnToECFast {};
  uint64_t FusedFastReturnPC {};
  std::array<uint64_t, 10> FusedStubPC {};
  uint64_t InlineExitReturnToECPC {};
  uint64_t OldExitReturnToECPC {};
  uint64_t OldExitFuncECReturnPC {};
  uint64_t BaselineFfsInt4PC {};
  uint64_t BaselineFfsInt6PC {};
  uint64_t BaselineFfsInt8PC {};
  uint64_t ElidedFfsInt4PC {};
  uint64_t ElidedFfsInt6PC {};
  uint64_t ElidedFfsInt8PC {};
  uint64_t ElidedFfsAutoLeafPC {};
  uint64_t NativeTargetSumArgsPC {};
  uint64_t NativeTargetFiberSwapPC {};
  uint64_t NativeTargetAddRefPC {};
  uint64_t DirectCallLeaf1ArgPC {};

  MockStateFrame Frame {};
  MockStateFrame FiberFrame {};
  MockCpuArea CpuArea {};
  MockEC_TEB Teb {};
  std::array<uint64_t, 64> GuestStack {};
  std::array<uint64_t, 64> EmuStack {};
  std::array<uint64_t, 32> CallRetStack {};
  std::array<uint64_t, 32> FiberCallRetStack {};
  uint32_t RetToEntryFlag {1};
  uint64_t DispatchRetGotSlot {};
  uint64_t ObservedArgs[8] {};
  struct alignas(64) MockComObject {
    uint64_t Vtbl {};
    uint64_t Pad {};
    uint32_t RefCount {1}; // +0x10
    uint32_t Flags {};
  } ComObj {};

  FusedBoundaryHarness() {
    CodeBuf = static_cast<uint8_t*>(mmap(nullptr, CodeBufSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(CodeBuf != MAP_FAILED);

    ARMEmitter::Emitter Emit(CodeBuf, CodeBufSize);
    using namespace ARMEmitter;
    const auto Align16 = [&]() {
      while ((Emit.GetCursorAddress<uintptr_t>() & 0xFU) != 0) {
        Emit.nop();
      }
    };
    const auto EmitBranchTo = [&](uint64_t TargetPC) {
      const int64_t Diff = static_cast<int64_t>(TargetPC) - Emit.GetCursorAddress<int64_t>();
      Emit.b(static_cast<uint32_t>(Diff >> 2));
    };
    const auto EmitSentinel = [&](Outcome Out) -> uint64_t {
      Align16();
      const uint64_t PC = Emit.GetCursorAddress<uint64_t>();
      Emit.movz(Size::i64Bit, Reg::r20, static_cast<uint16_t>(Out));
      Emit.br(XReg::x21); // Return directly to VIXL end-of-simulation PC
      return PC;
    };

    SentinelFastReturnHit = EmitSentinel(Outcome::FastReturnHit);
    SentinelSuspendPoint = EmitSentinel(Outcome::SuspendPoint);
    SentinelSuspendResumePoint = EmitSentinel(Outcome::SuspendResumePoint);
    SentinelCheckTargetEC = EmitSentinel(Outcome::CheckTargetEC);
    SentinelExitFuncECReturnSlow = EmitSentinel(Outcome::ExitFuncECReturnSlow);
    SentinelExitReturnToECFast = EmitSentinel(Outcome::ExitReturnToECFast);

    // Emit native callee #1: saves x0..x7 into ObservedArgs, clobbers q6..q15 & x28, returns sum(x0..x7) in x0.
    Align16();
    NativeTargetSumArgsPC = Emit.GetCursorAddress<uint64_t>();
    {
      const uint64_t ObsAddr = reinterpret_cast<uint64_t>(ObservedArgs);
      Emit.movz(Size::i64Bit, Reg::r10, static_cast<uint16_t>(ObsAddr & 0xFFFF));
      Emit.movk(Size::i64Bit, Reg::r10, static_cast<uint16_t>((ObsAddr >> 16) & 0xFFFF), 16);
      Emit.movk(Size::i64Bit, Reg::r10, static_cast<uint16_t>((ObsAddr >> 32) & 0xFFFF), 32);
      Emit.movk(Size::i64Bit, Reg::r10, static_cast<uint16_t>((ObsAddr >> 48) & 0xFFFF), 48);
      Emit.stp<IndexType::OFFSET>(XReg::x0, XReg::x1, XReg::x10, 0);
      Emit.stp<IndexType::OFFSET>(XReg::x2, XReg::x3, XReg::x10, 16);
      Emit.stp<IndexType::OFFSET>(XReg::x4, XReg::x5, XReg::x10, 32);
      Emit.stp<IndexType::OFFSET>(XReg::x6, XReg::x7, XReg::x10, 48);
      // Clobber q6..q15 and x28 to prove fused bridge preserves q6..q15 and reloads STATE from TEB.
      Emit.movi(SubRegSize::i8Bit, VReg::v6.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v7.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v8.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v9.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v10.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v11.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v12.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v13.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v14.Q(), 0xFF);
      Emit.movi(SubRegSize::i8Bit, VReg::v15.Q(), 0xFF);
      Emit.movz(Size::i64Bit, Reg::r28, 0xDEAD);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r1);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r2);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r3);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r4);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r5);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r6);
      Emit.add(Size::i64Bit, Reg::r0, Reg::r0, Reg::r7);
      Emit.ret();
    }

    // Emit native callee #2: simulates SwitchToFiber by updating TEB->ChpeV2CpuAreaInfo->EmulatorData[0] = &FiberFrame.
    Align16();
    NativeTargetFiberSwapPC = Emit.GetCursorAddress<uint64_t>();
    {
      const uint64_t FiberAddr = reinterpret_cast<uint64_t>(&FiberFrame);
      Emit.ldr(XReg::x10, XReg::x18, 0x1788);
      Emit.movz(Size::i64Bit, Reg::r11, static_cast<uint16_t>(FiberAddr & 0xFFFF));
      Emit.movk(Size::i64Bit, Reg::r11, static_cast<uint16_t>((FiberAddr >> 16) & 0xFFFF), 16);
      Emit.movk(Size::i64Bit, Reg::r11, static_cast<uint16_t>((FiberAddr >> 32) & 0xFFFF), 32);
      Emit.movk(Size::i64Bit, Reg::r11, static_cast<uint16_t>((FiberAddr >> 48) & 0xFFFF), 48);
      Emit.str(XReg::x11, XReg::x10, 0x30);
      Emit.movz(Size::i64Bit, Reg::r28, 0xBEEF);
      Emit.movz(Size::i64Bit, Reg::r0, 0x77);
      Emit.ret();
    }

    // Emit native callee #3: exact #d3d12_device_factory_AddRef machine code (5 instructions).
    Align16();
    NativeTargetAddRefPC = Emit.GetCursorAddress<uint64_t>();
    Emit.dc32(0x91004008U); // add x8, x0, #0x10
    Emit.dc32(0x52800029U); // mov w9, #1
    Emit.dc32(0xB8E90108U); // ldaddal w9, w8, [x8]
    Emit.dc32(0x11000500U); // add w0, w8, #1
    Emit.dc32(0xD65F03C0U); // ret

    // Emit DirectCallECLeaf1Arg from real FEXCore Arm64ECFastLeaves.h.
    {
      const FEXCore::CPU::Arm64ECFastLeafOffsets Offsets {
        .SuspendDoorbell = offsetof(MockStateFrame, SuspendDoorbell),
        .CallRetSP = offsetof(MockStateFrame, CallRetSP),
        .StateRIP = offsetof(MockStateFrame, StateRIP),
        .ExitFunctionEC = offsetof(MockStateFrame, ExitFunctionEC),
        .DispatcherLoopTop = offsetof(MockStateFrame, DispatcherLoopTop),
        .WineQpcArm64Info = 0,
      };
      const auto LeafAddrs = FEXCore::CPU::EmitArm64ECFastLeaves(Emit, Offsets, /*SupportsAtomics=*/true);
      DirectCallLeaf1ArgPC = LeafAddrs.DirectCallECLeaf1Arg;
    }

    // Emit ExitFunctionECFusedFastReturn matching Module.S instruction-for-instruction.
    Align16();
    FusedFastReturnPC = Emit.GetCursorAddress<uint64_t>();
    BiDirectionalLabel l_FusedFastReturn;
    ForwardLabel l_FusedRetSlow;
    (void)Emit.Bind(&l_FusedFastReturn);
    Emit.ldr(XReg::x15, XReg::x18, 0x1788);
    (void)Emit.cbz(Size::i64Bit, Reg::r15, &l_FusedRetSlow);
    Emit.ldr(XReg::x16, XReg::x15, 0x30);
    Emit.ldr(XReg::x10, XReg::x15, 0x8);
    (void)Emit.cbz(Size::i64Bit, Reg::r16, &l_FusedRetSlow);
    Emit.ldr(XReg::x17, XReg::x16, 0xB0);
    Emit.ldp<IndexType::OFFSET>(XReg::x11, XReg::x12, XReg::x17, 0);
    Emit.sub(Size::i64Bit, Reg::r11, Reg::r11, Reg::r30);
    (void)Emit.cbnz(Size::i64Bit, Reg::r11, &l_FusedRetSlow);
    (void)Emit.cbz(Size::i64Bit, Reg::r12, &l_FusedRetSlow);
    Emit.movz(Size::i32Bit, Reg::r11, 1);
    Emit.strb(WReg::w11, XReg::x15, 0);
    Emit.mov(XReg::x28, XReg::x16);
    Emit.add(Size::i64Bit, Reg::r23, Reg::rsp, 0);
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r10, 0);
    Emit.mov(XReg::x10, XReg::x30);
    Emit.add(Size::i64Bit, Reg::r17, Reg::r17, 0x10);
    Emit.ret(XReg::x12);
    (void)Emit.Bind(&l_FusedRetSlow);
    Emit.mov(XReg::x9, XReg::x30);
    EmitBranchTo(SentinelCheckTargetEC);

    // Emit all 10 ExitFunctionECFused_<Kind> stubs matching Module.S instruction-for-instruction.
    for (size_t Idx = 0; Idx < 10; ++Idx) {
      const uint32_t Arity = 4U + static_cast<uint32_t>(Idx / 2U);
      const bool CopyRet = (Idx & 1U) != 0;
      Align16();
      FusedStubPC[Idx] = Emit.GetCursorAddress<uint64_t>();
      ForwardLabel l_NoAFP;
      Emit.ldrb(WReg::w17, XReg::x28, 0x534);
      Emit.ldr(XReg::x16, XReg::x18, 0x1788);
      (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoAFP);
      Emit.mrs(Reg::r17, SystemRegister::FPCR);
      Emit.and_(Size::i64Bit, Reg::r17, Reg::r17, ~uint64_t {6});
      Emit.msr(SystemRegister::FPCR, Reg::r17);
      Emit.strb(WReg::zr, XReg::x28, 0x534);
      (void)Emit.Bind(&l_NoAFP);
      Emit.strb(WReg::zr, XReg::x16, 0);
      Emit.ldr(WReg::w17, XReg::x28, 0x530);
      {
        ForwardLabel l_NoSusp;
        (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoSusp);
        EmitBranchTo(SentinelSuspendPoint);
        (void)Emit.Bind(&l_NoSusp);
      }
      Emit.add(Size::i64Bit, Reg::r4, Reg::rsp, 0);
      {
        ForwardLabel l_Aligned;
        (void)Emit.tbnz(Reg::r4, 3, &l_Aligned);
        EmitBranchTo(SentinelSuspendResumePoint);
        (void)Emit.Bind(&l_Aligned);
      }
      Emit.ldr<IndexType::POST>(XReg::x30, XReg::x4, 8);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r4, 0);

      // Exact `.seh_proc` body matching Module.S:
      Emit.dc32(0xADBA9FE6U); // stp q6,  q7,  [sp, #-176]!
      Emit.dc32(0xAD0127E8U); // stp q8,  q9,  [sp, #32]
      Emit.dc32(0xAD022FEAU); // stp q10, q11, [sp, #64]
      Emit.dc32(0xAD0337ECU); // stp q12, q13, [sp, #96]
      Emit.dc32(0xAD043FEEU); // stp q14, q15, [sp, #128]
      Emit.dc32(0xA90A7BFDU); // stp x29, x30, [sp, #160]
      Emit.dc32(0x910283FDU); // add x29, sp, #160
      if (Arity == 5) {
        Emit.ldr(XReg::x4, XReg::x4, 0x20);
      } else if (Arity == 6) {
        Emit.ldp<IndexType::OFFSET>(XReg::x4, XReg::x5, XReg::x4, 0x20);
      } else if (Arity == 7) {
        Emit.ldr(XReg::x6, XReg::x4, 0x30);
        Emit.ldp<IndexType::OFFSET>(XReg::x4, XReg::x5, XReg::x4, 0x20);
      } else if (Arity == 8) {
        Emit.ldp<IndexType::OFFSET>(XReg::x6, XReg::x7, XReg::x4, 0x30);
        Emit.ldp<IndexType::OFFSET>(XReg::x4, XReg::x5, XReg::x4, 0x20);
      }
      Emit.blr(XReg::x9);
      if (CopyRet) {
        Emit.mov(XReg::x8, XReg::x0);
      }
      Emit.dc32(0xA94A7BFDU); // ldp x29, x30, [sp, #160]
      Emit.dc32(0xAD443FEEU); // ldp q14, q15, [sp, #128]
      Emit.dc32(0xAD4337ECU); // ldp q12, q13, [sp, #96]
      Emit.dc32(0xAD422FEAU); // ldp q10, q11, [sp, #64]
      Emit.dc32(0xAD4127E8U); // ldp q8,  q9,  [sp, #32]
      Emit.dc32(0xACC59FE6U); // ldp q6,  q7,  [sp], #176
      (void)Emit.b(&l_FusedFastReturn);
    }

    // Emit Old ExitFunctionECReturn + Old l_ExitReturnToEC + New inlined l_ExitReturnToEC (LazyAFP)
    Align16();
    OldExitFuncECReturnPC = Emit.GetCursorAddress<uint64_t>();
    {
      ForwardLabel l_NoAFP;
      Emit.ldrb(WReg::w17, XReg::x28, 0x534);
      Emit.ldr(XReg::x16, XReg::x18, 0x1788);
      (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoAFP);
      Emit.mrs(Reg::r17, SystemRegister::FPCR);
      Emit.and_(Size::i64Bit, Reg::r17, Reg::r17, ~uint64_t {6});
      Emit.msr(SystemRegister::FPCR, Reg::r17);
      Emit.strb(WReg::zr, XReg::x28, 0x534);
      (void)Emit.Bind(&l_NoAFP);
      Emit.strb(WReg::zr, XReg::x16, 0);
      Emit.ldr(WReg::w17, XReg::x28, 0x530);
      ForwardLabel l_NoSusp;
      (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoSusp);
      EmitBranchTo(SentinelSuspendPoint);
      (void)Emit.Bind(&l_NoSusp);
      Emit.ret(XReg::x9);
    }

    Align16();
    OldExitReturnToECPC = Emit.GetCursorAddress<uint64_t>();
    Emit.mov(XReg::x9, XReg::x10);
    Emit.str(XReg::x17, XReg::x28, 0xB0);
    Emit.add(Size::i64Bit, Reg::rsp, Reg::r23, 0);
    Emit.ldr(XReg::x11, XReg::x28, offsetof(MockStateFrame, ExitFunctionECRet));
    Emit.br(XReg::x11);

    Align16();
    InlineExitReturnToECPC = Emit.GetCursorAddress<uint64_t>();
    {
      ForwardLabel l_Cold;
      Emit.mov(XReg::x9, XReg::x10);
      Emit.str(XReg::x17, XReg::x28, 0xB0);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r23, 0);
      Emit.ldrb(WReg::w12, XReg::x28, 0x534);
      Emit.ldr(XReg::x11, XReg::x18, 0x1788);
      (void)Emit.cbnz(Size::i32Bit, Reg::r12, &l_Cold);
      Emit.strb(WReg::zr, XReg::x11, 0);
      Emit.ldr(WReg::w12, XReg::x28, 0x530);
      (void)Emit.cbnz(Size::i32Bit, Reg::r12, &l_Cold);
      Emit.ret(XReg::x9);
      (void)Emit.Bind(&l_Cold);
      Emit.ldr(XReg::x11, XReg::x28, offsetof(MockStateFrame, ExitFunctionECRet));
      Emit.br(XReg::x11);
    }

    // Emit Baseline path (origin/main: 16-insn FFS + 11-insn ExitFunctionECDirect + $ientry_thunk + 22-insn RetToEntryThunk)
    // and Optimized elided FFS wrappers for accurate instruction-count microbenchmarking.
    Align16();
    const uint64_t RetToEntryPC = Emit.GetCursorAddress<uint64_t>();
    {
      ForwardLabel l_Miss;
      Emit.mov(XReg::x9, XReg::x30);
      Emit.ldr(XReg::x15, XReg::x18, 0x1788);
      // 2-insn global flag load (`adrp + ldr`) matching Module.S RetToEntryThunk:
      const uint64_t FlagAddr = reinterpret_cast<uint64_t>(&RetToEntryFlag);
      Emit.ldr(XReg::x10, XReg::x15, 0x30); // placeholder slot
      // Actually load from real RetToEntryFlag via absolute in x10? To keep exact 2 insns (`adrp+ldr`),
      // place RetToEntryFlag in CodeBuf? Even simpler: 1 `adr` + 1 `ldr w10, [x10]` = exact 2 insns!
      // Rewind the placeholder and emit `adr x10, #flag; ldr w10, [x10]; cbz w10, miss`:
      Emit.SetCursorOffset(Emit.GetCursorOffset() - 4);
      ForwardLabel l_FlagWord;
      ForwardLabel l_AfterFlagWord;
      (void)Emit.adr(XReg::x10, &l_FlagWord);
      Emit.ldr(WReg::w10, XReg::x10, 0);
      (void)Emit.cbz(Size::i32Bit, Reg::r10, &l_Miss);
      (void)Emit.cbz(Size::i64Bit, Reg::r15, &l_Miss);
      Emit.ldr(XReg::x16, XReg::x15, 0x30);
      Emit.ldr(XReg::x10, XReg::x15, 0x8);
      (void)Emit.cbz(Size::i64Bit, Reg::r16, &l_Miss);
      Emit.ldr(XReg::x17, XReg::x16, 0xB0);
      Emit.ldp<IndexType::OFFSET>(XReg::x11, XReg::x12, XReg::x17, 0);
      Emit.sub(Size::i64Bit, Reg::r11, Reg::r11, Reg::r9);
      (void)Emit.cbnz(Size::i64Bit, Reg::r11, &l_Miss);
      (void)Emit.cbz(Size::i64Bit, Reg::r12, &l_Miss);
      Emit.movz(Size::i32Bit, Reg::r11, 1);
      Emit.strb(WReg::w11, XReg::x15, 0);
      Emit.mov(XReg::x28, XReg::x16);
      Emit.add(Size::i64Bit, Reg::r23, Reg::rsp, 0);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r10, 0);
      Emit.mov(XReg::x10, XReg::x9);
      Emit.add(Size::i64Bit, Reg::r17, Reg::r17, 0x10);
      Emit.ret(XReg::x12);
      (void)Emit.Bind(&l_Miss);
      EmitBranchTo(SentinelCheckTargetEC);
      (void)Emit.Bind(&l_FlagWord);
      Emit.dc32(1);
      (void)FlagAddr;
      (void)l_AfterFlagWord;
    }

    // Reserve a GOT slot inside CodeBuf holding RetToEntryPC so `adr`+`ldr` takes exact 2 insns like `adrp`+`ldr`.
    Align16();
    const uint64_t GotSlotInBuf = Emit.GetCursorAddress<uint64_t>();
    Emit.dc64(RetToEntryPC);
    DispatchRetGotSlot = GotSlotInBuf;

    auto EmitBaselineEntryThunk = [&](uint32_t Arity) -> uint64_t {
      Align16();
      const uint64_t ThunkPC = Emit.GetCursorAddress<uint64_t>();
      Emit.dc32(0xADBA9FE6U);
      Emit.dc32(0xAD0127E8U);
      Emit.dc32(0xAD022FEAU);
      Emit.dc32(0xAD0337ECU);
      Emit.dc32(0xAD043FEEU);
      Emit.dc32(0xA90A7BFDU);
      Emit.dc32(0x910283FDU);
      if (Arity == 6) {
        Emit.dc32(EncodeLdpSImm64(8, 5, 4, 0x20));
        Emit.dc32(EncodeMovReg64(4, 8));
      } else if (Arity == 8) {
        Emit.dc32(EncodeLdpSImm64(8, 5, 4, 0x20));
        Emit.dc32(EncodeLdpSImm64(6, 7, 4, 0x30));
        Emit.dc32(EncodeMovReg64(4, 8));
      }
      Emit.blr(XReg::x9);
      // 2-insn GOT load (`adrp`+`ldr`, modeled as `adr`+`ldr` to GotSlotInBuf) + `mov x8, x0`
      const int64_t GotRel = static_cast<int64_t>(GotSlotInBuf) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x10000001U | ((static_cast<uint32_t>(GotRel) & 3U) << 29U) | (((static_cast<uint32_t>(GotRel >> 2) & 0x7FFFFU)) << 5U));
      Emit.mov(XReg::x8, XReg::x0);
      Emit.ldr(XReg::x1, XReg::x1, 0);
      Emit.dc32(0xA94A7BFDU);
      Emit.dc32(0xAD443FEEU);
      Emit.dc32(0xAD4337ECU);
      Emit.dc32(0xAD422FEAU);
      Emit.dc32(0xAD4127E8U);
      Emit.dc32(0xACC59FE6U);
      Emit.br(XReg::x1);
      return ThunkPC;
    };

    const uint64_t ThunkInt4PC = EmitBaselineEntryThunk(4);
    const uint64_t ThunkInt6PC = EmitBaselineEntryThunk(6);
    const uint64_t ThunkInt8PC = EmitBaselineEntryThunk(8);

    Align16();
    const uint64_t ExitFuncECDirectPC = Emit.GetCursorAddress<uint64_t>();
    {
      ForwardLabel l_NoAFP;
      Emit.ldrb(WReg::w17, XReg::x28, 0x534);
      Emit.ldr(XReg::x16, XReg::x18, 0x1788);
      (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoAFP);
      Emit.mrs(Reg::r17, SystemRegister::FPCR);
      Emit.and_(Size::i64Bit, Reg::r17, Reg::r17, ~uint64_t {6});
      Emit.msr(SystemRegister::FPCR, Reg::r17);
      Emit.strb(WReg::zr, XReg::x28, 0x534);
      (void)Emit.Bind(&l_NoAFP);
      Emit.strb(WReg::zr, XReg::x16, 0);
      Emit.ldr(WReg::w17, XReg::x28, 0x530);
      ForwardLabel l_NoSusp;
      (void)Emit.cbz(Size::i32Bit, Reg::r17, &l_NoSusp);
      EmitBranchTo(SentinelSuspendPoint);
      (void)Emit.Bind(&l_NoSusp);
      Emit.add(Size::i64Bit, Reg::r4, Reg::rsp, 0);
      Emit.ldr<IndexType::POST>(XReg::x30, XReg::x4, 8);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r4, 0);
      Emit.br(XReg::x10);
    }

    auto EmitBaselineFfs = [&](uint64_t NativeTarget, uint64_t ThunkTarget) -> uint64_t {
      Align16();
      const uint64_t PC = Emit.GetCursorAddress<uint64_t>();
      // Exact 16-insn baseline .hexpthk FFS JIT block on origin/main:
      // 2 insns: SuspendDoorbell check
      ForwardLabel l_NoSusp;
      Emit.ldr(WReg::w10, XReg::x28, 0x530);
      (void)Emit.cbz(Size::i32Bit, Reg::r10, &l_NoSusp);
      EmitBranchTo(SentinelSuspendPoint);
      (void)Emit.Bind(&l_NoSusp);
      // 6 insns: mov rax, rsp; mov [rax+0x20], rbx; push rbp; pop rbp
      Emit.mov(XReg::x8, XReg::x23);
      Emit.str(XReg::x27, XReg::x8, 0x20);
      Emit.sub(Size::i64Bit, Reg::r10, Reg::r23, 8);
      Emit.str(XReg::x29, XReg::x10, 0);
      Emit.ldr(XReg::x29, XReg::x10, 0);
      Emit.add(Size::i64Bit, Reg::r23, Reg::r10, 8);
      // 8 insns: ExitFunctionECDirect setup (callret_sp, sp, 2-insn PC-rel x9, 2-insn x10 delta, ldr, br)
      Emit.str(XReg::x17, XReg::x28, 0xB0);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r23, 0);
      // 2-insn native RIP move (`adrp+add`, modeled here with `adr` + `nop` for exact 2-insn count)
      const int64_t RelTarget = static_cast<int64_t>(NativeTarget) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x10000009U | ((static_cast<uint32_t>(RelTarget) & 3U) << 29U) | (((static_cast<uint32_t>(RelTarget >> 2) & 0x7FFFFU)) << 5U));
      Emit.nop();
      // 2-insn x10 = ThunkTarget (`add + add`, modeled via `adr` + `nop` for exact 2-insn count)
      const int64_t RelThunk = static_cast<int64_t>(ThunkTarget) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x1000000AU | ((static_cast<uint32_t>(RelThunk) & 3U) << 29U) | (((static_cast<uint32_t>(RelThunk >> 2) & 0x7FFFFU)) << 5U));
      Emit.nop();
      Emit.ldr(XReg::x11, XReg::x28, offsetof(MockStateFrame, ExitFunctionEC));
      Emit.br(XReg::x11);
      return PC;
    };

    auto EmitElidedFfsFused = [&](uint64_t NativeTarget, uint64_t FusedPC) -> uint64_t {
      Align16();
      const uint64_t PC = Emit.GetCursorAddress<uint64_t>();
      // Exact 6-insn elided .hexpthk FFS JIT block (0 SuspendDoorbell, 0 hotpatch shim, 0 x10 delta):
      Emit.str(XReg::x17, XReg::x28, 0xB0);
      Emit.add(Size::i64Bit, Reg::rsp, Reg::r23, 0);
      const int64_t RelTarget = static_cast<int64_t>(NativeTarget) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x10000009U | ((static_cast<uint32_t>(RelTarget) & 3U) << 29U) | (((static_cast<uint32_t>(RelTarget >> 2) & 0x7FFFFU)) << 5U));
      Emit.nop();
      const int64_t RelStub = static_cast<int64_t>(FusedPC) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x1000000BU | ((static_cast<uint32_t>(RelStub) & 3U) << 29U) | (((static_cast<uint32_t>(RelStub >> 2) & 0x7FFFFU)) << 5U));
      Emit.br(XReg::x11);
      return PC;
    };

    Frame.ExitFunctionEC = ExitFuncECDirectPC;
    BaselineFfsInt4PC = EmitBaselineFfs(NativeTargetSumArgsPC, ThunkInt4PC);
    BaselineFfsInt6PC = EmitBaselineFfs(NativeTargetSumArgsPC, ThunkInt6PC);
    BaselineFfsInt8PC = EmitBaselineFfs(NativeTargetSumArgsPC, ThunkInt8PC);
    ElidedFfsInt4PC = EmitElidedFfsFused(NativeTargetSumArgsPC, FusedStubPC[1]);
    ElidedFfsInt6PC = EmitElidedFfsFused(NativeTargetSumArgsPC, FusedStubPC[5]);
    ElidedFfsInt8PC = EmitElidedFfsFused(NativeTargetSumArgsPC, FusedStubPC[9]);

    // Exact 4-insn elided .hexpthk FFS JIT block for auto-discovered DirectCallECLeaf1Arg:
    Align16();
    ElidedFfsAutoLeafPC = Emit.GetCursorAddress<uint64_t>();
    {
      const int64_t RelTarget = static_cast<int64_t>(NativeTargetAddRefPC) - Emit.GetCursorAddress<int64_t>();
      Emit.dc32(0x10000009U | ((static_cast<uint32_t>(RelTarget) & 3U) << 29U) | (((static_cast<uint32_t>(RelTarget >> 2) & 0x7FFFFU)) << 5U));
      Emit.nop();
      Emit.ldr(XReg::x11, XReg::x28, offsetof(MockStateFrame, DirectCallLeaf1Arg));
      Emit.br(XReg::x11);
    }

    Frame.ExitFunctionECRet = OldExitFuncECReturnPC;
    Frame.DirectCallLeaf1Arg = DirectCallLeaf1ArgPC;
  }

  ~FusedBoundaryHarness() {
    if (CodeBuf && CodeBuf != MAP_FAILED) {
      munmap(CodeBuf, CodeBufSize);
    }
  }

  void SetupState(CountingECSimulator& Sim, bool AlignedGuestSP = true) {
    CpuArea = {};
    CpuArea.InSimulation = 1;
    CpuArea.EmulatorStackBase = reinterpret_cast<uint64_t>(&EmuStack[EmuStack.size() - 8]);
    CpuArea.EmulatorData0 = reinterpret_cast<uint64_t>(&Frame);
    Teb = {};
    Teb.ChpeV2CpuAreaInfo = reinterpret_cast<uint64_t>(&CpuArea);

    Frame.SuspendDoorbell = 0;
    Frame.AFPActive = 0;
    Frame.StateRIP = 0;
    Frame.ExitFunctionECRet = OldExitFuncECReturnPC;
    Frame.DirectCallLeaf1Arg = DirectCallLeaf1ArgPC;

    CallRetStack.fill(0);
    CallRetStack[8] = GuestReturnRIP;
    CallRetStack[9] = SentinelFastReturnHit;
    Frame.CallRetSP = reinterpret_cast<uint64_t>(&CallRetStack[8]);

    FiberFrame = {};
    FiberCallRetStack.fill(0);
    FiberCallRetStack[8] = GuestReturnRIP;
    FiberCallRetStack[9] = SentinelFastReturnHit;
    FiberFrame.CallRetSP = reinterpret_cast<uint64_t>(&FiberCallRetStack[8]);

    GuestStack.fill(0);
    // Win64 entry SP is 8 mod 16 (after x64 CALL pushed 8-byte GuestReturnRIP).
    // GuestStack is 8-byte aligned; pick an index where address % 16 == 8 (or 0 if misaligned test).
    size_t BaseIdx = 40;
    const bool AddrMod16Is8 = (reinterpret_cast<uintptr_t>(&GuestStack[BaseIdx]) & 0xFU) == 8U;
    if (AlignedGuestSP != AddrMod16Is8) {
      ++BaseIdx;
    }
    GuestStack[BaseIdx + 0] = GuestReturnRIP; // [sp + 0x00] = Return RIP
    GuestStack[BaseIdx + 5] = 0x50005ULL;     // [sp + 0x28] = arg5 ([x4 + 0x20] after pop)
    GuestStack[BaseIdx + 6] = 0x60006ULL;     // [sp + 0x30] = arg6 ([x4 + 0x28] after pop)
    GuestStack[BaseIdx + 7] = 0x70007ULL;     // [sp + 0x38] = arg7 ([x4 + 0x30] after pop)
    GuestStack[BaseIdx + 8] = 0x80008ULL;     // [sp + 0x40] = arg8 ([x4 + 0x38] after pop)

    Sim.ResetState();
    Sim.ResetCounters();
    Sim.SimulatedFPCR = 0x0040'0001ULL; // Rounding=RP (bits 23:22=01) + FIZ (bit 0)
    Sim.WatchAreaAddr = reinterpret_cast<uint64_t>(&CpuArea);
    Sim.WatchStateAddr = reinterpret_cast<uint64_t>(&Frame);

    Sim.WriteXRegister(0, 0x10001ULL);
    Sim.WriteXRegister(1, 0x20002ULL);
    Sim.WriteXRegister(2, 0x30003ULL);
    Sim.WriteXRegister(3, 0x40004ULL);
    Sim.WriteXRegister(4, 0xAAAA'AAAAULL);
    Sim.WriteXRegister(5, 0xBBBB'BBBBULL);
    Sim.WriteXRegister(6, 0xCCCC'CCCCULL);
    Sim.WriteXRegister(7, 0xDDDD'DDDDULL);
    Sim.WriteXRegister(8, 0x1234'5678'9ABC'DEF0ULL); // Sentinel RAX
    Sim.WriteXRegister(17, Frame.CallRetSP);
    Sim.WriteXRegister(18, reinterpret_cast<uint64_t>(&Teb));
    Sim.WriteXRegister(20, 0);
    Sim.WriteXRegister(21, reinterpret_cast<uint64_t>(vixl::aarch64::Simulator::kEndOfSimAddress));
    Sim.WriteXRegister(23, reinterpret_cast<uint64_t>(&GuestStack[BaseIdx]));
    Sim.WriteXRegister(27, 0x7777'8888ULL);
    Sim.WriteXRegister(28, reinterpret_cast<uint64_t>(&Frame));
    Sim.WriteXRegister(29, 0x5555'6666ULL);
    Sim.WriteSp(CpuArea.EmulatorStackBase);

    // Seed distinctive patterns in q6..q15 to verify full 128-bit preservation.
    for (unsigned v = 6; v <= 15; ++v) {
      const uint64_t Lo = 0x1111'0000'0000'0000ULL | (uint64_t {v} << 8) | 1ULL;
      const uint64_t Hi = 0x2222'0000'0000'0000ULL | (uint64_t {v} << 8) | 2ULL;
      vixl::aarch64::Simulator::qreg_t Q {};
      std::memcpy(&Q.val[0], &Lo, sizeof(Lo));
      std::memcpy(&Q.val[8], &Hi, sizeof(Hi));
      Sim.WriteQRegister(v, Q);
    }
  }
};

uint64_t ReadSpU64(const CountingECSimulator& Sim) {
  return static_cast<uint64_t>(Sim.ReadXRegister(31, vixl::aarch64::Reg31IsStackPointer));
}

uint64_t ReadQRegLane64(const CountingECSimulator& Sim, unsigned v, size_t Lane) {
  const auto Q = Sim.ReadQRegister(v);
  uint64_t Val {};
  std::memcpy(&Val, &Q.val[Lane * 8], sizeof(Val));
  return Val;
}
} // namespace

TEST_CASE("Arm64ECFusedEntry - VIXL functional verification of all 10 fused stubs and edge cases") {
  FusedBoundaryHarness H;
  vixl::aarch64::Decoder Dec;
  CountingECSimulator Sim(&Dec);

  // 1. All 10 arity/return-kind combinations (`Void4..Int8`):
  for (size_t Idx = 0; Idx < 10; ++Idx) {
    const uint32_t Arity = 4U + static_cast<uint32_t>(Idx / 2U);
    const bool CopyRet = (Idx & 1U) != 0;

    H.SetupState(Sim);
    const uint64_t EntryGuestSP = Sim.ReadXRegister(23);
    Sim.WriteSp(EntryGuestSP); // Stub entry expects sp = guest RSP
    Sim.WriteXRegister(9, H.NativeTargetSumArgsPC);
    std::memset(H.ObservedArgs, 0, sizeof(H.ObservedArgs));

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[Idx]));

    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::FastReturnHit));
    CHECK(H.CpuArea.InSimulation == 1);
    CHECK(Sim.ReadXRegister(28) == reinterpret_cast<uint64_t>(&H.Frame));
    CHECK(Sim.ReadXRegister(23) == EntryGuestSP + 8);
    CHECK(ReadSpU64(Sim) == H.CpuArea.EmulatorStackBase);
    CHECK(Sim.ReadXRegister(17) == reinterpret_cast<uint64_t>(&H.CallRetStack[10]));
    CHECK(Sim.ReadXRegister(10) == FusedBoundaryHarness::GuestReturnRIP);
    CHECK(Sim.ReadXRegister(29) == 0x5555'6666ULL);
    CHECK(H.ObservedArgs[0] == 0x10001ULL);
    CHECK(H.ObservedArgs[1] == 0x20002ULL);
    CHECK(H.ObservedArgs[2] == 0x30003ULL);
    CHECK(H.ObservedArgs[3] == 0x40004ULL);
    if (Arity >= 5) {
      CHECK(H.ObservedArgs[4] == 0x50005ULL);
    }
    if (Arity >= 6) {
      CHECK(H.ObservedArgs[5] == 0x60006ULL);
    }
    if (Arity >= 7) {
      CHECK(H.ObservedArgs[6] == 0x70007ULL);
    }
    if (Arity >= 8) {
      CHECK(H.ObservedArgs[7] == 0x80008ULL);
    }

    uint64_t ExpectedSum = 0;
    for (uint32_t i = 0; i < 8; ++i) {
      ExpectedSum += H.ObservedArgs[i];
    }
    if (CopyRet) {
      CHECK(Sim.ReadXRegister(8) == ExpectedSum);
    } else {
      CHECK(Sim.ReadXRegister(8) == 0x1234'5678'9ABC'DEF0ULL);
    }

    for (unsigned v = 6; v <= 15; ++v) {
      CHECK(ReadQRegLane64(Sim, v, 0) == (0x1111'0000'0000'0000ULL | (uint64_t {v} << 8) | 1ULL));
      CHECK(ReadQRegLane64(Sim, v, 1) == (0x2222'0000'0000'0000ULL | (uint64_t {v} << 8) | 2ULL));
    }
    CHECK(Sim.FpcrWrites == 0);
  }

  // 2. LazyAFP active: clears FPCR.NEP|AH while preserving FIZ + rounding, BEFORE InSimulation = 0.
  {
    H.SetupState(Sim);
    H.Frame.AFPActive = 1;
    Sim.SimulatedFPCR = 0x00C0'0007ULL; // RZ (bits 23:22=11) + NEP|AH|FIZ (bits 2:0=111)
    Sim.WriteSp(Sim.ReadXRegister(23));
    Sim.WriteXRegister(9, H.NativeTargetSumArgsPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[1]));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::FastReturnHit));
    CHECK(H.Frame.AFPActive == 0);
    CHECK(Sim.SimulatedFPCR == 0x00C0'0001ULL); // NEP|AH cleared, RZ + FIZ preserved
    CHECK(Sim.FpcrWrites == 1);
    CHECK(Sim.SawAFPActiveClearedBeforeInSimZero);
  }

  // 3. SuspendDoorbell != 0 traps to ExitFunctionSuspendPoint with InSimulation == 0.
  {
    H.SetupState(Sim);
    H.Frame.SuspendDoorbell = 1;
    const uint64_t EntryGuestSP = Sim.ReadXRegister(23);
    Sim.WriteSp(EntryGuestSP);
    Sim.WriteXRegister(9, H.NativeTargetSumArgsPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[1]));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::SuspendPoint));
    CHECK(H.CpuArea.InSimulation == 0);
    CHECK(Sim.ReadXRegister(9) == H.NativeTargetSumArgsPC);
    CHECK(ReadSpU64(Sim) == EntryGuestSP);
  }

  // 4. Misaligned 8-byte guest SP falls back cleanly to ExitFunctionSuspendResumePoint.
  {
    H.SetupState(Sim, /*AlignedGuestSP=*/false);
    const uint64_t EntryGuestSP = Sim.ReadXRegister(23);
    Sim.WriteSp(EntryGuestSP);
    Sim.WriteXRegister(9, H.NativeTargetSumArgsPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[1]));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::SuspendResumePoint));
    CHECK(H.CpuArea.InSimulation == 0);
    CHECK(Sim.ReadXRegister(9) == H.NativeTargetSumArgsPC);
    CHECK(ReadSpU64(Sim) == EntryGuestSP);
  }

  // 5. CallRetStack miss AND zero-HostRetPC guard route to check_target_ec with x9 == GuestReturnRIP.
  for (int Mode = 0; Mode < 2; ++Mode) {
    H.SetupState(Sim);
    if (Mode == 0) {
      H.CallRetStack[8] = 0xDEAD'BEEFULL; // RIP mismatch
    } else {
      H.CallRetStack[9] = 0; // Cleared slot {GuestRIP, 0}
    }
    Sim.WriteSp(Sim.ReadXRegister(23));
    Sim.WriteXRegister(9, H.NativeTargetSumArgsPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[1]));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::CheckTargetEC));
    CHECK(H.CpuArea.InSimulation == 0);
    CHECK(Sim.ReadXRegister(9) == FusedBoundaryHarness::GuestReturnRIP);
  }

  // 6. SwitchToFiber: native callee swaps TEB->ChpeV2CpuAreaInfo->EmulatorData[0] to FiberFrame;
  //    ExitFunctionECFusedFastReturn reloads x28 = &FiberFrame and pops FiberCallRetStack!
  {
    H.SetupState(Sim);
    Sim.WriteSp(Sim.ReadXRegister(23));
    Sim.WriteXRegister(9, H.NativeTargetFiberSwapPC);

    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.FusedStubPC[1]));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::FastReturnHit));
    CHECK(Sim.ReadXRegister(28) == reinterpret_cast<uint64_t>(&H.FiberFrame));
    CHECK(Sim.ReadXRegister(17) == reinterpret_cast<uint64_t>(&H.FiberCallRetStack[10]));
    CHECK(Sim.ReadXRegister(8) == 0x77ULL);
  }

  // 7. Inlined Dispatcher::l_ExitReturnToEC (fast path, cold AFPActive=1, cold SuspendDoorbell=1).
  {
    H.SetupState(Sim);
    Sim.WriteXRegister(10, H.SentinelExitReturnToECFast);
    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.InlineExitReturnToECPC));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::ExitReturnToECFast));
    CHECK(H.CpuArea.InSimulation == 0);
    CHECK(Sim.IndirectBranches == 2); // 1 `ret x9` + 1 sentinel `br x21`
    CHECK(Sim.FpcrWrites == 0);

    H.SetupState(Sim);
    H.Frame.AFPActive = 1;
    Sim.SimulatedFPCR = 0x0040'0007ULL;
    Sim.WriteXRegister(10, H.SentinelExitReturnToECFast);
    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.InlineExitReturnToECPC));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::ExitReturnToECFast));
    CHECK(H.Frame.AFPActive == 0);
    CHECK(Sim.SimulatedFPCR == 0x0040'0001ULL);
    CHECK(Sim.FpcrWrites == 1);
    CHECK(Sim.SawAFPActiveClearedBeforeInSimZero);

    H.SetupState(Sim);
    H.Frame.SuspendDoorbell = 1;
    Sim.WriteXRegister(10, H.SentinelExitReturnToECFast);
    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(H.InlineExitReturnToECPC));
    CHECK(Sim.ReadXRegister(20) == static_cast<uint64_t>(FusedBoundaryHarness::Outcome::SuspendPoint));
    CHECK(H.CpuArea.InSimulation == 0);
  }
}

TEST_CASE("Arm64ECFusedEntry - VIXL instruction-count microbenchmark (before vs after)") {
  FusedBoundaryHarness H;
  vixl::aarch64::Decoder Dec;
  CountingECSimulator Sim(&Dec);

  struct Metrics {
    uint64_t Insns {};
    uint64_t IndBranches {};
  };

  auto Measure = [&](uint64_t StartPC, uint64_t X0Override = 0, uint64_t X10Override = 0) -> Metrics {
    H.SetupState(Sim);
    if (X0Override) {
      Sim.WriteXRegister(0, X0Override);
    }
    if (X10Override) {
      Sim.WriteXRegister(10, X10Override);
    }
    Sim.RunFrom(reinterpret_cast<const vixl::aarch64::Instruction*>(StartPC));
    // Subtract 2 sentinel instructions (`movz x20; br x21`) and 1 sentinel indirect branch.
    return {Sim.ExecutedInsns - 2, Sim.IndirectBranches - 1};
  };

  // NativeTargetSumArgsPC executes 27 insns (incl. `ret`); subtract native callee body to isolate pure boundary overhead.
  constexpr uint64_t SumBodyInsns = 27;
  constexpr uint64_t SumBodyIndBranches = 1;

  const auto Base4 = Measure(H.BaselineFfsInt4PC);
  const auto Opt4 = Measure(H.ElidedFfsInt4PC);
  const auto Base6 = Measure(H.BaselineFfsInt6PC);
  const auto Opt6 = Measure(H.ElidedFfsInt6PC);
  const auto Base8 = Measure(H.BaselineFfsInt8PC);
  const auto Opt8 = Measure(H.ElidedFfsInt8PC);

  H.ComObj.RefCount = 41;
  const auto AutoLeaf = Measure(H.ElidedFfsAutoLeafPC, reinterpret_cast<uint64_t>(&H.ComObj));
  CHECK(H.ComObj.RefCount == 42);
  CHECK(Sim.ReadXRegister(8) == 42);

  const auto BaseCbRet = Measure(H.OldExitReturnToECPC, 0, H.SentinelExitReturnToECFast);
  const auto OptCbRet = Measure(H.InlineExitReturnToECPC, 0, H.SentinelExitReturnToECFast);

  const uint64_t Base4Ovh = Base4.Insns - SumBodyInsns;
  const uint64_t Opt4Ovh = Opt4.Insns - SumBodyInsns;
  const uint64_t Base6Ovh = Base6.Insns - SumBodyInsns;
  const uint64_t Opt6Ovh = Opt6.Insns - SumBodyInsns;
  const uint64_t Base8Ovh = Base8.Insns - SumBodyInsns;
  const uint64_t Opt8Ovh = Opt8.Insns - SumBodyInsns;
  const uint64_t AutoLeafOvh = AutoLeaf.Insns - 5; // #d3d12_device_factory_AddRef body is 5 insns

  std::printf("\n[Arm64ECFusedEntry VIXL Benchmark]\n"
              "  Int4 export boundary:   %2llu -> %2llu insns (%+.1f%%), %llu -> %llu indirect branches\n"
              "  Int6 export boundary:   %2llu -> %2llu insns (%+.1f%%), %llu -> %llu indirect branches\n"
              "  Int8 export boundary:   %2llu -> %2llu insns (%+.1f%%), %llu -> %llu indirect branches\n"
              "  COM AddRef auto-leaf:   %2llu -> %2llu insns (%+.1f%%), %llu -> %llu indirect branches\n"
              "  Callback ExitReturnEC:  %2llu -> %2llu insns (%+.1f%%), %llu -> %llu indirect branches\n",
              static_cast<unsigned long long>(Base4Ovh), static_cast<unsigned long long>(Opt4Ovh),
              (static_cast<double>(Opt4Ovh) - static_cast<double>(Base4Ovh)) * 100.0 / static_cast<double>(Base4Ovh),
              static_cast<unsigned long long>(Base4.IndBranches - SumBodyIndBranches),
              static_cast<unsigned long long>(Opt4.IndBranches - SumBodyIndBranches), static_cast<unsigned long long>(Base6Ovh),
              static_cast<unsigned long long>(Opt6Ovh),
              (static_cast<double>(Opt6Ovh) - static_cast<double>(Base6Ovh)) * 100.0 / static_cast<double>(Base6Ovh),
              static_cast<unsigned long long>(Base6.IndBranches - SumBodyIndBranches),
              static_cast<unsigned long long>(Opt6.IndBranches - SumBodyIndBranches), static_cast<unsigned long long>(Base8Ovh),
              static_cast<unsigned long long>(Opt8Ovh),
              (static_cast<double>(Opt8Ovh) - static_cast<double>(Base8Ovh)) * 100.0 / static_cast<double>(Base8Ovh),
              static_cast<unsigned long long>(Base8.IndBranches - SumBodyIndBranches),
              static_cast<unsigned long long>(Opt8.IndBranches - SumBodyIndBranches), static_cast<unsigned long long>(Base4Ovh),
              static_cast<unsigned long long>(AutoLeafOvh),
              (static_cast<double>(AutoLeafOvh) - static_cast<double>(Base4Ovh)) * 100.0 / static_cast<double>(Base4Ovh),
              static_cast<unsigned long long>(Base4.IndBranches - SumBodyIndBranches), static_cast<unsigned long long>(AutoLeaf.IndBranches - 1),
              static_cast<unsigned long long>(BaseCbRet.Insns), static_cast<unsigned long long>(OptCbRet.Insns),
              (static_cast<double>(OptCbRet.Insns) - static_cast<double>(BaseCbRet.Insns)) * 100.0 / static_cast<double>(BaseCbRet.Insns),
              static_cast<unsigned long long>(BaseCbRet.IndBranches), static_cast<unsigned long long>(OptCbRet.IndBranches));

  // Verify exact instruction and indirect-branch reductions on every path:
  //   Int4: -16 insns (66 -> 50, -24.2%), -2 indirect branches (5 -> 3)
  //   Int6: -17 insns (68 -> 51, -25.0%), -2 indirect branches (5 -> 3)
  //   Int8: -17 insns (69 -> 52, -24.6%), -2 indirect branches (5 -> 3)
  //   Auto-leaf: -44 insns (66 -> 22, -66.7%), -2 indirect branches (5 -> 3)
  //   Callback ExitReturnEC: -2 insns (12 -> 10, -16.7%), -1 indirect branch (2 -> 1)
  CHECK(Opt4Ovh <= Base4Ovh - 16);
  CHECK(Opt6Ovh <= Base6Ovh - 17);
  CHECK(Opt8Ovh <= Base8Ovh - 17);
  CHECK((Opt4.IndBranches - SumBodyIndBranches) == (Base4.IndBranches - SumBodyIndBranches) - 2);
  CHECK((Opt6.IndBranches - SumBodyIndBranches) == (Base6.IndBranches - SumBodyIndBranches) - 2);
  CHECK((Opt8.IndBranches - SumBodyIndBranches) == (Base8.IndBranches - SumBodyIndBranches) - 2);
  CHECK(AutoLeafOvh <= Base4Ovh / 2);
  CHECK(OptCbRet.Insns < BaseCbRet.Insns);
  CHECK(OptCbRet.IndBranches == BaseCbRet.IndBranches - 1);
}
#endif
