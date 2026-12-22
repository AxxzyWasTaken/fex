// SPDX-License-Identifier: MIT
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>

namespace FEXCore::WinRuntime {

// Windows TEB::TlsSlots holds TLS_MINIMUM_AVAILABLE (64) direct slots.
inline constexpr uint32_t TLS_SLOTS_COUNT = 64;

// Upper bound on MEM_EXTENDED_PARAMETER entries accepted by the WOW64 VirtualAlloc2 shim.
inline constexpr uint32_t MAX_EXTENDED_PARAMETERS = 64;

inline constexpr bool IsValidTlsSlot(uint32_t Slot) {
  return Slot < TLS_SLOTS_COUNT;
}

inline constexpr bool ValidateVirtualAlloc2Params(const void* ExtendedParameters, uint32_t ParameterCount) {
  if (ParameterCount == 0) {
    return true;
  }
  return ExtendedParameters != nullptr && ParameterCount <= MAX_EXTENDED_PARAMETERS;
}

// Validates that a PE LoadConfig field at [FieldOffset, FieldOffset + FieldSize)
// lies within both the data directory byte size and LoadConfig->Size.
inline constexpr bool IsLoadConfigFieldPresent(uint32_t DirectorySize, uint32_t StructSize, size_t FieldOffset, size_t FieldSize) {
  if (DirectorySize < sizeof(uint32_t)) {
    return false;
  }
  const uint64_t EffectiveSize = std::min<uint64_t>(DirectorySize, StructSize);
  const uint64_t EndOffset = static_cast<uint64_t>(FieldOffset) + static_cast<uint64_t>(FieldSize);
  if (EndOffset < FieldOffset) {
    return false;
  }
  return EffectiveSize >= EndOffset;
}

// Overflow-safe check that [RangeStart, RangeStart + RangeSize) lies within [ImageStart, ImageEnd].
inline constexpr bool IsAddressRangeWithinImage(uint64_t ImageStart, uint64_t ImageEnd, uint64_t RangeStart, uint64_t RangeSize) {
  if (ImageStart > ImageEnd || RangeStart < ImageStart || RangeStart > ImageEnd) {
    return false;
  }
  return RangeSize <= (ImageEnd - RangeStart);
}

// Overflow-safe check that [Rva, Rva + RangeSize) lies within [0, ImageSize].
inline constexpr bool IsRvaRangeWithinImage(uint64_t ImageSize, uint64_t Rva, uint64_t RangeSize) {
  if (Rva > ImageSize) {
    return false;
  }
  return RangeSize <= (ImageSize - Rva);
}

// Validates a PE IMAGE_BASE_RELOCATION block header at Offset within a TotalSize-byte
// relocation directory. Returns false on end-of-table, truncation, underflow, or corrupt SizeOfBlock.
inline constexpr bool ParseRelocationBlockHeader(uint64_t Offset, uint64_t TotalSize, uint32_t SizeOfBlock, uint32_t& OutEntryCount,
                                                 uint64_t& OutNextOffset) {
  constexpr uint64_t HeaderSize = 8; // sizeof(IMAGE_BASE_RELOCATION)
  if (TotalSize < HeaderSize || Offset > TotalSize - HeaderSize) {
    return false;
  }
  if (SizeOfBlock < HeaderSize || static_cast<uint64_t>(SizeOfBlock) > TotalSize - Offset) {
    return false;
  }
  OutEntryCount = (SizeOfBlock - static_cast<uint32_t>(HeaderSize)) / sizeof(uint16_t);
  OutNextOffset = Offset + static_cast<uint64_t>(SizeOfBlock);
  return true;
}

// Computes the exclusive end of an unmap interval [Address, End), treating Size == 0
// as a single-byte point query at Address and saturating on 64-bit overflow.
inline constexpr uint64_t ComputeUnmapEnd(uint64_t Address, uint64_t Size) {
  if (Size == 0) {
    return Address < std::numeric_limits<uint64_t>::max() ? (Address + 1) : std::numeric_limits<uint64_t>::max();
  }
  if (Size > std::numeric_limits<uint64_t>::max() - Address) {
    return std::numeric_limits<uint64_t>::max();
  }
  return Address + Size;
}

// Collects keys of all entries in a map keyed by BeginVA (whose value exposes EndVA via GetEndVA)
// that overlap [Address, ComputeUnmapEnd(Address, Size)).
template<typename MapT, typename GetEndVAFn, typename OutVecT>
void CollectOverlappingImageKeys(const MapT& MappedImages, uint64_t Address, uint64_t Size, GetEndVAFn&& GetEndVA, OutVecT& OutKeys) {
  OutKeys.clear();
  if (MappedImages.empty()) {
    return;
  }
  const uint64_t UnmapEnd = ComputeUnmapEnd(Address, Size);
  auto It = MappedImages.upper_bound(Address);
  if (It != MappedImages.begin()) {
    --It;
  }
  for (; It != MappedImages.end() && It->first < UnmapEnd; ++It) {
    const uint64_t EntryEnd = GetEndVA(It->second);
    if (EntryEnd > Address) {
      OutKeys.push_back(It->first);
    }
  }
}

// Overflow-safe interval construction for OvercommitTracker::MarkRange / UnmarkRange.
inline constexpr bool TryMakeOvercommitInterval(uint64_t Start, uint64_t Length, uint64_t& OutEnd) {
  if (Length == 0 || Length > std::numeric_limits<uint64_t>::max() - Start) {
    return false;
  }
  OutEnd = Start + Length;
  return true;
}

// Overflow-safe commit size calculation for OvercommitTracker's Wine path.
inline constexpr bool ComputeWineOvercommitSize(uintptr_t AllocationBase, uintptr_t BaseAddress, size_t RegionSize, size_t& OutCommitSize) {
  if (BaseAddress < AllocationBase || RegionSize == 0) {
    return false;
  }
  const size_t Prefix = BaseAddress - AllocationBase;
  if (RegionSize > std::numeric_limits<size_t>::max() - Prefix) {
    return false;
  }
  OutCommitSize = Prefix + RegionSize;
  return true;
}

// Computes the page-aligned commit address and clamped commit size for OvercommitTracker's native path.
inline constexpr bool ComputeNativeOvercommitSize(uint64_t FaultAddress, uint64_t IntervalEnd, uint64_t PageMask, size_t MaxFaultCommitSize,
                                                  uint64_t& OutAlignedAddress, size_t& OutCommitSize) {
  if (IntervalEnd <= FaultAddress || MaxFaultCommitSize == 0) {
    return false;
  }
  OutAlignedAddress = FaultAddress & PageMask;
  const uint64_t Available = IntervalEnd - OutAlignedAddress;
  OutCommitSize = static_cast<size_t>(std::min<uint64_t>(Available, static_cast<uint64_t>(MaxFaultCommitSize)));
  return OutCommitSize != 0;
}

inline constexpr bool ValidateMultiByteToWideCharArgs(const char* Src, int CbMultiByte, const void* Dst, int CchWideChar,
                                                      uint32_t& OutSrcBytes) {
  if (!Src || CbMultiByte == 0 || CbMultiByte < -1 || CchWideChar < 0) {
    return false;
  }
  if (CchWideChar > 0 && (!Dst || Dst == static_cast<const void*>(Src))) {
    return false;
  }
  size_t Bytes = 0;
  if (CbMultiByte == -1) {
    Bytes = std::strlen(Src) + 1;
  } else {
    Bytes = static_cast<size_t>(CbMultiByte);
  }
  if (Bytes > std::numeric_limits<uint32_t>::max()) {
    return false;
  }
  OutSrcBytes = static_cast<uint32_t>(Bytes);
  return true;
}

template<typename WideCharT>
inline constexpr bool ValidateWideCharToMultiByteArgs(const WideCharT* Src, int CchWideChar, const void* Dst, int CbMultiByte,
                                                      uint32_t& OutSrcBytes) {
  if (!Src || CchWideChar == 0 || CchWideChar < -1 || CbMultiByte < 0) {
    return false;
  }
  if (CbMultiByte > 0 && (!Dst || Dst == static_cast<const void*>(Src))) {
    return false;
  }
  size_t Chars = 0;
  if (CchWideChar == -1) {
    while (Src[Chars] != 0) {
      ++Chars;
    }
    ++Chars;
  } else {
    Chars = static_cast<size_t>(CchWideChar);
  }
  if (Chars > std::numeric_limits<uint32_t>::max() / sizeof(WideCharT)) {
    return false;
  }
  OutSrcBytes = static_cast<uint32_t>(Chars * sizeof(WideCharT));
  return true;
}

// Measures the byte length of a Windows PEB UTF-16 environment block without reading past
// a single-NUL empty environment block. Returns false on null pointer or uint32_t overflow.
template<typename WideCharT>
inline constexpr bool MeasureUtf16EnvironmentBytes(const WideCharT* EnvW, uint32_t& OutBytes) {
  if (!EnvW) {
    OutBytes = 0;
    return false;
  }
  if (EnvW[0] == 0) {
    OutBytes = 0;
    return true;
  }
  constexpr size_t MaxChars = std::numeric_limits<uint32_t>::max() / sizeof(WideCharT);
  size_t Idx = 0;
  while (EnvW[Idx] != 0) {
    while (EnvW[Idx] != 0) {
      ++Idx;
      if (Idx >= MaxChars) {
        OutBytes = 0;
        return false;
      }
    }
    ++Idx;
    if (Idx >= MaxChars) {
      OutBytes = 0;
      return false;
    }
  }
  // Include the final empty-string terminating NUL character.
  OutBytes = static_cast<uint32_t>((Idx + 1) * sizeof(WideCharT));
  return true;
}

inline constexpr unsigned char AsciiToLower(unsigned char C) {
  return (C >= 'A' && C <= 'Z') ? static_cast<unsigned char>(C + ('a' - 'A')) : C;
}

inline constexpr bool AsciiIEqualsN(const char* A, const char* B, size_t Len) {
  for (size_t i = 0; i < Len; ++i) {
    if (AsciiToLower(static_cast<unsigned char>(A[i])) != AsciiToLower(static_cast<unsigned char>(B[i]))) {
      return false;
    }
  }
  return true;
}

// Case-insensitive lookup in a double-NUL-terminated ANSI environment block ("NAME=VALUE\0...\0").
inline const char* LookupEnvValue(const char* EnvBlock, const char* VarName) {
  if (!EnvBlock || !VarName || VarName[0] == '\0') {
    return nullptr;
  }
  const size_t VarNameLen = std::strlen(VarName);
  const char* It = EnvBlock;
  while (*It != '\0') {
    const char* Eq = std::strchr(It, '=');
    if (Eq && static_cast<size_t>(Eq - It) == VarNameLen && AsciiIEqualsN(It, VarName, VarNameLen)) {
      return Eq + 1;
    }
    It += std::strlen(It) + 1;
  }
  return nullptr;
}

} // namespace FEXCore::WinRuntime
