// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/MathUtils.h>

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <elf.h>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace FEXCore::Utils::ELFLoader {

inline constexpr uint32_t MaxSymlinkDepth = 40;

struct ProcStatMemFields {
  uint64_t start_code {};
  uint64_t end_code {};
  uint64_t start_stack {};
  uint64_t start_data {};
  uint64_t end_data {};
  uint64_t start_brk {};
  uint64_t arg_start {};
  uint64_t arg_end {};
  uint64_t env_start {};
  uint64_t env_end {};
};

// Parse fields 26..28 and 45..51 from /proc/self/stat safely even when field 2
// (comm) contains whitespace or nested parentheses.
[[nodiscard]] inline bool ParseProcSelfStatMemFields(std::string_view StatText, ProcStatMemFields& Out) {
  const size_t CloseParen = StatText.rfind(')');
  if (CloseParen == std::string_view::npos || CloseParen + 1 >= StatText.size()) {
    return false;
  }

  // Copy the slice after the final ')' into a null-terminated string for sscanf.
  std::string Tail(StatText.substr(CloseParen + 1));

  unsigned long long start_code {}, end_code {}, start_stack {}, start_data {}, end_data {};
  unsigned long long start_brk {}, arg_start {}, arg_end {}, env_start {}, env_end {};

  // Fields begin at field 3 (state) right after the closing ')' of field 2 (comm).
  const int ItemsRead = std::sscanf(Tail.c_str(),
                                    " %*c %*d %*d "          // 3 to 5
                                    "%*d %*d %*d %*u %*u "   // 6 to 10
                                    "%*u %*u %*u %*u %*u "   // 11 to 15
                                    "%*d %*d %*d %*d %*d "   // 16 to 20
                                    "%*d %*u %*u %*d %*u "   // 21 to 25
                                    "%llu %llu %llu %*u %*u " // 26 to 30
                                    "%*u %*u %*u %*u %*u "   // 31 to 35
                                    "%*u %*u %*d %*d %*u "   // 36 to 40
                                    "%*u %*u %*u %*d %llu "  // 41 to 45
                                    "%llu %llu %llu %llu %llu " // 46 to 50
                                    "%llu",                  // 51
                                    &start_code, &end_code, &start_stack, &start_data, &end_data, &start_brk, &arg_start, &arg_end,
                                    &env_start, &env_end);

  if (ItemsRead != 10) {
    return false;
  }

  Out.start_code = start_code;
  Out.end_code = end_code;
  Out.start_stack = start_stack;
  Out.start_data = start_data;
  Out.end_data = end_data;
  Out.start_brk = start_brk;
  Out.arg_start = arg_start;
  Out.arg_end = arg_end;
  Out.env_start = env_start;
  Out.env_end = env_end;
  return true;
}

[[nodiscard]] constexpr std::optional<uint64_t> CheckedAlignUpPow2(uint64_t Value, size_t PageSize) noexcept {
  if (PageSize == 0 || !std::has_single_bit(PageSize)) {
    return std::nullopt;
  }
  const uint64_t Mask = static_cast<uint64_t>(PageSize) - 1;
  if (Value > std::numeric_limits<uint64_t>::max() - Mask) {
    return std::nullopt;
  }
  return (Value + Mask) & ~Mask;
}

[[nodiscard]] constexpr std::optional<size_t> CalculateDynElfSpan(std::span<const Elf64_Phdr> Headers, size_t PageSize) noexcept {
  if (PageSize == 0 || !std::has_single_bit(PageSize)) {
    return std::nullopt;
  }

  bool HadPtLoad = false;
  uint64_t MinMapAddress = std::numeric_limits<uint64_t>::max();
  uint64_t MaxMapAddress = 0;
  for (const auto& Header : Headers) {
    if (Header.p_type != PT_LOAD) {
      continue;
    }
    if (Header.p_filesz > Header.p_memsz || Header.p_memsz > std::numeric_limits<uint64_t>::max() - Header.p_vaddr) {
      return std::nullopt;
    }
    HadPtLoad = true;
    const uint64_t SegStart = FEXCore::AlignDownPowerOf2(Header.p_vaddr, PageSize);
    const uint64_t SegEnd = Header.p_vaddr + Header.p_memsz;
    MinMapAddress = std::min(MinMapAddress, SegStart);
    MaxMapAddress = std::max(MaxMapAddress, SegEnd);
  }

  if (!HadPtLoad || MaxMapAddress < MinMapAddress) {
    return std::nullopt;
  }

  const auto AlignedSpan = CheckedAlignUpPow2(MaxMapAddress - MinMapAddress, PageSize);
  if (!AlignedSpan || *AlignedSpan == 0 || *AlignedSpan > std::numeric_limits<size_t>::max()) {
    return std::nullopt;
  }
  return static_cast<size_t>(*AlignedSpan);
}

struct SegmentFileMapPlan {
  bool HasFileData {};
  uintptr_t Addr {};
  size_t Size {};
  off_t Offset {};
};

[[nodiscard]] constexpr std::optional<SegmentFileMapPlan> PlanSegmentFileMap(uintptr_t Base, const Elf64_Phdr& Header,
                                                                             size_t PageSize) noexcept {
  if (PageSize == 0 || !std::has_single_bit(PageSize)) {
    return std::nullopt;
  }
  if (Header.p_filesz > Header.p_memsz || Header.p_memsz > std::numeric_limits<uint64_t>::max() - Header.p_vaddr) {
    return std::nullopt;
  }

  const uint64_t AlignedVAddr = FEXCore::AlignDownPowerOf2(Header.p_vaddr, PageSize);
  const uint64_t PageOffset = Header.p_vaddr - AlignedVAddr;
  if (AlignedVAddr > std::numeric_limits<uint64_t>::max() - static_cast<uint64_t>(Base)) {
    return std::nullopt;
  }

  if (Header.p_filesz == 0) {
    // Pure BSS segment: no file mapping is needed; anonymous pages are allocated in the BSS step.
    return SegmentFileMapPlan {.HasFileData = false};
  }

  if (Header.p_offset < PageOffset) {
    return std::nullopt;
  }
  if (Header.p_filesz > std::numeric_limits<uint64_t>::max() - PageOffset) {
    return std::nullopt;
  }

  const auto AlignedSize = CheckedAlignUpPow2(Header.p_filesz + PageOffset, PageSize);
  if (!AlignedSize || *AlignedSize == 0 || *AlignedSize > std::numeric_limits<size_t>::max()) {
    return std::nullopt;
  }

  const uint64_t FileOffset = Header.p_offset - PageOffset;
  if (FileOffset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
    return std::nullopt;
  }

  return SegmentFileMapPlan {
    .HasFileData = true,
    .Addr = static_cast<uintptr_t>(static_cast<uint64_t>(Base) + AlignedVAddr),
    .Size = static_cast<size_t>(*AlignedSize),
    .Offset = static_cast<off_t>(FileOffset),
  };
}

struct SegmentBssPlan {
  bool HasBss {};
  bool ClearTail {};
  uintptr_t ClearAddr {};
  size_t ClearSize {};
  uintptr_t AnonAddr {};
  size_t AnonSize {};
};

[[nodiscard]] constexpr std::optional<SegmentBssPlan> PlanSegmentBss(uintptr_t Base, const Elf64_Phdr& Header,
                                                                     size_t PageSize) noexcept {
  if (PageSize == 0 || !std::has_single_bit(PageSize)) {
    return std::nullopt;
  }
  if (Header.p_filesz > Header.p_memsz || Header.p_memsz > std::numeric_limits<uint64_t>::max() - Header.p_vaddr) {
    return std::nullopt;
  }
  if (Header.p_memsz == Header.p_filesz) {
    return SegmentBssPlan {.HasBss = false};
  }

  const uint64_t MemEndRel = Header.p_vaddr + Header.p_memsz;
  if (MemEndRel > std::numeric_limits<uint64_t>::max() - static_cast<uint64_t>(Base)) {
    return std::nullopt;
  }

  const uint64_t MemEnd = static_cast<uint64_t>(Base) + MemEndRel;
  const auto BSSPageEnd = CheckedAlignUpPow2(MemEnd, PageSize);
  if (!BSSPageEnd) {
    return std::nullopt;
  }

  if (Header.p_filesz == 0) {
    // Pure BSS segment: no file page was mapped, so map the entire [Start(vaddr), End(vaddr+memsz)) anonymously.
    const uint64_t AnonStart = static_cast<uint64_t>(Base) + FEXCore::AlignDownPowerOf2(Header.p_vaddr, PageSize);
    if (*BSSPageEnd < AnonStart || (*BSSPageEnd - AnonStart) > std::numeric_limits<size_t>::max()) {
      return std::nullopt;
    }
    return SegmentBssPlan {
      .HasBss = true,
      .ClearTail = false,
      .AnonAddr = static_cast<uintptr_t>(AnonStart),
      .AnonSize = static_cast<size_t>(*BSSPageEnd - AnonStart),
    };
  }

  const uint64_t BSSStart = static_cast<uint64_t>(Base) + Header.p_vaddr + Header.p_filesz;
  const auto BSSPageStart = CheckedAlignUpPow2(BSSStart, PageSize);
  if (!BSSPageStart || *BSSPageEnd < *BSSPageStart) {
    return std::nullopt;
  }

  const uint64_t ClearBytes = *BSSPageStart - BSSStart;
  const uint64_t AnonBytes = *BSSPageEnd - *BSSPageStart;
  if (ClearBytes > std::numeric_limits<size_t>::max() || AnonBytes > std::numeric_limits<size_t>::max()) {
    return std::nullopt;
  }

  return SegmentBssPlan {
    .HasBss = true,
    .ClearTail = ClearBytes > 0,
    .ClearAddr = static_cast<uintptr_t>(BSSStart),
    .ClearSize = static_cast<size_t>(ClearBytes),
    .AnonAddr = static_cast<uintptr_t>(*BSSPageStart),
    .AnonSize = static_cast<size_t>(AnonBytes),
  };
}

// Computes the base virtual address corresponding to file offset 0 (used to derive AT_PHDR).
// Prefers the PT_LOAD covering e_phoff, falling back to the first PT_LOAD, rather than assuming phdrs[0] is PT_LOAD.
[[nodiscard]] constexpr std::optional<uintptr_t> ComputeElfFileBase(uintptr_t LoadBase, uint64_t PhOff,
                                                                    std::span<const Elf64_Phdr> Headers) noexcept {
  const Elf64_Phdr* FirstLoad = nullptr;
  for (const auto& Header : Headers) {
    if (Header.p_type != PT_LOAD) {
      continue;
    }
    if (!FirstLoad) {
      FirstLoad = &Header;
    }
    if (Header.p_filesz <= std::numeric_limits<uint64_t>::max() - Header.p_offset &&
        PhOff >= Header.p_offset && PhOff < Header.p_offset + Header.p_filesz) {
      return static_cast<uintptr_t>(static_cast<uint64_t>(LoadBase) + Header.p_vaddr - Header.p_offset);
    }
  }
  if (FirstLoad) {
    return static_cast<uintptr_t>(static_cast<uint64_t>(LoadBase) + FirstLoad->p_vaddr - FirstLoad->p_offset);
  }
  return std::nullopt;
}

[[nodiscard]] constexpr bool CheckedAddU64(uint64_t& Acc, uint64_t Delta) noexcept {
  if (Delta > std::numeric_limits<uint64_t>::max() - Acc) {
    return false;
  }
  Acc += Delta;
  return true;
}

} // namespace FEXCore::Utils::ELFLoader
