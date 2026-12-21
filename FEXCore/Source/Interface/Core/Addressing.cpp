// SPDX-License-Identifier: MIT
#include "Interface/Core/Addressing.h"

#include "Interface/IR/IREmitter.h"
#include "FEXCore/Utils/LogManager.h"
#include "FEXCore/Utils/MathUtils.h"
#include "Interface/IR/IR.h"

#include <limits>

namespace FEXCore::IR {

Ref LoadEffectiveAddress(IREmitter* IREmit, const AddressMode& A, IR::OpSize GPRSize, bool AddSegmentBase, bool AllowUpperGarbage,
                         const AddrCacheContext* CacheCtx) {
  if (!A.Base && A.BaseGPR == AddressMode::RIPAnchorGPR) {
    // 4 KB page-aligned RIP-relative anchor lookup for LEA / fallback address calculation.
    // On cache hit, reuse the page anchor with a 1-instruction ADD; on miss, emit the exact
    // EntrypointOffset directly so single accesses never regress.
    Ref Base = nullptr;
    int64_t Residual = A.Offset;
    if (CacheCtx && CacheCtx->Cache && A.Cacheable && GPRSize == OpSize::i64Bit) {
      const AddrBaseCache::AnchorKey Key {
        .BaseVer = 0,
        .BaseGPR = AddressMode::RIPAnchorGPR,
        .GPRSize = GPRSize,
        .AnchorOffset = A.RIPAnchorOffset,
      };
      if (Ref Anchor = CacheCtx->Cache->LookupRIPAnchor(Key, CacheCtx->InstIndex)) {
        Base = Anchor;
      } else {
        Base = IREmit->_EntrypointOffset(GPRSize, A.RIPAnchorOffset + A.Offset);
        if (A.Offset == 0) {
          CacheCtx->Cache->InsertRIPAnchor(Key, Base, CacheCtx->InstIndex);
        }
        Residual = 0;
      }
    } else {
      Base = IREmit->_EntrypointOffset(GPRSize, A.RIPAnchorOffset + A.Offset);
      Residual = 0;
    }

    AddressMode Resolved = A;
    Resolved.Base = Base;
    Resolved.BaseGPR = AddressMode::InvalidGPR;
    Resolved.Offset = Residual;
    Resolved.Cacheable = false;
    return LoadEffectiveAddress(IREmit, Resolved, GPRSize, AddSegmentBase, AllowUpperGarbage, CacheCtx);
  }

  const bool HasSeg = AddSegmentBase && A.Segment != nullptr;
  const bool HasBase = A.HasBase();
  const bool HasIndex = A.HasIndex();
  const bool IsNonTrivial = (HasBase && HasIndex) || (HasIndex && A.IndexScale != 1) || ((HasBase || HasIndex) && HasSeg);

  AddrCacheKey Key {};
  const bool UseCache = CacheCtx && CacheCtx->Cache && A.Cacheable && IsNonTrivial;
  if (UseCache) {
    Key = AddrCacheKey {
      .BaseVer = A.BaseGPR < CacheCtx->Cache->GPRVersion.size() ? CacheCtx->Cache->GPRVersion[A.BaseGPR] : 0U,
      .IndexVer = A.IndexGPR < CacheCtx->Cache->GPRVersion.size() ? CacheCtx->Cache->GPRVersion[A.IndexGPR] : 0U,
      .SegVer = HasSeg ? CacheCtx->Cache->SegVersion : 0U,
      .BaseGPR = A.BaseGPR,
      .IndexGPR = A.IndexGPR,
      .IndexScale = HasIndex ? A.IndexScale : uint8_t {1},
      .SegmentPrefix = HasSeg ? A.SegmentPrefix : uint8_t {0},
      .AddrSize = A.AddrSize,
      .GPRSize = GPRSize,
    };

    if (A.Offset == 0) {
      if (Ref Hit = CacheCtx->Cache->Lookup(Key, CacheCtx->InstIndex)) {
        return Hit;
      }
    } else if (A.AddrSize == GPRSize) {
      if (Ref Hit = CacheCtx->Cache->Lookup(Key, CacheCtx->InstIndex)) {
        return IREmit->Add(GPRSize, Hit, A.Offset);
      }
    }
  }

  Ref Base = A.Base;
  if (!Base && A.BaseGPR != AddressMode::InvalidGPR) {
    LOGMAN_THROW_A_FMT(CacheCtx && CacheCtx->LoadGPR, "Deferred BaseGPR requires CacheCtx");
    Base = CacheCtx->LoadGPR(CacheCtx->Ctx, A.BaseGPR, GPRSize);
  }

  Ref Index = A.Index;
  if (!Index && A.IndexGPR != AddressMode::InvalidGPR) {
    LOGMAN_THROW_A_FMT(CacheCtx && CacheCtx->LoadGPR, "Deferred IndexGPR requires CacheCtx");
    Index = CacheCtx->LoadGPR(CacheCtx->Ctx, A.IndexGPR, GPRSize);
  }

  Ref Tmp = Base;

  if (A.Offset) {
    Tmp = Tmp ? IREmit->Add(GPRSize, Tmp, A.Offset) : IREmit->Constant(A.Offset);
  }

  if (Index) {
    if (A.IndexScale != 1) {
      uint32_t Log2 = FEXCore::ilog2(A.IndexScale);

      if (Tmp) {
        Tmp = IREmit->_AddShift(GPRSize, Tmp, Index, ShiftType::LSL, Log2);
      } else {
        Tmp = IREmit->_Lshl(GPRSize, Index, IREmit->Constant(Log2));
      }
    } else {
      Tmp = Tmp ? IREmit->Add(GPRSize, Tmp, Index) : Index;
    }
  }

  // For 64-bit AddrSize can be 32-bit or 64-bit
  // For 32-bit AddrSize can be 32-bit or 16-bit
  //
  // If the AddrSize is not the GPRSize then we need to clear the upper bits.
  if ((A.AddrSize < GPRSize) && !AllowUpperGarbage && Tmp) {
    uint32_t Bits = IR::OpSizeAsBits(A.AddrSize);

    if (Base || Index) {
      Tmp = IREmit->_Bfe(GPRSize, Bits, 0, Tmp);
    } else if (A.Offset) {
      uint64_t X = A.Offset;
      X &= (1ull << Bits) - 1;
      Tmp = IREmit->Constant(X);
    }
  }

  if (HasSeg) {
    Tmp = Tmp ? IREmit->Add(GPRSize, Tmp, A.Segment) : A.Segment;
  }

  Ref Result = Tmp ?: IREmit->Constant(0);
  if (UseCache && A.Offset == 0 && !(AllowUpperGarbage && A.AddrSize < GPRSize)) {
    CacheCtx->Cache->Insert(Key, Result, CacheCtx->InstIndex);
  }

  return Result;
}

AddressMode SelectAddressMode(IREmitter* IREmit, const AddressMode& A, IR::OpSize GPRSize, bool HostSupportsTSOImm9, bool AtomicTSO,
                              bool Vector, IR::OpSize AccessSize, const AddrCacheContext* CacheCtx) {
  const auto Is32Bit = GPRSize == OpSize::i32Bit;
  const auto GPRSizeMatchesAddrSize = A.AddrSize == GPRSize;
  const auto OffsetIndexToLargeFor32Bit = Is32Bit && (A.Offset <= -16384 || A.Offset >= 16384);
  if (!GPRSizeMatchesAddrSize || OffsetIndexToLargeFor32Bit) {
    // If address size doesn't match GPR size then no optimizations can occur.
    return {
      .Base = LoadEffectiveAddress(IREmit, A, GPRSize, true, false, CacheCtx),
      .Index = IREmit->Invalid(),
    };
  }

  // Loadstore rules:
  // Non-TSO GPR:
  // * LDR/STR:   [Reg]
  // * LDR/STR:   [Reg + Reg, {Shift <AccessSize>}]
  //   * Can't use with 32-bit
  // * LDR/STR:   [Reg + [0,4095] * <AccessSize>]
  //   * Imm must be smaller than 16k with 32-bit
  // * LDUR/STUR: [Reg + [-256, 255]]
  //
  // TSO GPR:
  // * ARMv8.0:
  //  LDAR/STLR: [Reg]
  // * FEAT_LRCPC:
  //  LDAPR: [Reg]
  // * FEAT_LRCPC2:
  //  LDAPUR/STLUR: [Reg + [-256, 255]]
  //
  // Non-TSO Vector:
  // * LDR/STR: [Reg + [0,4095] * <AccessSize>]
  // * LDUR/STUR: [Reg + [-256,255]]
  //
  // TSO Vector:
  // * ARMv8.0:
  //   Just DMB + previous
  // * FEAT_LRCPC3 (Unsupported by FEXCore currently):
  //   LDAPUR/STLUR: [Reg + [-256,255]]

  const auto AccessSizeAsImm = OpSizeToSize(AccessSize);
  const bool OffsetIsSIMM9 = A.Offset && A.Offset >= -256 && A.Offset <= 255;
  const bool OffsetIsUnsignedScaled = A.Offset > 0 && (A.Offset & (AccessSizeAsImm - 1)) == 0 && (A.Offset / AccessSizeAsImm) <= 4095;

  // 4 KB page-aligned RIP-relative anchor caching for 64-bit IAT/global loads & stores.
  // Because page-aligned relocation shifts Entry by multiples of 4096, PageResidual = (TargetAddr & 0xFFF)
  // is relocation-invariant. On a miss, only split when PageResidual folds directly into [anchor, #imm]
  // (0 extra instructions vs exact EntrypointOffset); on a hit, every subsequent access to the same 4 KB
  // page drops from 3-insn mov/movk/movk + ldr (4 insns) to 1-insn ldr [anchor, #imm] (or add + ldr = 2 insns).
  if (!A.Base && A.BaseGPR == AddressMode::RIPAnchorGPR && !Is32Bit && GPRSizeMatchesAddrSize && !A.HasIndex() && !A.Segment &&
      CacheCtx && CacheCtx->Cache && A.Cacheable) {
    const AddrBaseCache::AnchorKey Key {
      .BaseVer = 0,
      .BaseGPR = AddressMode::RIPAnchorGPR,
      .GPRSize = GPRSize,
      .AnchorOffset = A.RIPAnchorOffset,
    };
    const bool FitsMemImm = (A.Offset == 0) || (AtomicTSO && !Vector && HostSupportsTSOImm9 && OffsetIsSIMM9) ||
                            (!AtomicTSO && (OffsetIsSIMM9 || OffsetIsUnsignedScaled));
    Ref Anchor = CacheCtx->Cache->LookupRIPAnchor(Key, CacheCtx->InstIndex);
    if (Anchor) {
      if (FitsMemImm) {
        return {
          .Base = Anchor,
          .Index = A.Offset != 0 ? IREmit->Constant(A.Offset) : IREmit->Invalid(),
          .IndexType = MemOffsetType::SXTX,
          .IndexScale = 1,
        };
      }
      return {
        .Base = IREmit->Add(GPRSize, Anchor, static_cast<uint64_t>(A.Offset)),
        .Index = IREmit->Invalid(),
      };
    }
    if (FitsMemImm) {
      Anchor = IREmit->_EntrypointOffset(GPRSize, A.RIPAnchorOffset);
      CacheCtx->Cache->InsertRIPAnchor(Key, Anchor, CacheCtx->InstIndex);
      return {
        .Base = Anchor,
        .Index = A.Offset != 0 ? IREmit->Constant(A.Offset) : IREmit->Invalid(),
        .IndexType = MemOffsetType::SXTX,
        .IndexScale = 1,
      };
    }
    return {
      .Base = IREmit->_EntrypointOffset(GPRSize, A.RIPAnchorOffset + A.Offset),
      .Index = IREmit->Invalid(),
    };
  }

  if ((AtomicTSO && !Vector && HostSupportsTSOImm9 && OffsetIsSIMM9) || (!AtomicTSO && (OffsetIsSIMM9 || OffsetIsUnsignedScaled))) {
    // Peel off the offset
    AddressMode B = A;
    B.Offset = 0;

    return {
      .Base = LoadEffectiveAddress(IREmit, B, GPRSize, true /* AddSegmentBase */, false, CacheCtx),
      .Index = IREmit->Constant(A.Offset),
      .IndexType = MemOffsetType::SXTX,
      .IndexScale = 1,
    };
  }

  // Anchor caching for large/negative single-base offsets:
  // 1. 256-byte aligned anchor + SIMM9 residual [0, 255] when the anchor fits a 1-instruction
  //    ADD/SUB immediate (non-TSO <= 16B and LRCPC2 TSO GPR <= 8B).
  // 2. 4 KiB page-aligned anchor + aligned unsigned-scaled residual [0, 4095] for aligned
  //    non-TSO offsets outside the 256-byte 1-instruction ADD/SUB set (up to +-16 MiB),
  //    turning 2-3 instruction large-offset accesses into 2 instructions on miss and 1 on hit.
  // 3. 4 KiB page-boundary anchor + negative SIMM9 residual [-256, -1] for offsets just below
  //    a 4 KiB multiple (e.g. [rbp - 0x1008] or unaligned [rbx + 0x1FF4]) on both non-TSO and
  //    LRCPC2 TSO, reusing the same 4 KiB anchor across the page boundary.
  const bool CanUseAnchor = !AtomicTSO || (!Vector && HostSupportsTSOImm9 && AccessSize <= OpSize::i64Bit);
  const bool OffsetAlreadyFolds =
    AtomicTSO ? (!Vector && HostSupportsTSOImm9 && OffsetIsSIMM9) : (OffsetIsSIMM9 || OffsetIsUnsignedScaled);
  if (CanUseAnchor && !Is32Bit && GPRSizeMatchesAddrSize && !OffsetAlreadyFolds && A.Offset != 0 &&
      A.HasBase() && !A.HasIndex() && !A.Segment && AccessSize <= OpSize::i128Bit &&
      CacheCtx && CacheCtx->Cache && A.Cacheable && A.BaseGPR < CacheCtx->Cache->GPRVersion.size()) {
    constexpr int64_t MaxPageAnchorOffset = 0xFFF000LL;
    auto FitsImmAddSub = [](int64_t Offset) {
      if (Offset == 0 || Offset == std::numeric_limits<int64_t>::min()) {
        return false;
      }
      const uint64_t Abs = Offset < 0 ? -static_cast<uint64_t>(Offset) : static_cast<uint64_t>(Offset);
      return Abs <= 0xFFFULL || ((Abs & 0xFFFULL) == 0 && (Abs >> 12) <= 0xFFFULL);
    };

    int64_t AnchorOffset = 0;
    int64_t Residual = 0;

    // Tier 1: 256-byte aligned anchor with SIMM9 residual in [0, 255].
    const int64_t Anchor256 = A.Offset & ~0xFFLL;
    if (FitsImmAddSub(Anchor256)) {
      AnchorOffset = Anchor256;
      Residual = A.Offset - AnchorOffset;
    } else if (!AtomicTSO && (A.Offset & (AccessSizeAsImm - 1)) == 0 &&
               A.Offset >= -MaxPageAnchorOffset && A.Offset <= (MaxPageAnchorOffset + 0xFFFLL)) {
      // Tier 2: 4 KiB page-aligned anchor with aligned unsigned-scaled residual in [0, 4095].
      const int64_t PageAnchor = A.Offset & ~0xFFFLL;
      if (FitsImmAddSub(PageAnchor)) {
        AnchorOffset = PageAnchor;
        Residual = A.Offset - AnchorOffset;
      }
    } else if (A.Offset >= -(MaxPageAnchorOffset + 256) && A.Offset <= (MaxPageAnchorOffset - 1) &&
               (A.Offset & 0xFFFLL) >= 0xF00LL) {
      // Tier 3: 4 KiB page-boundary anchor with negative SIMM9 residual in [-256, -1].
      const int64_t BoundaryAnchor = (A.Offset & ~0xFFFLL) + 0x1000LL;
      if (FitsImmAddSub(BoundaryAnchor)) {
        AnchorOffset = BoundaryAnchor;
        Residual = A.Offset - AnchorOffset;
      }
    }

    if (AnchorOffset != 0) {
      const AddrBaseCache::AnchorKey Key {
        .BaseVer = CacheCtx->Cache->GPRVersion[A.BaseGPR],
        .BaseGPR = A.BaseGPR,
        .GPRSize = GPRSize,
        .AnchorOffset = AnchorOffset,
      };

      Ref Anchor = CacheCtx->Cache->LookupAnchor(Key, CacheCtx->InstIndex);
      if (!Anchor) {
        Ref Base = A.Base;
        if (!Base) {
          LOGMAN_THROW_A_FMT(CacheCtx->LoadGPR, "Deferred BaseGPR requires CacheCtx->LoadGPR");
          Base = CacheCtx->LoadGPR(CacheCtx->Ctx, A.BaseGPR, GPRSize);
        }
        Anchor = IREmit->Add(GPRSize, Base, static_cast<uint64_t>(AnchorOffset));
        CacheCtx->Cache->InsertAnchor(Key, Anchor, CacheCtx->InstIndex);
      }

      return {
        .Base = Anchor,
        .Index = Residual != 0 ? IREmit->Constant(Residual) : IREmit->Invalid(),
        .IndexType = MemOffsetType::SXTX,
        .IndexScale = 1,
      };
    }
  }

  if (AtomicTSO) {
    // TODO: LRCPC3 support for vector Imm9.
  } else if (!Is32Bit && A.HasBase() && (A.HasIndex() || A.Segment) && !A.Offset && (A.IndexScale == 1 || A.IndexScale == AccessSizeAsImm)) {
    AddressMode B = A;
    if (!B.Base && B.BaseGPR != AddressMode::InvalidGPR) {
      LOGMAN_THROW_A_FMT(CacheCtx && CacheCtx->LoadGPR, "Deferred BaseGPR requires CacheCtx");
      B.Base = CacheCtx->LoadGPR(CacheCtx->Ctx, B.BaseGPR, GPRSize);
    }
    if (!B.Index && B.IndexGPR != AddressMode::InvalidGPR) {
      LOGMAN_THROW_A_FMT(CacheCtx && CacheCtx->LoadGPR, "Deferred IndexGPR requires CacheCtx");
      B.Index = CacheCtx->LoadGPR(CacheCtx->Ctx, B.IndexGPR, GPRSize);
    }

    // ScaledRegisterLoadstore
    if (B.Index && B.Segment) {
      B.Base = IREmit->Add(GPRSize, B.Base, B.Segment);
    } else if (B.Segment) {
      B.Index = B.Segment;
      B.IndexScale = 1;
    }

    return B;
  }

  if (Vector || !AtomicTSO) {
    if ((A.HasBase() || A.Segment) && A.Offset) {
      const bool Const_16K = A.Offset > -16384 && A.Offset < 16384 && GPRSizeMatchesAddrSize && Is32Bit;

      if (!Is32Bit || Const_16K) {
        // Peel off the offset
        AddressMode B = A;
        B.Offset = 0;

        return {
          .Base = LoadEffectiveAddress(IREmit, B, GPRSize, true /* AddSegmentBase */, false, CacheCtx),
          .Index = IREmit->Constant(A.Offset),
          .IndexType = MemOffsetType::SXTX,
          .IndexScale = 1,
        };
      }
    }
  }

  // Fallback on software address calculation
  return {
    .Base = LoadEffectiveAddress(IREmit, A, GPRSize, true, false, CacheCtx),
    .Index = IREmit->Invalid(),
  };
}


}; // namespace FEXCore::IR
