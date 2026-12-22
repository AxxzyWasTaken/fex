// SPDX-License-Identifier: MIT
#pragma once

// The transcendental functions of the x87 for normal numbers, with integers of 128 bits.
//
// Each function calculates its result with about 80 correct bits or more, and gives up if that isn't enough to know how the 64 bits of the
// x87 are rounded, or if the operands or the result are special. The caller then has to use the slow way. No floating point is involved
// that could change a result, so the rounding mode and flush-to-zero of the guest's SSE state don't matter.
//
// Comments use Qn for a fixed-point number with n fractional bits.

#include "Common/SoftFloat.h"
#include "Common/X87MathTables.h"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <utility>

namespace FEXCore::X87Math {
// (-1)^Sign * Mantissa * 2^(Exponent - 127), the highest bit of the mantissa is set.
struct Unrounded {
  Uint128 Mantissa;
  int32_t Exponent;
  bool Sign;
  // The mantissa may be too small or too large by this. Zero means that it is exact, or that it was moved to the right side of a number
  // where the rounding changes. Then it's rounded like the right one.
  uint64_t Error;
};

// The largest errors of the mantissas. The sums behind them are next to the polynomials, a relative error of 2^-n is up to 2^(128 - n) here.
constexpr uint64_t LogError = 1ULL << 45;  // The sum is 2^44.6, the largest error found was 2^42.3.
constexpr uint64_t ExpError = 1ULL << 43;  // 2^39.8, found 2^39.1
constexpr uint64_t AtanError = 1ULL << 41; // 2^38.3, found 2^37.8

// Loads need fewer instructions than the up to four moves that the compiler takes for a constant that it knows.
template<typename T>
[[gnu::always_inline]]
inline const T& FromMemory(const T& Constants) {
  const T* Pointer = &Constants;
  __asm__("" : "+r"(Pointer));
  return *Pointer;
}

[[gnu::always_inline]]
inline uint64_t High(Uint128 Value) {
  return static_cast<uint64_t>(Value >> 64);
}

// Value of (a * b) >> 128, or up to 3 less.
[[gnu::always_inline]]
inline Uint128 MulHigh(Uint128 a, Uint128 b) {
  const uint64_t a0 = static_cast<uint64_t>(a), b0 = static_cast<uint64_t>(b);
  return Uint128 {High(a)} * High(b) + High(Uint128 {High(a)} * b0) + High(Uint128 {a0} * High(b));
}

// (a * b) >> 64
[[gnu::always_inline]]
inline Uint128 MulHigh(uint64_t a, Uint128 b) {
  return Uint128 {a} * High(b) + High(Uint128 {a} * static_cast<uint64_t>(b));
}

[[gnu::always_inline]]
inline int64_t MulHighSigned(int64_t a, int64_t b) {
  return static_cast<int64_t>((static_cast<__int128>(a) * b) >> 64);
}

[[gnu::always_inline]]
inline int CountLeadingZeros(Uint128 Value) {
  return High(Value) ? std::countl_zero(High(Value)) : 64 + std::countl_zero(static_cast<uint64_t>(Value));
}

// Moves the highest bit to the top, which can't be in the lower half. Returns the shift.
[[gnu::always_inline]]
inline int Normalize(Uint128* Value) {
  const int Shift = std::countl_zero(High(*Value));
  *Value <<= Shift & 63; // The compiler needs fewer instructions if it knows that the shift is short.
  return Shift;
}

// Value >> Shift for all shifts that aren't negative.
[[gnu::always_inline]]
inline Uint128 ShiftRight(Uint128 Value, uint32_t Shift) {
  return Shift < 128 ? Value >> Shift : 0;
}

// (-1)^Sign * Significand * 2^(Exponent - 63), the highest bit of the significand is set.
struct Operand {
  uint64_t Significand;
  int32_t Exponent;
  bool Sign;
};

// False for zero, infinity, NaN and the encodings that aren't numbers since the 387.
[[gnu::always_inline]]
inline bool Decode(Operand* Result, const X80SoftFloat& Value) {
  *Result = {.Significand = Value.Significand, .Exponent = Value.Top.Exponent - 16383, .Sign = static_cast<bool>(Value.Top.Sign)};
  if (static_cast<uint32_t>(Value.Top.Exponent - 1) >= 0x7FFE || !(Value.Significand >> 63)) [[unlikely]] {
    if (Value.Top.Exponent != 0 || Value.Significand == 0) {
      return false;
    }
    // Denormal numbers have the smallest exponent. The highest bit may be set too.
    const int Shift = std::countl_zero(Value.Significand);
    Result->Significand <<= Shift;
    Result->Exponent = -16382 - Shift;
  }
  return true;
}

// Rounds to 64 bits as the control word says. False if the error could change the result.
[[gnu::always_inline]]
inline bool Round(X80SoftFloat* Result, uint16_t FCW, Unrounded Value) {
  const uint32_t Mode = (FCW >> 10) & 3;
  const bool AwayFromZero = Mode == (Value.Sign ? 1 : 2);
  int32_t Exponent = Value.Exponent + 16383;
  if (Exponent <= 0) [[unlikely]] {
    // Fewer bits for denormal numbers. The lowest bit stands for all that is cut off.
    const int32_t Shift = 1 - Exponent;
    if (Shift > 64) {
      // Less than half of the smallest number
      *Result = X80SoftFloat(Value.Sign, 0, AwayFromZero);
      return true;
    }
    Value.Mantissa = (Value.Mantissa >> Shift) | ((Value.Mantissa << (128 - Shift)) != 0);
    Exponent = 0;
  }

  const uint64_t Low = static_cast<uint64_t>(Value.Mantissa);
  uint64_t Significand = High(Value.Mantissa);

  // The result changes where the low half is 2^63 with rounding to nearest, and where it is zero with the other modes. The right value is
  // up to Error away, so nothing is certain if Low is that close to such a border, on either side. With Error = 16, zero as the border and
  // Low = 2^64 - 5, the sum below wraps around to 11. For Low = 5 it's 21, and for all that is farther away it's more than 32.
  uint64_t Up = Mode == 0 ? Low >> 63 : AwayFromZero;
  if (Low + (Mode == 0 ? 1ULL << 63 : 0) + Value.Error <= 2 * Value.Error) [[unlikely]] {
    if (Value.Error) {
      return false;
    }
    if (Mode == 0 && Low == 1ULL << 63) {
      Up = Significand & 1;
    } else if (Low == 0) {
      Up = 0;
    }
  }

  Significand += Up;
  const uint32_t Carry = Significand < Up;
  Exponent += Carry;
  if (static_cast<uint32_t>(Exponent - 1) >= 0x7FFE) [[unlikely]] {
    if (Exponent != 0) {
      // Infinity, or the largest number
      const bool Infinity = Mode == 0 || AwayFromZero;
      *Result = X80SoftFloat(Value.Sign, Infinity ? 0x7FFF : 0x7FFE, Infinity ? 1ULL << 63 : ~0ULL);
      return true;
    }
    // Rounding can make a denormal number a normal one.
    Exponent = Significand >> 63;
  }
  *Result = X80SoftFloat(Value.Sign, Exponent, Significand | (static_cast<uint64_t>(Carry) << 63));
  return true;
}

// For numbers that Round() can't decide. Only two neighbours come into question then. The other way to calculate the result has more bits,
// but is far off for some operands. So it may choose between these two, and doesn't count if it's neither of them. This is a guess if the
// right value is closer to the border than the 113 bits of the other way can tell. That happens for about one of 2^49 operands of every
// function that uses this, and is wrong by one unit then. An example is FYL2X with ST0 = 3 and ST1 = 0x403d'80cb304255e175f0, rounded down.
inline X80SoftFloat Choose(uint16_t FCW, const Unrounded& Value, const X80SoftFloat& Other) {
  if (!Value.Error) {
    // There is no estimate for this operand.
    return Other;
  }

  Unrounded Below = Value, Above = Value;
  Below.Mantissa -= Value.Error;
  if (!(Below.Mantissa >> 127)) {
    Below.Mantissa <<= 1;
    --Below.Exponent;
  }
  Above.Mantissa += Value.Error;
  if (!(Above.Mantissa >> 127)) {
    Above.Mantissa = (Above.Mantissa >> 1) | (Uint128 {1} << 127);
    ++Above.Exponent;
  }

  X80SoftFloat Result;
  for (Unrounded Candidate : {Below, Above, Value}) {
    Candidate.Error = 0;
    Round(&Result, FCW, Candidate);
    if (Result.Significand == Other.Significand && Result.Top.Raw == Other.Top.Raw) {
      break;
    }
  }
  return Result;
}

// log2(1 + r) / r in Q127. r is +-R in Q135 and not larger than 2^-7.
// The error is less than 2^-83.9: q is wrong by 2^-63.3 (polynomial 2^-64.7, steps with 64 bits 2^-64) and gets multiplied by r^3. The
// product r * q has only 64 bits of r, that's 2^-72.4 and gets multiplied by r^2.
[[gnu::always_inline]]
inline Uint128 LogRatio(Uint128 R, bool Negative) {
  const int64_t r = Negative ? -static_cast<int64_t>(High(R) >> 1) : static_cast<int64_t>(High(R) >> 1); // Q71 to Q70
  const auto& Constants = FromMemory(LogConstants);
  int64_t q = Constants.Poly[7]; // Q64
  for (int i = 6; i >= 0; --i) {
    q = Constants.Poly[i] + (MulHighSigned(q, r) >> 6); // Q70 to Q64
  }

  // C0 - C1 * r + r^2 * (C2 - r * q)
  const Uint128 rq = (Uint128 {High(R)} * static_cast<uint64_t>(q)) >> 7;                              // Q135 to Q128
  const Uint128 Tail = MulHigh(MulHigh(R, R), Negative ? Constants.C2 + rq : Constants.C2 - rq) >> 15; // Q142 to Q127
  const Uint128 Linear = MulHigh(R, Constants.C1) >> 8;                                                // Q135 to Q127
  return (Negative ? Constants.C0 + Linear : Constants.C0 - Linear) + Tail;
}

// y * (Exponent + log2(Mantissa)). The mantissa is in Q127 and has its highest bit set.
[[gnu::always_inline]]
inline bool MultiplyWithLog(Unrounded* Result, Uint128 Mantissa, int32_t Exponent, const Operand& y) {
  const uint32_t Index = High(Mantissa) >> 56 & 127;
  const uint64_t Factor = LogFactor[Index];

  // r = Mantissa * Factor - 1. This is exact.
  const Uint128 ProductHigh = Uint128 {High(Mantissa)} * Factor + High(Uint128 {static_cast<uint64_t>(Mantissa)} * Factor);
  const bool Negative = High(ProductHigh) < 128;
  Uint128 R = (ProductHigh << 64) | (static_cast<uint64_t>(Mantissa) * Factor);
  R = Negative ? -R : R;

  Uint128 Log;
  int32_t LogExponent; // Of the lowest bit
  bool Sign;
  if ((Index == 0 && Exponent == 0) || (Index == 127 && Exponent == -1)) {
    // Close to 1. The logarithm of the factor cancels out, and the result has to be right relative to r.
    if (R == 0) {
      *Result = {.Mantissa = 0, .Exponent = -16383, .Sign = y.Sign, .Error = 0};
      return true;
    }
    const Uint128 Ratio = LogRatio(R, Negative);
    LogExponent = -134 - Normalize(&R); // At least 2^71 because the number has 64 bits, or isn't that close to 1
    Log = MulHigh(R, Ratio);
    Sign = Negative;
  } else {
    // The error is |r| * 2^-83.9, less than 2^-90.9. The logarithm is at least 2^-7.5 here, so it has a relative error of 2^-83.4.
    const Uint128 LogOfR = MulHigh(R, LogRatio(R, Negative)) >> 22; // Q134 to Q112
    const Uint128 Sum = (static_cast<Uint128>(static_cast<__int128>(Exponent)) << 112) + LogOfFactor[Index] + (Negative ? -LogOfR : LogOfR);
    Sign = Sum >> 127;
    Log = Sign ? -Sum : Sum;
    LogExponent = -112;
  }

  LogExponent -= Normalize(&Log);
  const Uint128 Product = MulHigh(y.Significand, Log);
  const int Shift = !(Product >> 127);
  Result->Mantissa = Product << Shift;
  Result->Exponent = LogExponent + y.Exponent + 128 - Shift;
  Result->Sign = Sign ^ y.Sign;
  Result->Error = R == 0 ? 0 : LogError; // Zero if the logarithm is an integer.
  return true;
}

// y * log2(x)
[[gnu::always_inline]]
inline bool FYL2X(Unrounded* Result, const X80SoftFloat& ST0, const X80SoftFloat& ST1) {
  Operand x, y;
  if (!Decode(&x, ST0) || x.Sign || !Decode(&y, ST1)) [[unlikely]] {
    return false;
  }
  return MultiplyWithLog(Result, Uint128 {x.Significand} << 64, x.Exponent, y);
}

// y * log2(x + 1) for -1 < x < 1
[[gnu::always_inline]]
inline bool FYL2XP1(Unrounded* Result, const X80SoftFloat& ST0, const X80SoftFloat& ST1) {
  Operand x, y;
  if (!Decode(&x, ST0) || x.Exponent >= 0 || !Decode(&y, ST1)) [[unlikely]] {
    return false;
  }
  if (x.Exponent >= -8) {
    const Uint128 X = Uint128 {x.Significand} << (63 + x.Exponent); // Q126
    Uint128 Sum = x.Sign ? (Uint128 {1} << 126) - X : (Uint128 {1} << 126) + X;
    const int Shift = CountLeadingZeros(Sum); // Up to 65 if x is close to -1
    return MultiplyWithLog(Result, Sum << Shift, 1 - Shift, y);
  }

  const Uint128 R = ShiftRight(Uint128 {x.Significand} << 64, -8 - x.Exponent);
  const Uint128 Log = MulHigh(x.Significand, LogRatio(R, x.Sign)); // At least 2^126
  Result->Mantissa = MulHigh(y.Significand, Log);
  Result->Exponent = x.Exponent + y.Exponent + 2 - Normalize(&Result->Mantissa);
  Result->Sign = x.Sign ^ y.Sign;
  Result->Error = LogError;
  return true;
}

// (e^w - 1) / w in Q127. w is +-W in Q134 and not larger than ln(2) / 128, 2^-7.5.
// The error is less than 2^-88.3: q is wrong by 2^-66.5 (polynomial 2^-68.3, steps with 64 bits 2^-67) and gets multiplied by w^3. The
// product w * q has only 64 bits of w, that's 2^-74.5 and gets multiplied by w^2.
[[gnu::always_inline]]
inline Uint128 ExpRatio(Uint128 W, bool Negative) {
  const int64_t w = Negative ? -static_cast<int64_t>(High(W)) : static_cast<int64_t>(High(W)); // Q70
  const auto& Constants = FromMemory(ExpConstants);
  int64_t q = Constants.Poly[5];
  for (int i = 4; i >= 0; --i) {
    q = Constants.Poly[i] + (MulHighSigned(q, w) >> 6);
  }

  // 1 + w / 2 + w^2 * (1 / 6 + w * q)
  const Uint128 wq = (Uint128 {High(W)} * static_cast<uint64_t>(q)) >> 9;
  const Uint128 Tail = MulHigh(MulHigh(W, W), Negative ? Constants.C3 - wq : Constants.C3 + wq) >> 13;
  constexpr Uint128 One = Uint128 {1} << 127;
  return (Negative ? One - (W >> 8) : One + (W >> 8)) + Tail;
}

// 2^x - 1 for -1 <= x <= 1
[[gnu::always_inline]]
inline bool F2XM1(Unrounded* Result, const X80SoftFloat& ST0) {
  Operand x;
  if (!Decode(&x, ST0) || x.Exponent >= 0) [[unlikely]] {
    if (x.Exponent != 0 || x.Significand != 1ULL << 63) {
      return false;
    }
    *Result = {.Mantissa = Uint128 {1} << 127, .Exponent = x.Sign ? -1 : 0, .Sign = x.Sign, .Error = 0};
    return true;
  }
  Result->Sign = x.Sign;
  Result->Error = ExpError;

  if (x.Exponent < -7) {
    const Uint128 W = MulHigh(x.Significand, FromMemory(ExpConstants).Ln2);
    Result->Mantissa = MulHigh(W, ExpRatio(ShiftRight(W, -7 - x.Exponent), x.Sign));
    Result->Exponent = x.Exponent + 1 - Normalize(&Result->Mantissa);
    return true;
  }

  // |x| = Index / 64 + h with |h| <= 2^-7
  const Uint128 Fixed = Uint128 {x.Significand} << ((x.Exponent + 7) & 7); // Q70
  const uint64_t Low = static_cast<uint64_t>(Fixed);
  const uint32_t Index = High(Fixed) + (Low >> 63);
  const bool NegativeH = Low >> 63;
  const uint64_t h = NegativeH ? -Low : Low;
  const Uint128 W = MulHigh(h, FromMemory(ExpConstants).Ln2);
  const bool Negative = NegativeH ^ x.Sign;
  const Uint128 Factor = ExpOf64th[x.Sign ? 64 - Index : Index];
  // The error is |h| * 2^-88.3, and |h| isn't larger than |x|. So the result has nearly the same relative error.
  const Uint128 Change = MulHigh(Factor, MulHigh(W, ExpRatio(W, Negative))) >> 5; // Q131 to Q126
  const Uint128 Power = Negative ? Factor - Change : Factor + Change;
  // The factor is twice the right one for a negative x.
  Result->Mantissa = x.Sign ? (Uint128 {1} << 127) - Power : Power - (Uint128 {1} << 126);
  Result->Exponent = (x.Sign ? 0 : 1) - Normalize(&Result->Mantissa);
  return true;
}

// Numerator / Denominator in Q127, too small by less than 2^12 or too large by up to 2. Both have their highest bit set.
[[gnu::always_inline]]
inline Uint128 Divide(Uint128 Numerator, Uint128 Denominator) {
  const uint64_t D = High(Denominator);
  // 2^127 / D, never too large. First with 30 bits, then with one step of Newton's method.
  const uint64_t Estimate = (~0ULL / ((D >> 32) + 1)) << 31;
  // 1 - D * Estimate / 2^127 in Q93, and its product with the estimate
  const uint64_t Missing = static_cast<uint64_t>(((Uint128 {1} << 127) - Uint128 {D} * Estimate) >> 34);
  const uint64_t Reciprocal = Estimate + (High(Uint128 {Estimate} * Missing) >> 29);

  // As in long division with digits of 64 bits. The second one is calculated with 53 bits, which is where nearly all of the error is from.
  const uint64_t Quotient = High(Uint128 {High(Numerator)} * Reciprocal);                      // Q63
  const __int128 Rest = Numerator - (MulHigh(Quotient, Denominator) << 1);                     // Same scale as the numerator
  const int64_t Correction = MulHighSigned(static_cast<int64_t>(Rest >> 10), Reciprocal >> 1); // Q116
  return (Uint128 {Quotient} << 64) + (static_cast<__int128>(Correction) << 11);
}

// atan(t) / t in Q127, t is in Q133 and not larger than 2^-7.
// The error is less than 2^-89.8: q is wrong by 2^-63.7 (polynomial 2^-66.3, steps with 64 bits 2^-64) and gets multiplied by t^4. The
// product t^2 * q has only 64 bits of t^2, that's 2^-76.3 and gets multiplied by t^2.
[[gnu::always_inline]]
inline Uint128 AtanRatio(Uint128 t) {
  const Uint128 Square = MulHigh(t, t); // Q138
  const uint64_t s = High(Square);
  const auto& Constants = FromMemory(AtanConstants);
  uint64_t q = Constants.Poly[3];
  for (int i = 2; i >= 0; --i) {
    q = Constants.Poly[i] - (High(Uint128 {q} * s) >> 10);
  }
  // 1 - t^2 * (1 / 3 - t^2 * q)
  const Uint128 sq = (Uint128 {s} * q) >> 10;                               // Q138 to Q128
  return (Uint128 {1} << 127) - (MulHigh(Square, Constants.C3 - sq) >> 11); // Q138 to Q127
}

// The arc tangent of a small quotient can be closer to a number where the rounding changes than the slow way can tell, because it's the
// quotient less a bit: q * (1 - Change), and Change = q^2 * (1/3 - q^2 / 5 + q^4 / 7). This compares it with that number, multiplied by the
// denominator, so that the quotient itself needs no rounding. It is for Distance > 21, so for quotients below 2^-22, and for those up to
// 2^-21 if Small >= Large. The other ones up to 2^-21 don't need it, because q^5 / 5 is large enough for the slow way there.
[[gnu::always_inline]]
inline void RoundSmallAngle(Unrounded* Result, uint64_t Small, uint64_t Large, int32_t Distance, Uint128 Quotient) {
  // The rounding changes at multiples of 2^63.
  const Uint128 Border = ((Result->Mantissa >> 62) + 1) >> 1;
  if (Result->Mantissa - (Border << 63) + AtanError > 2 * AtanError) {
    return;
  }

  // q * Large - Border * Large in units of 2^63 of the mantissa. It has less than 90 bits, so it doesn't matter that the parts have more
  // than 128.
  const int32_t Shift = 64 - Distance - Result->Exponent; // 64 to 66
  const auto Rest = static_cast<__int128>((Uint128 {Small} << Shift) - Border * Large);
  // q * Large * Change, with 32 more bits. The error of the quotient makes this wrong by less than 2^5, the 64 bits of q^2 / 7 by 2^14.
  const Uint128 Square = MulHigh(Quotient, Quotient);               // q^2 in Q(126 + 2 * Distance)
  const Uint128 SquareFixed = ShiftRight(Square, 2 * Distance - 2); // Q128
  const uint64_t Inner = ~0ULL / 5 - High(SquareFixed) / 7;         // Q64
  const Uint128 Change = MulHigh(Square, FromMemory(AtanConstants).C3 - MulHigh(Inner, SquareFixed));
  const auto Less = static_cast<__int128>(ShiftRight(MulHigh(Small, Change), 30 + 2 * Distance - Shift));
  const __int128 Difference = Rest * (__int128 {1} << 32) - Less;

  // Change isn't zero, even if nothing is left of it here.
  const bool Below = Rest <= 0 || Difference < 0;
  constexpr uint32_t Margin = 1U << 16;
  if (Rest > 0 && static_cast<Uint128>(Difference + Margin) <= 2 * Margin) {
    return;
  }
  Result->Error = 0;
  Result->Mantissa = (Border << 63) + (Below ? -1 : 1);
  if (!(Result->Mantissa >> 127)) {
    // It crossed a power of two.
    Result->Mantissa = Below ? ~Uint128 {0} : (Uint128 {1} << 127) + 1;
    Result->Exponent += Below ? -1 : 1;
  }
}

// Angle of the point (x, y)
[[gnu::always_inline]]
inline bool FPATAN(Unrounded* Result, const X80SoftFloat& ST1, const X80SoftFloat& ST0) {
  Operand x, y;
  if (!Decode(&x, ST0) || !Decode(&y, ST1)) [[unlikely]] {
    return false;
  }

  int32_t Distance = x.Exponent - y.Exponent;
  const bool Swap = Distance < 0 || (Distance == 0 && y.Significand > x.Significand);
  const uint64_t Small = Swap ? x.Significand : y.Significand;
  const uint64_t Large = Swap ? y.Significand : x.Significand;
  Distance = Swap ? -Distance : Distance;

  Result->Sign = y.Sign;
  Result->Error = AtanError;

  Uint128 Angle; // Q127, of Small / Large
  uint32_t Index = 0;
  if (Distance < 8) {
    Index = (((Small >> 32 << 7) >> Distance) / (Large >> 32) + 1) >> 1;
  }
  if (Index) {
    // atan(s / l) = atan(i / 64) + atan((64 * s - i * l) / (64 * l + i * s))
    const Uint128 s = Uint128 {Small} << ((7 - Distance) & 7);
    const Uint128 l = Uint128 {Large} << 7;
    const __int128 Difference = (s << 6) - l * Index;
    const Uint128 Denominator = (l << 6) + s * Index;
    Angle = AtanOf64th[Index];
    if (Difference != 0) {
      const Uint128 Numerator = Difference < 0 ? -Difference : Difference;
      const int NumeratorShift = CountLeadingZeros(Numerator), DenominatorShift = CountLeadingZeros(Denominator);
      const Uint128 t = Divide(Numerator << NumeratorShift, Denominator << DenominatorShift) >> (NumeratorShift - DenominatorShift - 6);
      const Uint128 Rest = MulHigh(t, AtanRatio(t)) >> 5;
      Angle = Difference < 0 ? Angle - Rest : Angle + Rest;
    }
  } else {
    const Uint128 Quotient = Divide(Uint128 {Small} << 64, Uint128 {Large} << 64);
    const Uint128 t = ShiftRight(Quotient, Distance);
    const Uint128 Ratio = AtanRatio(t << 6);
    if (!Swap && !x.Sign) {
      Result->Mantissa = MulHigh(Quotient, Ratio);
      Result->Exponent = 1 - Distance - Normalize(&Result->Mantissa);
      if (Distance > 21) [[unlikely]] {
        RoundSmallAngle(Result, Small, Large, Distance, Quotient);
      }
      return true;
    }
    Angle = MulHigh(t, Ratio) << 1;
  }

  // Q126
  Angle >>= 1;
  if (Swap) {
    Angle = x.Sign ? HalfPi + Angle : HalfPi - Angle;
  } else if (x.Sign) {
    Angle = Pi - Angle;
  }
  Result->Exponent = 1 - Normalize(&Angle);
  Result->Mantissa = Angle;
  return true;
}

// Results for operands that aren't numbers other than zero, as the CPU has them. These functions return false for other operands.
enum class OperandClass {
  Zero,
  Number,
  Infinity,
  NaN,
  Unsupported, // The highest bit of the significand is missing.
};

inline OperandClass Classify(const X80SoftFloat& Value) {
  if (Value.Top.Exponent == 0) {
    return Value.Significand ? OperandClass::Number : OperandClass::Zero;
  }
  if (!(Value.Significand >> 63)) {
    return OperandClass::Unsupported;
  }
  if (Value.Top.Exponent != 0x7FFF) {
    return OperandClass::Number;
  }
  return Value.Significand << 1 ? OperandClass::NaN : OperandClass::Infinity;
}

inline X80SoftFloat Invalid(softfloat_state* State) {
  State->exceptionFlags |= softfloat_flag_invalid;
  return X80SoftFloat(1, 0x7FFF, 3ULL << 62);
}

inline X80SoftFloat Zero(bool Sign) {
  return X80SoftFloat(Sign, 0, 0);
}

inline X80SoftFloat Infinity(bool Sign) {
  return X80SoftFloat(Sign, 0x7FFF, 1ULL << 63);
}

// Operands without a value. Every operation with two operands chooses the same NaN. Use the same operand twice if there is only one.
inline bool SpecialNaN(X80SoftFloat* Result, softfloat_state* State, const X80SoftFloat& a, const X80SoftFloat& b) {
  const auto A = Classify(a), B = Classify(b);
  if (A == OperandClass::Unsupported || B == OperandClass::Unsupported) {
    *Result = Invalid(State);
    return true;
  }
  if (A == OperandClass::NaN || B == OperandClass::NaN) {
    *Result = X80SoftFloat::FADD(State, a, b);
    return true;
  }
  return false;
}

inline bool SpecialFYL2X(X80SoftFloat* Result, softfloat_state* State, const X80SoftFloat& x, const X80SoftFloat& y) {
  if (SpecialNaN(Result, State, x, y)) {
    return true;
  }
  const auto X = Classify(x), Y = Classify(y);
  const bool LogIsNegative = x.Top.Exponent < 0x3FFF;
  if (X == OperandClass::Zero) {
    if (Y == OperandClass::Zero) {
      *Result = Invalid(State);
      return true;
    }
    if (Y == OperandClass::Number) {
      State->exceptionFlags |= softfloat_flag_infinite;
    }
    *Result = Infinity(!y.Top.Sign);
  } else if (x.Top.Sign || (X == OperandClass::Infinity && Y == OperandClass::Zero) ||
             (Y == OperandClass::Infinity && x.Top.Exponent == 0x3FFF && x.Significand == 1ULL << 63)) {
    *Result = Invalid(State);
  } else if (Y == OperandClass::Zero) {
    *Result = Zero(y.Top.Sign ^ LogIsNegative);
  } else if (X == OperandClass::Infinity || Y == OperandClass::Infinity) {
    *Result = Infinity(y.Top.Sign ^ LogIsNegative);
  } else {
    return false;
  }
  return true;
}

inline bool SpecialFYL2XP1(X80SoftFloat* Result, softfloat_state* State, const X80SoftFloat& x, const X80SoftFloat& y) {
  if (SpecialNaN(Result, State, x, y)) {
    return true;
  }
  const auto X = Classify(x), Y = Classify(y);
  const bool Sign = x.Top.Sign ^ y.Top.Sign;
  if ((X == OperandClass::Zero && Y == OperandClass::Infinity) || (X == OperandClass::Infinity && (x.Top.Sign || Y == OperandClass::Zero))) {
    *Result = Invalid(State);
  } else if (X == OperandClass::Zero || Y == OperandClass::Zero) {
    *Result = Zero(Sign);
  } else if (X == OperandClass::Infinity || Y == OperandClass::Infinity) {
    *Result = Infinity(Sign);
  } else if (x.Top.Sign && x.Top.Exponent >= 0x3FFF) {
    // The result is undefined up to -1. An AMD CPU leaves the operand.
    *Result = x;
  } else {
    return false;
  }
  return true;
}

inline bool SpecialF2XM1(X80SoftFloat* Result, softfloat_state* State, const X80SoftFloat& x) {
  if (SpecialNaN(Result, State, x, x)) {
    return true;
  }
  switch (Classify(x)) {
  case OperandClass::Zero: *Result = x; return true;
  case OperandClass::Infinity: *Result = x.Top.Sign ? X80SoftFloat(1, 0x3FFF, 1ULL << 63) : x; return true;
  default: return false;
  }
}

inline bool SpecialFPATAN(X80SoftFloat* Result, softfloat_state* State, uint16_t FCW, const X80SoftFloat& y, const X80SoftFloat& x) {
  if (SpecialNaN(Result, State, y, x)) {
    return true;
  }
  const auto X = Classify(x), Y = Classify(y);
  Unrounded Angle {.Mantissa = Pi, .Exponent = 1, .Sign = static_cast<bool>(y.Top.Sign), .Error = 1};
  if (X == OperandClass::Infinity && Y == OperandClass::Infinity) {
    if (x.Top.Sign) {
      Angle.Mantissa -= Pi / 4; // 3 / 4 * pi
    } else {
      Angle.Exponent = -1;
    }
  } else if (Y == OperandClass::Zero || X == OperandClass::Infinity) {
    if (!x.Top.Sign) {
      *Result = Zero(y.Top.Sign);
      return true;
    }
  } else if (X == OperandClass::Zero || Y == OperandClass::Infinity) {
    Angle.Exponent = 0;
  } else {
    return false;
  }
  Round(Result, FCW, Angle);
  return true;
}

} // namespace FEXCore::X87Math
