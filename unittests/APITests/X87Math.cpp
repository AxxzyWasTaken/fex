// SPDX-License-Identifier: MIT
#include "Common/X87Math.h"

#include <catch2/catch_test_macros.hpp>

#include <random>

using namespace FEXCore;

// The 128-bit functions that are used if the integer ones can't decide how to round. They have about 40 more bits than a result, so both
// have to give the same one wherever the old ones don't lose bits by cancellation.
namespace {
std::mt19937_64 Random {0x87};

X80SoftFloat Number(int32_t LowestExponent, int32_t HighestExponent) {
  uint64_t Significand = Random();
  switch (Random() % 4) {
  case 0: Significand &= ~0ULL << (Random() % 64); break; // Few bits
  case 1: Significand |= ~0ULL >> 1 >> (Random() % 63); break;
  default: break;
  }
  const uint32_t Exponent = 16383 + LowestExponent + Random() % (HighestExponent - LowestExponent + 1);
  return X80SoftFloat(Random() & 1, Exponent, Significand | (1ULL << 63));
}

softfloat_state MakeState(uint16_t FCW) {
  constexpr uint_fast8_t Modes[] = {softfloat_round_near_even, softfloat_round_min, softfloat_round_max, softfloat_round_minMag};
  softfloat_state State {};
  State.detectTininess = softfloat_tininess_afterRounding;
  State.roundingPrecision = 80;
  State.roundingMode = Modes[(FCW >> 10) & 3];
  return State;
}

bool Same(const X80SoftFloat& a, const X80SoftFloat& b) {
  return a.Significand == b.Significand && a.Top.Raw == b.Top.Raw;
}

constexpr size_t Count = 100000;

template<typename Fast, typename Slow, typename Generate>
void Compare(bool AllModes, Fast&& FastFunction, Slow&& SlowFunction, Generate&& GenerateOperands) {
  size_t Undecided = 0;
  for (size_t i = 0; i < Count; ++i) {
    const auto [x, y] = GenerateOperands();
    const uint16_t FCW = 0x37F | (AllModes ? (i & 3) << 10 : 0);
    X87Math::Unrounded Value;
    X80SoftFloat Result;
    if (!FastFunction(&Value, x, y) || !X87Math::Round(&Result, FCW, Value)) {
      ++Undecided;
      continue;
    }
    auto State = MakeState(FCW);
    const X80SoftFloat Expected = SlowFunction(&State, x, y);
    if (!Same(Result, Expected)) {
      FAIL("x " << x.str().c_str() << " y " << y.str().c_str() << " control word " << FCW << ": " << Result.str().c_str() << " instead of "
                << Expected.str().c_str());
    }
  }
  // The slow way has to be rare.
  CHECK(Undecided < Count / 1000);
}
} // namespace

TEST_CASE("X87Math: Choose") {
  // Just between two numbers, so both are possible with rounding to nearest.
  constexpr X87Math::Uint128 Middle = X87Math::U128(0x8000000000000001ULL, 1ULL << 63);
  const X87Math::Unrounded Value {.Mantissa = Middle + 1, .Exponent = 0, .Sign = true, .Error = 8};
  X80SoftFloat Result;
  REQUIRE(!X87Math::Round(&Result, 0x37F, Value));
  const X80SoftFloat Below(1, 16383, 0x8000000000000001ULL), Above(1, 16383, 0x8000000000000002ULL);
  CHECK(Same(X87Math::Choose(0x37F, Value, Below), Below));
  CHECK(Same(X87Math::Choose(0x37F, Value, Above), Above));
  // Anything else is wrong. The estimate decides then.
  CHECK(Same(X87Math::Choose(0x37F, Value, X80SoftFloat(1, 16383, 0x8000000000000003ULL)), Above));

  // Between numbers with different exponents. Rounding up, a bit more than 1 isn't 1.
  const X87Math::Unrounded One {.Mantissa = X87Math::Uint128 {1} << 127, .Exponent = 0, .Sign = false, .Error = 8};
  REQUIRE(!X87Math::Round(&Result, 0x77F, One));
  const X80SoftFloat LessThanOne(0, 16382, ~0ULL), JustOne(0, 16383, 1ULL << 63);
  CHECK(Same(X87Math::Choose(0x77F, One, LessThanOne), LessThanOne));
  CHECK(Same(X87Math::Choose(0x77F, One, JustOne), JustOne));
  const X87Math::Unrounded Less {.Mantissa = ~X87Math::Uint128 {0}, .Exponent = -1, .Sign = false, .Error = 8};
  REQUIRE(!X87Math::Round(&Result, 0x77F, Less));
  CHECK(Same(X87Math::Choose(0x77F, Less, LessThanOne), LessThanOne));
  CHECK(Same(X87Math::Choose(0x77F, Less, JustOne), JustOne));

  // No estimate
  CHECK(Same(X87Math::Choose(0x37F, {}, Below), Below));
}

TEST_CASE("X87Math: FYL2X") {
  Compare(true, X87Math::FYL2X, X80SoftFloat::FYL2X, [] {
    auto x = Number(-3, 3);
    x.Top.Sign = 0;
    return std::pair {x, Number(-8, 8)};
  });
}

TEST_CASE("X87Math: FYL2XP1") {
  // Nothing is lost by the addition of 1 to these.
  Compare(true, X87Math::FYL2XP1, X80SoftFloat::FYL2XP1, [] { return std::pair {Number(-16, -2), Number(-8, 8)}; });
}

TEST_CASE("X87Math: FYL2XP1 close to -1") {
  X87Math::Unrounded Value;
  X80SoftFloat Result;
  // log2(2^-64)
  REQUIRE(X87Math::FYL2XP1(&Value, X80SoftFloat(1, 0x3FFE, ~0ULL), X80SoftFloat(0, 0x3FFF, 1ULL << 63)));
  REQUIRE(X87Math::Round(&Result, 0x37F, Value));
  CHECK(Same(Result, X80SoftFloat(1, 0x3FFF + 6, 1ULL << 63)));
}

TEST_CASE("X87Math: F2XM1") {
  Compare(
    true, [](X87Math::Unrounded* Value, const X80SoftFloat& x, const X80SoftFloat&) { return X87Math::F2XM1(Value, x); },
    [](softfloat_state* State, const X80SoftFloat& x, const X80SoftFloat&) { return X80SoftFloat::F2XM1(State, x); },
    [] { return std::pair {Number(-8, -1), X80SoftFloat {}}; });
}

TEST_CASE("X87Math: FPATAN") {
  Compare(true, X87Math::FPATAN, X80SoftFloat::FATAN, [] { return std::pair {Number(-6, 6), Number(-6, 6)}; });
}

TEST_CASE("X87Math: small arc tangents") {
  // The quotient is just where the rounding changes, or above it by less than 2^-128. The arc tangent can be below it then.
  const struct {
    X80SoftFloat y, x;
    uint16_t FCW;
    X80SoftFloat Result;
  } Cases[] = {
    {{0, 0x2DAD, 1ULL << 63}, {0, 0x2DEF, ~0ULL}, 0x37F, {0, 0x3FBC, 0x8000000000000001ULL}},
    {{0, 0x2851, 1ULL << 63}, {0, 0x288C, ~2ULL}, 0x37F, {0, 0x3FC3, 0x8000000000000001ULL}},
    {{1, 0x33BA, 1ULL << 63}, {0, 0x6FAF, ~20ULL}, 0x37F, {1, 0x0409, 0x800000000000000BULL}},
    {{0, 0x5E03, 1ULL << 63}, {0, 0x5E39, ~255ULL}, 0xF7F, {0, 0x3FC8, 0x800000000000007FULL}},
    {{0, 0x3F00, 3ULL << 62}, {0, 0x3FFF, 1ULL << 63}, 0x37F, {0, 0x3F00, 3ULL << 62}},
    {{0, 0x3F00, 3ULL << 62}, {0, 0x3FFF, 1ULL << 63}, 0x77F, {0, 0x3F00, (3ULL << 62) - 1}},
    {{0, 0x3F00, 1ULL << 63}, {0, 0x3FFF, 1ULL << 63}, 0xF7F, {0, 0x3EFF, ~0ULL}},
  };
  for (const auto& Case : Cases) {
    X87Math::Unrounded Value;
    X80SoftFloat Result;
    REQUIRE(X87Math::FPATAN(&Value, Case.y, Case.x));
    REQUIRE(X87Math::Round(&Result, Case.FCW, Value));
    CHECK(Same(Result, Case.Result));
  }
}
