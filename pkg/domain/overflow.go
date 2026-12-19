package domain

import (
	"fmt"
	"math"
	"math/big"
)

// IntType identifies a Go signed or unsigned integer type and its exact bit width.
type IntType uint8

const (
	IntTypeUnknown IntType = iota
	IntTypeInt8
	IntTypeInt16
	IntTypeInt32
	IntTypeInt64
	IntTypeInt
	IntTypeUint8
	IntTypeUint16
	IntTypeUint32
	IntTypeUint64
	IntTypeUint
	IntTypeUintptr
)

// ParseIntType parses a Go integer type name into IntType.
func ParseIntType(name string) IntType {
	switch name {
	case "int8":
		return IntTypeInt8
	case "int16":
		return IntTypeInt16
	case "int32", "rune":
		return IntTypeInt32
	case "int64":
		return IntTypeInt64
	case "int":
		return IntTypeInt
	case "uint8", "byte":
		return IntTypeUint8
	case "uint16":
		return IntTypeUint16
	case "uint32":
		return IntTypeUint32
	case "uint64":
		return IntTypeUint64
	case "uint":
		return IntTypeUint
	case "uintptr":
		return IntTypeUintptr
	default:
		return IntTypeUnknown
	}
}

// String returns the canonical Go type name.
func (t IntType) String() string {
	switch t {
	case IntTypeInt8:
		return "int8"
	case IntTypeInt16:
		return "int16"
	case IntTypeInt32:
		return "int32"
	case IntTypeInt64:
		return "int64"
	case IntTypeInt:
		return "int"
	case IntTypeUint8:
		return "uint8"
	case IntTypeUint16:
		return "uint16"
	case IntTypeUint32:
		return "uint32"
	case IntTypeUint64:
		return "uint64"
	case IntTypeUint:
		return "uint"
	case IntTypeUintptr:
		return "uintptr"
	default:
		return "int64"
	}
}

// IsUnsigned reports whether t is an unsigned Go integer type.
func (t IntType) IsUnsigned() bool {
	switch t {
	case IntTypeUint8, IntTypeUint16, IntTypeUint32, IntTypeUint64, IntTypeUint, IntTypeUintptr:
		return true
	default:
		return false
	}
}

// BitWidth returns the bit width of t (assuming 64-bit platform for int/uint/uintptr).
func (t IntType) BitWidth() int {
	switch t {
	case IntTypeInt8, IntTypeUint8:
		return 8
	case IntTypeInt16, IntTypeUint16:
		return 16
	case IntTypeInt32, IntTypeUint32:
		return 32
	default:
		return 64
	}
}

// BigBounds returns the exact mathematical [min, max] bounds of t as *big.Int.
func (t IntType) BigBounds() (lo, hi *big.Int) {
	switch t {
	case IntTypeInt8:
		return big.NewInt(math.MinInt8), big.NewInt(math.MaxInt8)
	case IntTypeInt16:
		return big.NewInt(math.MinInt16), big.NewInt(math.MaxInt16)
	case IntTypeInt32:
		return big.NewInt(math.MinInt32), big.NewInt(math.MaxInt32)
	case IntTypeInt64, IntTypeInt, IntTypeUnknown:
		return big.NewInt(math.MinInt64), big.NewInt(math.MaxInt64)
	case IntTypeUint8:
		return big.NewInt(0), big.NewInt(math.MaxUint8)
	case IntTypeUint16:
		return big.NewInt(0), big.NewInt(math.MaxUint16)
	case IntTypeUint32:
		return big.NewInt(0), big.NewInt(math.MaxUint32)
	case IntTypeUint64, IntTypeUint, IntTypeUintptr:
		return big.NewInt(0), new(big.Int).SetUint64(math.MaxUint64)
	default:
		return big.NewInt(math.MinInt64), big.NewInt(math.MaxInt64)
	}
}

// DefaultIntInterval returns the tightest int64 IntInterval covering t's values
// (clamped to MaxInt64 for uint64/uint/uintptr).
func (t IntType) DefaultIntInterval() IntInterval {
	switch t {
	case IntTypeInt8:
		return IntRange(math.MinInt8, math.MaxInt8)
	case IntTypeInt16:
		return IntRange(math.MinInt16, math.MaxInt16)
	case IntTypeInt32:
		return IntRange(math.MinInt32, math.MaxInt32)
	case IntTypeUint8:
		return IntRange(0, math.MaxUint8)
	case IntTypeUint16:
		return IntRange(0, math.MaxUint16)
	case IntTypeUint32:
		return IntRange(0, math.MaxUint32)
	case IntTypeUint64, IntTypeUint, IntTypeUintptr:
		return IntRange(0, math.MaxInt64)
	default:
		return IntTop()
	}
}

// BigInterval is an exact arbitrary-precision integer interval [Min, Max] used
// for sound overflow and truncation proofs across both signed and unsigned
// 8/16/32/64-bit integer types.
type BigInterval struct {
	Min   *big.Int
	Max   *big.Int
	Empty bool
}

// BigIntervalFromInt converts an IntInterval (with optional Go IntType context)
// into an exact BigInterval. If iv covers the full uint64/uint positive range
// [0, MaxInt64] and typ is unsigned 64-bit, Max is lifted to MaxUint64 so
// unsigned 64-bit overflow is soundly detected.
func BigIntervalFromInt(iv IntInterval, typ IntType) BigInterval {
	if iv.IsBottom() {
		return BigInterval{Empty: true}
	}
	lo := big.NewInt(iv.Min)
	hi := big.NewInt(iv.Max)
	if typ != IntTypeUnknown {
		tLo, tHi := typ.BigBounds()
		if typ.IsUnsigned() && typ.BitWidth() == 64 && iv.Max == math.MaxInt64 {
			hi = new(big.Int).Set(tHi)
		}
		if lo.Cmp(tLo) < 0 {
			lo = new(big.Int).Set(tLo)
		}
		if hi.Cmp(tHi) > 0 {
			hi = new(big.Int).Set(tHi)
		}
		if lo.Cmp(hi) > 0 {
			return BigInterval{Empty: true}
		}
	}
	return BigInterval{Min: lo, Max: hi}
}

// Contains reports whether v is inside bi.
func (bi BigInterval) Contains(v *big.Int) bool {
	return !bi.Empty && v.Cmp(bi.Min) >= 0 && v.Cmp(bi.Max) <= 0
}

// OverflowResult describes the outcome of a signed/unsigned overflow or
// narrowing-cast check.
type OverflowResult struct {
	Safe     bool
	WitnessA string
	WitnessB string
	Reason   string
}

func formatBoundaryVal(v *big.Int) string {
	switch v.String() {
	case "9223372036854775807":
		return "MaxInt64"
	case "-9223372036854775808":
		return "MinInt64"
	case "18446744073709551615":
		return "MaxUint64"
	case "2147483647":
		return "MaxInt32"
	case "-2147483648":
		return "MinInt32"
	case "4294967295":
		return "MaxUint32"
	default:
		return v.String()
	}
}

// CheckIntAddOverflow proves whether a + b stays within target's exact bounds.
func CheckIntAddOverflow(a, b BigInterval, target IntType) OverflowResult {
	if a.Empty || b.Empty {
		return OverflowResult{Safe: true}
	}
	tLo, tHi := target.BigBounds()
	sumHi := new(big.Int).Add(a.Max, b.Max)
	if sumHi.Cmp(tHi) > 0 {
		wa, wb := a.Max, b.Max
		one := big.NewInt(1)
		// Prefer crisp canonical witness (Max, 1) when valid.
		if b.Contains(one) && new(big.Int).Add(a.Max, one).Cmp(tHi) > 0 {
			wb = one
		} else if a.Contains(one) && new(big.Int).Add(one, b.Max).Cmp(tHi) > 0 {
			wa = one
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(wa),
			WitnessB: formatBoundaryVal(wb),
			Reason:   fmt.Sprintf("%s addition may overflow upper bound %s", target, formatBoundaryVal(tHi)),
		}
	}
	sumLo := new(big.Int).Add(a.Min, b.Min)
	if sumLo.Cmp(tLo) < 0 {
		wa, wb := a.Min, b.Min
		negOne := big.NewInt(-1)
		if b.Contains(negOne) && new(big.Int).Add(a.Min, negOne).Cmp(tLo) < 0 {
			wb = negOne
		} else if a.Contains(negOne) && new(big.Int).Add(negOne, b.Min).Cmp(tLo) < 0 {
			wa = negOne
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(wa),
			WitnessB: formatBoundaryVal(wb),
			Reason:   fmt.Sprintf("%s addition may underflow lower bound %s", target, formatBoundaryVal(tLo)),
		}
	}
	return OverflowResult{Safe: true}
}

// CheckIntSubOverflow proves whether a - b stays within target's exact bounds.
func CheckIntSubOverflow(a, b BigInterval, target IntType) OverflowResult {
	if a.Empty || b.Empty {
		return OverflowResult{Safe: true}
	}
	tLo, tHi := target.BigBounds()
	diffLo := new(big.Int).Sub(a.Min, b.Max)
	if diffLo.Cmp(tLo) < 0 {
		wa, wb := a.Min, b.Max
		one := big.NewInt(1)
		if b.Contains(one) && new(big.Int).Sub(a.Min, one).Cmp(tLo) < 0 {
			wb = one
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(wa),
			WitnessB: formatBoundaryVal(wb),
			Reason:   fmt.Sprintf("%s subtraction may underflow lower bound %s", target, formatBoundaryVal(tLo)),
		}
	}
	diffHi := new(big.Int).Sub(a.Max, b.Min)
	if diffHi.Cmp(tHi) > 0 {
		wa, wb := a.Max, b.Min
		negOne := big.NewInt(-1)
		if b.Contains(negOne) && new(big.Int).Sub(a.Max, negOne).Cmp(tHi) > 0 {
			wb = negOne
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(wa),
			WitnessB: formatBoundaryVal(wb),
			Reason:   fmt.Sprintf("%s subtraction may overflow upper bound %s", target, formatBoundaryVal(tHi)),
		}
	}
	return OverflowResult{Safe: true}
}

// CheckIntMulOverflow proves whether a * b stays within target's exact bounds.
func CheckIntMulOverflow(a, b BigInterval, target IntType) OverflowResult {
	if a.Empty || b.Empty {
		return OverflowResult{Safe: true}
	}
	tLo, tHi := target.BigBounds()
	corners := [4][2]*big.Int{
		{a.Max, b.Max},
		{a.Min, b.Min},
		{a.Min, b.Max},
		{a.Max, b.Min},
	}
	two := big.NewInt(2)
	for _, c := range corners {
		prod := new(big.Int).Mul(c[0], c[1])
		if prod.Cmp(tHi) > 0 {
			wa, wb := c[0], c[1]
			if b.Contains(two) && new(big.Int).Mul(wa, two).Cmp(tHi) > 0 {
				wb = two
			} else if a.Contains(two) && new(big.Int).Mul(two, wb).Cmp(tHi) > 0 {
				wa = two
			}
			return OverflowResult{
				Safe:     false,
				WitnessA: formatBoundaryVal(wa),
				WitnessB: formatBoundaryVal(wb),
				Reason:   fmt.Sprintf("%s multiplication may overflow upper bound %s", target, formatBoundaryVal(tHi)),
			}
		}
		if prod.Cmp(tLo) < 0 {
			wa, wb := c[0], c[1]
			if b.Contains(two) && new(big.Int).Mul(wa, two).Cmp(tLo) < 0 {
				wb = two
			}
			return OverflowResult{
				Safe:     false,
				WitnessA: formatBoundaryVal(wa),
				WitnessB: formatBoundaryVal(wb),
				Reason:   fmt.Sprintf("%s multiplication may underflow lower bound %s", target, formatBoundaryVal(tLo)),
			}
		}
	}
	return OverflowResult{Safe: true}
}

// CheckIntNegOverflow proves whether -a stays within target's exact bounds
// (catches -MinInt32 / -MinInt64 and unsigned negation).
func CheckIntNegOverflow(a BigInterval, target IntType) OverflowResult {
	if a.Empty {
		return OverflowResult{Safe: true}
	}
	tLo, tHi := target.BigBounds()
	negMax := new(big.Int).Neg(a.Min)
	if negMax.Cmp(tHi) > 0 {
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(a.Min),
			Reason:   fmt.Sprintf("%s negation may overflow upper bound %s", target, formatBoundaryVal(tHi)),
		}
	}
	negMin := new(big.Int).Neg(a.Max)
	if negMin.Cmp(tLo) < 0 {
		wa := a.Max
		one := big.NewInt(1)
		if target.IsUnsigned() && a.Contains(one) {
			wa = one
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(wa),
			Reason:   fmt.Sprintf("%s negation may underflow lower bound %s", target, formatBoundaryVal(tLo)),
		}
	}
	return OverflowResult{Safe: true}
}

// CheckIntCastOverflow proves whether converting a into target cannot truncate
// or wrap across signed/unsigned boundaries.
func CheckIntCastOverflow(a BigInterval, target IntType) OverflowResult {
	if a.Empty || target == IntTypeUnknown {
		return OverflowResult{Safe: true}
	}
	tLo, tHi := target.BigBounds()
	if a.Min.Cmp(tLo) < 0 {
		w := a.Min
		if target.IsUnsigned() {
			negOne := big.NewInt(-1)
			if a.Contains(negOne) {
				w = negOne
			}
		} else {
			justBelow := new(big.Int).Sub(tLo, big.NewInt(1))
			if a.Contains(justBelow) {
				w = justBelow
			}
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(w),
			Reason:   fmt.Sprintf("cast to %s may truncate/wrap below %s", target, formatBoundaryVal(tLo)),
		}
	}
	if a.Max.Cmp(tHi) > 0 {
		w := a.Max
		justAbove := new(big.Int).Add(tHi, big.NewInt(1))
		if a.Contains(justAbove) {
			w = justAbove
		}
		return OverflowResult{
			Safe:     false,
			WitnessA: formatBoundaryVal(w),
			Reason:   fmt.Sprintf("cast to %s may truncate/overflow above %s", target, formatBoundaryVal(tHi)),
		}
	}
	return OverflowResult{Safe: true}
}
