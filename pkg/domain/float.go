// Package domain implements conservative mathematical abstract domains for
// Syubil: IEEE-754 FloatInterval, overflow-safe IntInterval, Nullability,
// and a symbolic Relational Ordering Graph (RelGraph).
package domain

import (
	"fmt"
	"math"
)

// FloatInterval conservatively over-approximates a set of IEEE-754 float64
// values. When Empty is false, [Min, Max] are finite bounds (Min <= Max).
// Special values NaN, +Inf, and -Inf are tracked explicitly by boolean flags.
type FloatInterval struct {
	Min       float64
	Max       float64
	Empty     bool
	ExclZero  bool
	MayNaN    bool
	MayPosInf bool
	MayNegInf bool
}

// FloatTop represents any IEEE-754 float64 value including NaN and +/-Inf.
func FloatTop() FloatInterval {
	return FloatInterval{
		Min:       -math.MaxFloat64,
		Max:       math.MaxFloat64,
		MayNaN:    true,
		MayPosInf: true,
		MayNegInf: true,
	}
}

// FloatFiniteTop represents any finite float64 value (no NaN, no +/-Inf).
func FloatFiniteTop() FloatInterval {
	return FloatInterval{
		Min: -math.MaxFloat64,
		Max: math.MaxFloat64,
	}
}

// FloatBottom represents the empty set of float64 values (unreachable path).
func FloatBottom() FloatInterval {
	return FloatInterval{Empty: true}
}

// FloatNaN represents the singleton {NaN}.
func FloatNaN() FloatInterval {
	return FloatInterval{Empty: true, MayNaN: true}
}

// FloatConst returns the exact singleton interval for v.
func FloatConst(v float64) FloatInterval {
	switch {
	case math.IsNaN(v):
		return FloatNaN()
	case math.IsInf(v, 1):
		return FloatInterval{Empty: true, MayPosInf: true}
	case math.IsInf(v, -1):
		return FloatInterval{Empty: true, MayNegInf: true}
	default:
		return FloatInterval{Min: v, Max: v}
	}
}

// FloatRange returns the finite interval [lo, hi]. If lo > hi it returns bottom.
func FloatRange(lo, hi float64) FloatInterval {
	if math.IsNaN(lo) || math.IsNaN(hi) {
		return FloatNaN()
	}
	if lo > hi {
		return FloatBottom()
	}
	res := FloatInterval{Empty: true}
	if math.IsInf(lo, -1) {
		res.MayNegInf = true
		lo = -math.MaxFloat64
	}
	if math.IsInf(hi, 1) {
		res.MayPosInf = true
		hi = math.MaxFloat64
	}
	if !math.IsInf(lo, 1) && !math.IsInf(hi, -1) && lo <= hi {
		res.Min = lo
		res.Max = hi
		res.Empty = false
	}
	return res
}

// IsBottom reports whether the interval contains no values at all.
func (f FloatInterval) IsBottom() bool {
	return f.Empty && !f.MayNaN && !f.MayPosInf && !f.MayNegInf
}

// IsFinite reports whether every possible value in f is finite (no NaN, no Inf).
func (f FloatInterval) IsFinite() bool {
	return !f.MayNaN && !f.MayPosInf && !f.MayNegInf
}

// ExcludesZero reports whether 0.0 (and NaN) cannot occur in f.
func (f FloatInterval) ExcludesZero() bool {
	if f.MayNaN {
		return false
	}
	if f.Empty || f.ExclZero {
		return true
	}
	return f.Max < 0 || f.Min > 0
}

// MayBeZero reports whether 0.0 is contained in f.
func (f FloatInterval) MayBeZero() bool {
	if f.ExclZero {
		return false
	}
	return !f.Empty && f.Min <= 0 && f.Max >= 0
}

// IsNonNeg reports whether all values in f are non-NaN and >= 0.
func (f FloatInterval) IsNonNeg() bool {
	if f.MayNaN || f.MayNegInf {
		return false
	}
	return f.Empty || f.Min >= 0
}

// IsPos reports whether all values in f are non-NaN and > 0.
func (f FloatInterval) IsPos() bool {
	if f.MayNaN || f.MayNegInf {
		return false
	}
	return f.Empty || f.Min > 0
}

// InUnitInterval reports whether all values in f are finite and in [-1, 1].
func (f FloatInterval) InUnitInterval() bool {
	if !f.IsFinite() {
		return false
	}
	return f.Empty || (f.Min >= -1 && f.Max <= 1)
}

// Join returns the sound union of a and b.
func (a FloatInterval) Join(b FloatInterval) FloatInterval {
	if a.IsBottom() {
		return b
	}
	if b.IsBottom() {
		return a
	}
	res := FloatInterval{
		ExclZero:  !a.MayBeZero() && !b.MayBeZero(),
		MayNaN:    a.MayNaN || b.MayNaN,
		MayPosInf: a.MayPosInf || b.MayPosInf,
		MayNegInf: a.MayNegInf || b.MayNegInf,
	}
	switch {
	case a.Empty && b.Empty:
		res.Empty = true
	case a.Empty:
		res.Min, res.Max = b.Min, b.Max
	case b.Empty:
		res.Min, res.Max = a.Min, a.Max
	default:
		res.Min = math.Min(a.Min, b.Min)
		res.Max = math.Max(a.Max, b.Max)
	}
	return res
}

// Meet returns the sound intersection of a and b.
func (a FloatInterval) Meet(b FloatInterval) FloatInterval {
	res := FloatInterval{
		ExclZero:  a.ExclZero || b.ExclZero,
		MayNaN:    a.MayNaN && b.MayNaN,
		MayPosInf: a.MayPosInf && b.MayPosInf,
		MayNegInf: a.MayNegInf && b.MayNegInf,
		Empty:     true,
	}
	if !a.Empty && !b.Empty {
		lo := math.Max(a.Min, b.Min)
		hi := math.Min(a.Max, b.Max)
		if lo <= hi && !(res.ExclZero && lo == 0 && hi == 0) {
			res.Min = lo
			res.Max = hi
			res.Empty = false
		}
	}
	return res
}

// Widen accelerates fixed-point convergence across loops.
func (a FloatInterval) Widen(b FloatInterval) FloatInterval {
	if a.IsBottom() {
		return b
	}
	if b.IsBottom() {
		return a
	}
	res := FloatInterval{
		ExclZero:  !a.MayBeZero() && !b.MayBeZero(),
		MayNaN:    a.MayNaN || b.MayNaN,
		MayPosInf: a.MayPosInf || b.MayPosInf,
		MayNegInf: a.MayNegInf || b.MayNegInf,
	}
	switch {
	case a.Empty && b.Empty:
		res.Empty = true
	case a.Empty:
		res.Min, res.Max = b.Min, b.Max
	case b.Empty:
		res.Min, res.Max = a.Min, a.Max
	default:
		res.Min = a.Min
		widenedLo := false
		if b.Min < a.Min {
			res.Min = -math.MaxFloat64
			res.MayNegInf = true
			widenedLo = true
		}
		res.Max = a.Max
		widenedHi := false
		if b.Max > a.Max {
			res.Max = math.MaxFloat64
			res.MayPosInf = true
			widenedHi = true
		}
		if (widenedLo && res.Max >= 0) || (widenedHi && res.Min <= 0) {
			res.ExclZero = false
		}
	}
	return res
}

func roundDown(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return v
	}
	return math.Nextafter(v, math.Inf(-1))
}

func roundUp(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return v
	}
	return math.Nextafter(v, math.Inf(1))
}

func addBound(res *FloatInterval, lo, hi float64) {
	if math.IsNaN(lo) || math.IsNaN(hi) {
		res.MayNaN = true
		return
	}
	if math.IsInf(lo, -1) {
		res.MayNegInf = true
		lo = -math.MaxFloat64
	}
	if math.IsInf(hi, 1) {
		res.MayPosInf = true
		hi = math.MaxFloat64
	}
	if math.IsInf(lo, 1) {
		res.MayPosInf = true
		return
	}
	if math.IsInf(hi, -1) {
		res.MayNegInf = true
		return
	}
	if lo > hi {
		return
	}
	if res.Empty {
		res.Min = lo
		res.Max = hi
		res.Empty = false
	} else {
		res.Min = math.Min(res.Min, lo)
		res.Max = math.Max(res.Max, hi)
	}
}

// Neg computes -f.
func (f FloatInterval) Neg() FloatInterval {
	res := FloatInterval{
		Empty:     f.Empty,
		ExclZero:  f.ExclZero,
		MayNaN:    f.MayNaN,
		MayPosInf: f.MayNegInf,
		MayNegInf: f.MayPosInf,
	}
	if !f.Empty {
		res.Min = -f.Max
		res.Max = -f.Min
	}
	return res
}

// Abs computes |f|.
func (f FloatInterval) Abs() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{
		Empty:     f.Empty,
		ExclZero:  f.ExclZero,
		MayNaN:    f.MayNaN,
		MayPosInf: f.MayPosInf || f.MayNegInf,
	}
	if !f.Empty {
		if f.Min >= 0 {
			res.Min, res.Max = f.Min, f.Max
		} else if f.Max <= 0 {
			res.Min, res.Max = -f.Max, -f.Min
		} else {
			res.Min = 0
			res.Max = math.Max(-f.Min, f.Max)
		}
	}
	return res
}

// Add computes conservative IEEE-754 a + b.
func (a FloatInterval) Add(b FloatInterval) FloatInterval {
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom()
	}
	res := FloatInterval{Empty: true}
	if a.MayNaN || b.MayNaN {
		res.MayNaN = true
	}
	if (a.MayPosInf && b.MayNegInf) || (a.MayNegInf && b.MayPosInf) {
		res.MayNaN = true
	}
	if a.MayPosInf && (!b.Empty || b.MayPosInf) {
		res.MayPosInf = true
	}
	if b.MayPosInf && (!a.Empty || a.MayPosInf) {
		res.MayPosInf = true
	}
	if a.MayNegInf && (!b.Empty || b.MayNegInf) {
		res.MayNegInf = true
	}
	if b.MayNegInf && (!a.Empty || a.MayNegInf) {
		res.MayNegInf = true
	}
	if !a.Empty && !b.Empty {
		lo := a.Min + b.Min
		hi := a.Max + b.Max
		if a.Min != a.Max || b.Min != b.Max {
			lo = roundDown(lo)
			hi = roundUp(hi)
		}
		addBound(&res, lo, hi)
	}
	return res
}

// Sub computes conservative IEEE-754 a - b.
func (a FloatInterval) Sub(b FloatInterval) FloatInterval {
	return a.Add(b.Neg())
}

// Mul computes conservative IEEE-754 a * b.
func (a FloatInterval) Mul(b FloatInterval) FloatInterval {
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom()
	}
	res := FloatInterval{Empty: true}
	if a.MayNaN || b.MayNaN {
		res.MayNaN = true
	}
	aInf := a.MayPosInf || a.MayNegInf
	bInf := b.MayPosInf || b.MayNegInf
	if (aInf && b.MayBeZero()) || (bInf && a.MayBeZero()) {
		res.MayNaN = true
	}
	// Infinite sign combinations.
	aPos := a.MayPosInf || (!a.Empty && a.Max > 0)
	aNeg := a.MayNegInf || (!a.Empty && a.Min < 0)
	bPos := b.MayPosInf || (!b.Empty && b.Max > 0)
	bNeg := b.MayNegInf || (!b.Empty && b.Min < 0)
	if aInf {
		if (a.MayPosInf && bPos) || (a.MayNegInf && bNeg) {
			res.MayPosInf = true
		}
		if (a.MayPosInf && bNeg) || (a.MayNegInf && bPos) {
			res.MayNegInf = true
		}
	}
	if bInf {
		if (b.MayPosInf && aPos) || (b.MayNegInf && aNeg) {
			res.MayPosInf = true
		}
		if (b.MayPosInf && aNeg) || (b.MayNegInf && aPos) {
			res.MayNegInf = true
		}
	}
	if !a.Empty && !b.Empty {
		p1 := a.Min * b.Min
		p2 := a.Min * b.Max
		p3 := a.Max * b.Min
		p4 := a.Max * b.Max
		lo := math.Min(math.Min(p1, p2), math.Min(p3, p4))
		hi := math.Max(math.Max(p1, p2), math.Max(p3, p4))
		if a.Min != a.Max || b.Min != b.Max {
			lo = roundDown(lo)
			hi = roundUp(hi)
		}
		addBound(&res, lo, hi)
	}
	return res
}

// Div computes conservative IEEE-754 a / b.
func (a FloatInterval) Div(b FloatInterval) FloatInterval {
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom()
	}
	res := FloatInterval{Empty: true}
	if a.MayNaN || b.MayNaN {
		res.MayNaN = true
	}
	aInf := a.MayPosInf || a.MayNegInf
	bInf := b.MayPosInf || b.MayNegInf
	if aInf && bInf {
		res.MayNaN = true
	}
	if a.MayBeZero() && b.MayBeZero() {
		res.MayNaN = true
	}
	if b.MayBeZero() {
		// Non-zero numerator divided by zero yields +/-Inf.
		if a.MayPosInf || a.MayNegInf || (!a.Empty && (a.Max > 0 || a.Min < 0)) {
			res.MayPosInf = true
			res.MayNegInf = true
		}
	}
	if bInf && !a.Empty {
		addBound(&res, 0, 0)
	}
	if aInf && !b.Empty {
		if b.Max > 0 {
			res.MayPosInf = res.MayPosInf || a.MayPosInf
			res.MayNegInf = res.MayNegInf || a.MayNegInf
		}
		if b.Min < 0 {
			res.MayPosInf = res.MayPosInf || a.MayNegInf
			res.MayNegInf = res.MayNegInf || a.MayPosInf
		}
	}
	if !a.Empty && !b.Empty {
		if b.Min > 0 || b.Max < 0 {
			q1 := a.Min / b.Min
			q2 := a.Min / b.Max
			q3 := a.Max / b.Min
			q4 := a.Max / b.Max
			lo := math.Min(math.Min(q1, q2), math.Min(q3, q4))
			hi := math.Max(math.Max(q1, q2), math.Max(q3, q4))
			if a.Min != a.Max || b.Min != b.Max {
				lo = roundDown(lo)
				hi = roundUp(hi)
			}
			addBound(&res, lo, hi)
		} else if b.Min == 0 && b.Max == 0 {
			// b is strictly {0}: handled by MayNaN / MayPosInf / MayNegInf above.
		} else if a.Min == 0 && a.Max == 0 {
			// 0 / nonzero finite b == 0.
			addBound(&res, 0, 0)
		} else {
			// b straddles or touches 0 (even if ExclZero is true): tiny non-zero
			// values near 0 can yield any finite float AND overflow to +/-Inf.
			addBound(&res, -math.MaxFloat64, math.MaxFloat64)
			if b.Max > 0 {
				if a.Max > 0 {
					res.MayPosInf = true
				}
				if a.Min < 0 {
					res.MayNegInf = true
				}
			}
			if b.Min < 0 {
				if a.Max > 0 {
					res.MayNegInf = true
				}
				if a.Min < 0 {
					res.MayPosInf = true
				}
			}
		}
	}
	return res
}

// Sqrt computes conservative math.Sqrt(f).
func (f FloatInterval) Sqrt() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{Empty: true, MayNaN: f.MayNaN, MayPosInf: f.MayPosInf}
	if f.MayNegInf || (!f.Empty && f.Min < 0) {
		res.MayNaN = true
	}
	if !f.Empty && f.Max >= 0 {
		lo := math.Max(0, f.Min)
		loSqrt := math.Sqrt(lo)
		hiSqrt := math.Sqrt(f.Max)
		if f.Min != f.Max {
			if lo > 0 {
				loSqrt = math.Max(0, roundDown(loSqrt))
			}
			hiSqrt = roundUp(hiSqrt)
		}
		addBound(&res, loSqrt, hiSqrt)
	}
	return res
}

// Acos computes conservative math.Acos(f) (domain [-1, 1], range [0, pi]).
func (f FloatInterval) Acos() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{Empty: true, MayNaN: f.MayNaN}
	if f.MayPosInf || f.MayNegInf || (!f.Empty && (f.Min < -1 || f.Max > 1)) {
		res.MayNaN = true
	}
	if !f.Empty && f.Max >= -1 && f.Min <= 1 {
		lo := math.Max(-1, f.Min)
		hi := math.Min(1, f.Max)
		// Acos is monotonically decreasing on [-1, 1].
		addBound(&res, math.Max(0, roundDown(math.Acos(hi))), math.Min(math.Pi, roundUp(math.Acos(lo))))
	}
	return res
}

// Asin computes conservative math.Asin(f) (domain [-1, 1], range [-pi/2, pi/2]).
func (f FloatInterval) Asin() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{Empty: true, MayNaN: f.MayNaN}
	if f.MayPosInf || f.MayNegInf || (!f.Empty && (f.Min < -1 || f.Max > 1)) {
		res.MayNaN = true
	}
	if !f.Empty && f.Max >= -1 && f.Min <= 1 {
		lo := math.Max(-1, f.Min)
		hi := math.Min(1, f.Max)
		addBound(&res, math.Max(-math.Pi/2, roundDown(math.Asin(lo))), math.Min(math.Pi/2, roundUp(math.Asin(hi))))
	}
	return res
}

// Log computes conservative math.Log(f) (domain (0, +Inf)).
func (f FloatInterval) Log() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{Empty: true, MayNaN: f.MayNaN, MayPosInf: f.MayPosInf}
	if f.MayNegInf || (!f.Empty && f.Min < 0) {
		res.MayNaN = true
	}
	if f.MayBeZero() {
		res.MayNegInf = true
	}
	if !f.Empty && f.Max > 0 {
		lo := f.Min
		if lo <= 0 {
			lo = math.SmallestNonzeroFloat64
		}
		addBound(&res, roundDown(math.Log(lo)), roundUp(math.Log(f.Max)))
	}
	return res
}

// SinCosRange returns the conservative range [-1, 1] for math.Sin / math.Cos.
// Non-finite inputs produce NaN.
func (f FloatInterval) SinCosRange() FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := FloatInterval{Empty: true, MayNaN: f.MayNaN || f.MayPosInf || f.MayNegInf}
	if !f.Empty {
		addBound(&res, -1, 1)
	}
	return res
}

// RefineLT returns (a', b') refined under the IEEE-754 condition a < b.
// Because any comparison involving NaN is false, both a' and b' exclude NaN.
func RefineFloatLT(a, b FloatInterval) (FloatInterval, FloatInterval) {
	a.MayNaN = false
	b.MayNaN = false
	// a < b cannot hold if a is +Inf or b is -Inf.
	a.MayPosInf = false
	b.MayNegInf = false
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom(), FloatBottom()
	}
	if !b.MayPosInf && !b.Empty && !a.Empty {
		if a.Min >= b.Max {
			// No finite value in a can be < b.Max; only -Inf in a could satisfy a < b.
			a.Empty = true
		} else if a.Max > b.Max {
			a.Max = b.Max
		}
		if b.Max <= 0 && !a.Empty {
			a.ExclZero = true
			if a.Max >= 0 {
				a.Max = -math.SmallestNonzeroFloat64
			}
		}
	}
	if !a.MayNegInf && !a.Empty && !b.Empty {
		if b.Max <= a.Min {
			b.Empty = true
		} else if b.Min < a.Min {
			b.Min = a.Min
		}
		if a.Min >= 0 && !b.Empty {
			b.ExclZero = true
			if b.Min <= 0 {
				b.Min = math.SmallestNonzeroFloat64
			}
		}
	}
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom(), FloatBottom()
	}
	return a, b
}

// RefineFloatLE returns (a', b') refined under IEEE-754 a <= b.
func RefineFloatLE(a, b FloatInterval) (FloatInterval, FloatInterval) {
	a.MayNaN = false
	b.MayNaN = false
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom(), FloatBottom()
	}
	if !b.MayPosInf {
		a.MayPosInf = false
	}
	if !a.MayNegInf {
		b.MayNegInf = false
	}
	if !b.MayPosInf && !b.Empty && !a.Empty {
		if a.Min > b.Max {
			a.Empty = true
		} else if a.Max > b.Max {
			a.Max = b.Max
		}
	}
	if !a.MayNegInf && !a.Empty && !b.Empty {
		if b.Max < a.Min {
			b.Empty = true
		} else if b.Min < a.Min {
			b.Min = a.Min
		}
	}
	if a.IsBottom() || b.IsBottom() {
		return FloatBottom(), FloatBottom()
	}
	return a, b
}

// PickWitness returns a representative concrete float64 string for counterexamples.
func (f FloatInterval) PickWitness() string {
	if f.MayNaN {
		return "NaN"
	}
	if f.MayPosInf {
		return "+Inf"
	}
	if f.MayNegInf {
		return "-Inf"
	}
	if f.Empty {
		return "0"
	}
	if !f.ExclZero && f.Min <= 0 && f.Max >= 0 {
		return "0"
	}
	if f.Min > 0 {
		return fmt.Sprintf("%g", f.Min)
	}
	return fmt.Sprintf("%g", f.Max)
}

// PickNonFiniteWitness returns a concrete NaN/+Inf/-Inf witness if present.
func (f FloatInterval) PickNonFiniteWitness() (string, bool) {
	if f.MayNaN {
		return "NaN", true
	}
	if f.MayPosInf {
		return "+Inf", true
	}
	if f.MayNegInf {
		return "-Inf", true
	}
	return "", false
}

// String renders a human-readable summary of the float interval.
func (f FloatInterval) String() string {
	if f.IsBottom() {
		return "bottom"
	}
	s := ""
	if !f.Empty {
		if f.Min == f.Max {
			s = fmt.Sprintf("[%g]", f.Min)
		} else {
			s = fmt.Sprintf("[%g, %g]", f.Min, f.Max)
		}
	}
	appendFlag := func(flag string) {
		if s == "" {
			s = flag
		} else {
			s += "|" + flag
		}
	}
	if f.MayNegInf {
		appendFlag("-Inf")
	}
	if f.MayPosInf {
		appendFlag("+Inf")
	}
	if f.MayNaN {
		appendFlag("NaN")
	}
	return s
}
