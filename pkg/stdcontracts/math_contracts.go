package stdcontracts

import (
	"math"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

func init() {
	registerMathContracts()
}

func floatRangePtr(lo, hi float64) *domain.FloatInterval {
	iv := domain.FloatRange(lo, hi)
	return &iv
}

func roundDown(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return v
	}
	return math.Nextafter(v, math.Inf(-1))
}

func roundUp(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return v
	}
	return math.Nextafter(v, math.Inf(1))
}

func addFiniteBound(dst *domain.FloatInterval, lo, hi float64) {
	if math.IsNaN(lo) || math.IsNaN(hi) {
		dst.MayNaN = true
		return
	}
	if math.IsInf(lo, -1) {
		dst.MayNegInf = true
		lo = -math.MaxFloat64
	}
	if math.IsInf(lo, 1) {
		dst.MayPosInf = true
		return
	}
	if math.IsInf(hi, 1) {
		dst.MayPosInf = true
		hi = math.MaxFloat64
	}
	if math.IsInf(hi, -1) {
		dst.MayNegInf = true
		return
	}
	if lo > hi {
		lo, hi = hi, lo
	}
	if dst.Empty {
		dst.Min = lo
		dst.Max = hi
		dst.Empty = false
	} else {
		if lo < dst.Min {
			dst.Min = lo
		}
		if hi > dst.Max {
			dst.Max = hi
		}
	}
}

func argOrTop(args []domain.FloatInterval, idx int) domain.FloatInterval {
	if idx < len(args) {
		return args[idx]
	}
	return domain.FloatTop()
}

// evalMonotoneUnary applies a monotonically non-decreasing real function fn
// over finite values of f, preserving NaN and handling +/-Inf via infLo/infHi.
func evalMonotoneUnary(f domain.FloatInterval, fn func(float64) float64, negInfVal, posInfVal float64) domain.FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := domain.FloatInterval{Empty: true, MayNaN: f.MayNaN}
	includeVal := func(v float64) {
		switch {
		case math.IsNaN(v):
			res.MayNaN = true
		case math.IsInf(v, 1):
			res.MayPosInf = true
		case math.IsInf(v, -1):
			res.MayNegInf = true
		default:
			addFiniteBound(&res, roundDown(v), roundUp(v))
		}
	}
	if f.MayNegInf {
		includeVal(negInfVal)
	}
	if f.MayPosInf {
		includeVal(posInfVal)
	}
	if !f.Empty {
		lo := fn(f.Min)
		hi := fn(f.Max)
		if math.IsNaN(lo) || math.IsNaN(hi) {
			res.MayNaN = true
		} else {
			if math.IsInf(lo, -1) {
				res.MayNegInf = true
			}
			if math.IsInf(hi, 1) {
				res.MayPosInf = true
			}
			if math.IsInf(lo, 1) {
				res.MayPosInf = true
			}
			if math.IsInf(hi, -1) {
				res.MayNegInf = true
			}
			if !math.IsInf(lo, 0) && !math.IsInf(hi, 0) {
				addFiniteBound(&res, roundDown(lo), roundUp(hi))
			} else if !math.IsInf(lo, 0) && math.IsInf(hi, 1) {
				addFiniteBound(&res, roundDown(lo), math.MaxFloat64)
			} else if math.IsInf(lo, -1) && !math.IsInf(hi, 0) {
				addFiniteBound(&res, -math.MaxFloat64, roundUp(hi))
			} else if math.IsInf(lo, -1) && math.IsInf(hi, 1) {
				addFiniteBound(&res, -math.MaxFloat64, math.MaxFloat64)
			}
		}
	}
	return res
}

func evalLogBase(f domain.FloatInterval, logFn func(float64) float64) domain.FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := domain.FloatInterval{Empty: true, MayNaN: f.MayNaN, MayPosInf: f.MayPosInf}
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
		addFiniteBound(&res, roundDown(logFn(lo)), roundUp(logFn(f.Max)))
	}
	return res
}

func evalTan(f domain.FloatInterval) domain.FloatInterval {
	if f.IsBottom() {
		return f
	}
	res := domain.FloatInterval{Empty: true, MayNaN: f.MayNaN || f.MayPosInf || f.MayNegInf}
	if !f.Empty {
		// If strictly inside a single open branch (-Pi/2, Pi/2), tan is strictly increasing.
		const halfPiSafe = math.Pi/2 - 1e-6
		if f.Min >= -halfPiSafe && f.Max <= halfPiSafe {
			addFiniteBound(&res, roundDown(math.Tan(f.Min)), roundUp(math.Tan(f.Max)))
		} else {
			addFiniteBound(&res, -math.MaxFloat64, math.MaxFloat64)
		}
	}
	return res
}

func evalAtan2(y, x domain.FloatInterval) domain.FloatInterval {
	if y.IsBottom() || x.IsBottom() {
		return domain.FloatBottom()
	}
	res := domain.FloatInterval{Empty: true, MayNaN: y.MayNaN || x.MayNaN}
	hasNonNaNY := !y.Empty || y.MayPosInf || y.MayNegInf
	hasNonNaNX := !x.Empty || x.MayPosInf || x.MayNegInf
	if hasNonNaNY && hasNonNaNX {
		// Atan2 always maps any non-NaN (y, x) (including +/-0 and +/-Inf) into [-Pi, Pi].
		lo := -math.Pi
		hi := math.Pi
		if y.IsNonNeg() && !y.MayBeZero() {
			// y > 0 -> (0, Pi]
			lo = 0
		} else if !y.Empty && !y.MayPosInf && y.Max < 0 && x.IsNonNeg() {
			// y < 0 with x >= 0 -> [-Pi/2, 0]. Note: when x < 0, y/x can underflow
			// to +0.0 in Go's math.Atan2, returning +Pi instead of -Pi!
			hi = 0
		}
		if x.IsPos() && !x.MayPosInf && y.IsFinite() && !y.Empty {
			// Strictly in right half-plane: atan2(y, x) = atan(y/x) in (-Pi/2, Pi/2).
			if lo < -math.Pi/2 {
				lo = -math.Pi / 2
			}
			if hi > math.Pi/2 {
				hi = math.Pi / 2
			}
		}
		addFiniteBound(&res, roundDown(lo), roundUp(hi))
		if res.Min < -math.Pi {
			res.Min = -math.Pi
		}
		if res.Max > math.Pi {
			res.Max = math.Pi
		}
	}
	return res
}

func evalPow(x, y domain.FloatInterval) domain.FloatInterval {
	if x.IsBottom() || y.IsBottom() {
		return domain.FloatBottom()
	}
	// Soundly cover Go's math.Pow special cases:
	// - Pow(x, ±0) == 1 for any x (even NaN/Inf)
	// - Pow(1, y) == 1 for any y (even NaN/Inf)
	res := domain.FloatInterval{Empty: true}
	if y.MayBeZero() {
		addFiniteBound(&res, 1, 1)
	}
	if !x.Empty && x.Min <= 1 && x.Max >= 1 {
		addFiniteBound(&res, 1, 1)
	}

	// Exact fast-path for finite positive x and finite y.
	if x.IsFinite() && y.IsFinite() && !x.Empty && !y.Empty && x.Min > 0 {
		corners := [4]float64{
			math.Pow(x.Min, y.Min),
			math.Pow(x.Min, y.Max),
			math.Pow(x.Max, y.Min),
			math.Pow(x.Max, y.Max),
		}
		lo := math.Inf(1)
		hi := math.Inf(-1)
		for _, c := range corners {
			if math.IsNaN(c) {
				res.MayNaN = true
				continue
			}
			if math.IsInf(c, 1) {
				res.MayPosInf = true
				hi = math.MaxFloat64
				continue
			}
			if c < lo {
				lo = c
			}
			if c > hi {
				hi = c
			}
		}
		if lo <= hi {
			loBound := roundDown(lo)
			if loBound < 0 {
				loBound = 0
			}
			addFiniteBound(&res, loBound, roundUp(hi))
		}
		return res
	}

	// General conservative fallback for arbitrary IEEE-754 inputs.
	if x.MayNaN || y.MayNaN {
		res.MayNaN = true
	}
	if x.MayNegInf || (!x.Empty && x.Min < 0) {
		// Negative base with non-integer exponent yields NaN; odd integer yields negative.
		res.MayNaN = true
		res.MayPosInf = true
		res.MayNegInf = true
		addFiniteBound(&res, -math.MaxFloat64, math.MaxFloat64)
		return res
	}
	// Here x is non-negative (may include +/-0, +Inf, NaN).
	// Note: in IEEE-754, math.Pow(-0.0, odd negative integer) == -Inf!
	if x.MayBeZero() && (y.MayNegInf || (!y.Empty && y.Min < 0)) {
		res.MayNegInf = true
		res.MayPosInf = true
	}
	if x.MayBeZero() || x.MayPosInf || y.MayPosInf || y.MayNegInf {
		res.MayPosInf = true
	}
	if !x.Empty && !y.Empty {
		addFiniteBound(&res, 0, math.MaxFloat64)
		res.MayPosInf = true
	} else if x.MayPosInf || y.MayPosInf || y.MayNegInf {
		addFiniteBound(&res, 0, math.MaxFloat64)
		res.MayPosInf = true
	}
	return res
}

func evalHypot(p, q domain.FloatInterval) domain.FloatInterval {
	if p.IsBottom() || q.IsBottom() {
		return domain.FloatBottom()
	}
	// Go math.Hypot(±Inf, y) == +Inf even if y is NaN!
	res := domain.FloatInterval{Empty: true}
	if p.MayPosInf || p.MayNegInf || q.MayPosInf || q.MayNegInf {
		res.MayPosInf = true
	}
	if p.MayNaN || q.MayNaN {
		res.MayNaN = true
	}
	if !p.Empty && !q.Empty {
		ap := p.Abs()
		aq := q.Abs()
		lo := math.Hypot(ap.Min, aq.Min)
		hi := math.Hypot(ap.Max, aq.Max)
		loBound := roundDown(lo)
		if loBound < 0 {
			loBound = 0
		}
		if math.IsInf(hi, 1) {
			res.MayPosInf = true
			addFiniteBound(&res, loBound, math.MaxFloat64)
		} else {
			addFiniteBound(&res, loBound, roundUp(hi))
		}
	}
	return res
}

func evalMin(a, b domain.FloatInterval) domain.FloatInterval {
	if a.IsBottom() || b.IsBottom() {
		return domain.FloatBottom()
	}
	res := domain.FloatInterval{
		Empty:     true,
		MayNaN:    a.MayNaN || b.MayNaN,
		MayNegInf: a.MayNegInf || b.MayNegInf,
		MayPosInf: a.MayPosInf && b.MayPosInf,
	}
	// Finite result occurs when at least one side is finite and the other is finite or +Inf.
	if !a.Empty && !b.Empty {
		addFiniteBound(&res, math.Min(a.Min, b.Min), math.Min(a.Max, b.Max))
	}
	if !a.Empty && b.MayPosInf {
		addFiniteBound(&res, a.Min, a.Max)
	}
	if !b.Empty && a.MayPosInf {
		addFiniteBound(&res, b.Min, b.Max)
	}
	return res
}

func evalMax(a, b domain.FloatInterval) domain.FloatInterval {
	if a.IsBottom() || b.IsBottom() {
		return domain.FloatBottom()
	}
	res := domain.FloatInterval{
		Empty:     true,
		MayNaN:    a.MayNaN || b.MayNaN,
		MayPosInf: a.MayPosInf || b.MayPosInf,
		MayNegInf: a.MayNegInf && b.MayNegInf,
	}
	if !a.Empty && !b.Empty {
		addFiniteBound(&res, math.Max(a.Min, b.Min), math.Max(a.Max, b.Max))
	}
	if !a.Empty && b.MayNegInf {
		addFiniteBound(&res, a.Min, a.Max)
	}
	if !b.Empty && a.MayNegInf {
		addFiniteBound(&res, b.Min, b.Max)
	}
	return res
}

func evalMod(x, y domain.FloatInterval) domain.FloatInterval {
	if x.IsBottom() || y.IsBottom() {
		return domain.FloatBottom()
	}
	res := domain.FloatInterval{
		Empty:  true,
		MayNaN: x.MayNaN || y.MayNaN || x.MayPosInf || x.MayNegInf || y.MayBeZero(),
	}
	// If y is +/-Inf and x is finite, Mod(x, +/-Inf) == x.
	if !x.Empty && (y.MayPosInf || y.MayNegInf) {
		addFiniteBound(&res, x.Min, x.Max)
	}
	if !x.Empty && !y.Empty {
		ay := y.Abs()
		bound := ay.Max
		ax := x.Abs()
		if ax.Max < bound {
			bound = ax.Max
		}
		lo := -bound
		hi := bound
		if x.Min >= 0 {
			lo = 0
		}
		if x.Max <= 0 {
			hi = 0
		}
		addFiniteBound(&res, lo, hi)
	}
	return res
}

func evalDim(x, y domain.FloatInterval) domain.FloatInterval {
	if x.IsBottom() || y.IsBottom() {
		return domain.FloatBottom()
	}
	// math.Dim(x, y) = max(x - y, 0), propagating NaN.
	diff := x.Sub(y)
	return evalMax(diff, domain.FloatConst(0))
}

func evalCopysign(f, sign domain.FloatInterval) domain.FloatInterval {
	if f.IsBottom() || sign.IsBottom() {
		return domain.FloatBottom()
	}
	// Magnitude comes from f; sign comes from sign (NaN sign has implementation-defined sign bit).
	af := f.Abs()
	res := domain.FloatInterval{Empty: true, MayNaN: f.MayNaN}
	mayPosSign := sign.MayPosInf || sign.MayNaN || (!sign.Empty && sign.Max >= 0)
	mayNegSign := sign.MayNegInf || sign.MayNaN || (!sign.Empty && sign.Min <= 0)
	if mayPosSign {
		res = res.Join(af)
	}
	if mayNegSign {
		res = res.Join(af.Neg())
	}
	return res
}

func registerMathContracts() {
	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Abs",
		Signature:    "func Abs(x float64) float64",
		Doc:          "returns |x| >= 0; NaN iff x is NaN; +Inf iff x is +/-Inf",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).Abs()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Sqrt",
		Signature:    "func Sqrt(x float64) float64",
		Doc:          "requires x >= 0; returns [0, +Inf); NaN if x < 0 or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainNonNeg},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).Sqrt()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Sin",
		Signature:    "func Sin(x float64) float64",
		Doc:          "requires finite x; returns [-1, 1]; NaN if x is +/-Inf or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnRange:  floatRangePtr(-1, 1),
		ArgDomains:   []DomainCheck{DomainFinite},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).SinCosRange()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Cos",
		Signature:    "func Cos(x float64) float64",
		Doc:          "requires finite x; returns [-1, 1]; NaN if x is +/-Inf or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnRange:  floatRangePtr(-1, 1),
		ArgDomains:   []DomainCheck{DomainFinite},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).SinCosRange()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Tan",
		Signature:    "func Tan(x float64) float64",
		Doc:          "requires finite x; returns finite float64; NaN if x is +/-Inf or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ArgDomains:   []DomainCheck{DomainFinite},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalTan(argOrTop(args, 0))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Asin",
		Signature:    "func Asin(x float64) float64",
		Doc:          "requires x in [-1, 1]; returns [-Pi/2, Pi/2]; NaN outside [-1, 1]",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnRange:  floatRangePtr(-math.Pi/2, math.Pi/2),
		ArgDomains:   []DomainCheck{DomainUnitInterval},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).Asin()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Acos",
		Signature:    "func Acos(x float64) float64",
		Doc:          "requires x in [-1, 1]; returns [0, Pi]; NaN outside [-1, 1]",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnNonNeg: true,
		ReturnRange:  floatRangePtr(0, math.Pi),
		ArgDomains:   []DomainCheck{DomainUnitInterval},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return argOrTop(args, 0).Acos()
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Atan",
		Signature:    "func Atan(x float64) float64",
		Doc:          "returns [-Pi/2, Pi/2] for any non-NaN x (including +/-Inf); NaN iff x is NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnRange:  floatRangePtr(-math.Pi/2, math.Pi/2),
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			res := evalMonotoneUnary(argOrTop(args, 0), math.Atan, -math.Pi/2, math.Pi/2)
			if !res.Empty {
				if res.Min < -math.Pi/2 {
					res.Min = -math.Pi / 2
				}
				if res.Max > math.Pi/2 {
					res.Max = math.Pi / 2
				}
			}
			return res
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Atan2",
		Signature:    "func Atan2(y, x float64) float64",
		Doc:          "returns [-Pi, Pi] for any non-NaN (y, x); NaN iff y or x is NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ReturnRange:  floatRangePtr(-math.Pi, math.Pi),
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalAtan2(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Exp",
		Signature:    "func Exp(x float64) float64",
		Doc:          "returns [0, +Inf); Exp(-Inf)=0, Exp(+Inf)=+Inf; NaN iff x is NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			res := evalMonotoneUnary(argOrTop(args, 0), math.Exp, 0, math.Inf(1))
			if !res.Empty && res.Min < 0 {
				res.Min = 0
			}
			return res
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Exp2",
		Signature:    "func Exp2(x float64) float64",
		Doc:          "returns 2^x in [0, +Inf); NaN iff x is NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			res := evalMonotoneUnary(argOrTop(args, 0), math.Exp2, 0, math.Inf(1))
			if !res.Empty && res.Min < 0 {
				res.Min = 0
			}
			return res
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Expm1",
		Signature:    "func Expm1(x float64) float64",
		Doc:          "returns e^x - 1 in [-1, +Inf); NaN iff x is NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			res := evalMonotoneUnary(argOrTop(args, 0), math.Expm1, -1, math.Inf(1))
			if !res.Empty && res.Min < -1 {
				res.Min = -1
			}
			return res
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Log",
		Signature:    "func Log(x float64) float64",
		Doc:          "requires x > 0; returns (-Inf, +Inf); Log(0)=-Inf; NaN if x < 0 or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainPos},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalLogBase(argOrTop(args, 0), math.Log)
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Log10",
		Signature:    "func Log10(x float64) float64",
		Doc:          "requires x > 0; returns base-10 log; Log10(0)=-Inf; NaN if x < 0 or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainPos},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalLogBase(argOrTop(args, 0), math.Log10)
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Log2",
		Signature:    "func Log2(x float64) float64",
		Doc:          "requires x > 0; returns base-2 log; Log2(0)=-Inf; NaN if x < 0 or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainPos},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalLogBase(argOrTop(args, 0), math.Log2)
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Log1p",
		Signature:    "func Log1p(x float64) float64",
		Doc:          "requires x > -1; returns ln(1+x); Log1p(-1)=-Inf; NaN if x < -1 or NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			f := argOrTop(args, 0)
			if f.IsBottom() {
				return f
			}
			res := domain.FloatInterval{Empty: true, MayNaN: f.MayNaN, MayPosInf: f.MayPosInf}
			if f.MayNegInf || (!f.Empty && f.Min < -1) {
				res.MayNaN = true
			}
			if !f.Empty && f.Min <= -1 && f.Max >= -1 {
				res.MayNegInf = true
			}
			if !f.Empty && f.Max > -1 {
				lo := f.Min
				if lo <= -1 {
					lo = math.Nextafter(-1, 0)
				}
				addFiniteBound(&res, roundDown(math.Log1p(lo)), roundUp(math.Log1p(f.Max)))
			}
			return res
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Cbrt",
		Signature:    "func Cbrt(x float64) float64",
		Doc:          "returns cube root of x; defined for all real x; NaN iff x is NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMonotoneUnary(argOrTop(args, 0), math.Cbrt, math.Inf(-1), math.Inf(1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Pow",
		Signature:    "func Pow(x, y float64) float64",
		Doc:          "returns x**y; Pow(x,0)=1, Pow(1,y)=1; negative x with non-integer y yields NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalPow(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Hypot",
		Signature:    "func Hypot(p, q float64) float64",
		Doc:          "returns Sqrt(p*p + q*q) >= 0 without intermediate overflow; Hypot(±Inf, NaN) = +Inf",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalHypot(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Floor",
		Signature:    "func Floor(x float64) float64",
		Doc:          "returns greatest integer <= x; preserves +/-Inf and NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMonotoneUnary(argOrTop(args, 0), math.Floor, math.Inf(-1), math.Inf(1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Ceil",
		Signature:    "func Ceil(x float64) float64",
		Doc:          "returns least integer >= x; preserves +/-Inf and NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMonotoneUnary(argOrTop(args, 0), math.Ceil, math.Inf(-1), math.Inf(1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Round",
		Signature:    "func Round(x float64) float64",
		Doc:          "returns nearest integer, rounding half away from zero; preserves +/-Inf and NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMonotoneUnary(argOrTop(args, 0), math.Round, math.Inf(-1), math.Inf(1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Trunc",
		Signature:    "func Trunc(x float64) float64",
		Doc:          "returns integer value of x toward zero; preserves +/-Inf and NaN",
		Arity:        1,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMonotoneUnary(argOrTop(args, 0), math.Trunc, math.Inf(-1), math.Inf(1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Min",
		Signature:    "func Min(x, y float64) float64",
		Doc:          "returns smaller of x or y; propagates NaN if either argument is NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMin(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Max",
		Signature:    "func Max(x, y float64) float64",
		Doc:          "returns larger of x or y; propagates NaN if either argument is NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMax(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Mod",
		Signature:    "func Mod(x, y float64) float64",
		Doc:          "requires finite x and y != 0; returns floating-point remainder with sign of x",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: false,
		ArgDomains:   []DomainCheck{DomainFinite, DomainNonZero},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalMod(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Dim",
		Signature:    "func Dim(x, y float64) float64",
		Doc:          "returns max(x - y, 0) >= 0; propagates NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ReturnNonNeg: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalDim(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:      "math",
		FuncName:     "Copysign",
		Signature:    "func Copysign(f, sign float64) float64",
		Doc:          "returns magnitude of f with sign of sign; NaN iff f is NaN",
		Arity:        2,
		ReturnKind:   RetFloat,
		MayReturnNaN: true,
		MayReturnInf: true,
		ArgDomains:   []DomainCheck{DomainAny, DomainAny},
		FloatTransfer: func(args ...domain.FloatInterval) domain.FloatInterval {
			return evalCopysign(argOrTop(args, 0), argOrTop(args, 1))
		},
	})

	register(StdSummary{
		PkgPath:    "math",
		FuncName:   "IsNaN",
		Signature:  "func IsNaN(f float64) bool",
		Doc:        "reports whether f is an IEEE-754 NaN; total, never panics",
		Arity:      1,
		ReturnKind: RetBool,
		ArgDomains: []DomainCheck{DomainAny},
	})

	register(StdSummary{
		PkgPath:    "math",
		FuncName:   "IsInf",
		Signature:  "func IsInf(f float64, sign int) bool",
		Doc:        "reports whether f is an infinity according to sign; total, never panics",
		Arity:      2,
		ReturnKind: RetBool,
		ArgDomains: []DomainCheck{DomainAny, DomainAny},
	})

	register(StdSummary{
		PkgPath:    "math",
		FuncName:   "Signbit",
		Signature:  "func Signbit(x float64) bool",
		Doc:        "reports whether x is negative or negative zero; total, never panics",
		Arity:      1,
		ReturnKind: RetBool,
		ArgDomains: []DomainCheck{DomainAny},
	})
}
