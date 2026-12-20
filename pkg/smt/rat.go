// Package smt implements a zero-dependency pure-Go linear-arithmetic and
// octagon SMT solver with incremental push/pop scopes, feasibility checking,
// and concrete satisfying-assignment model extraction.
package smt

import (
	"fmt"
	"math"
	"math/big"
)

// Rat is an exact rational number num/den with den > 0 and gcd(|num|, den) == 1.
// Small rationals use inline int64 arithmetic with zero heap allocations and
// transparently promote to *big.Rat only when int64 would overflow.
type Rat struct {
	num int64
	den int64
	big *big.Rat
}

var (
	RatZero = Rat{num: 0, den: 1}
	RatOne  = Rat{num: 1, den: 1}
	RatNeg1 = Rat{num: -1, den: 1}
)

// RatInt returns an exact rational equal to n.
func RatInt(n int64) Rat {
	if n == math.MinInt64 {
		return Rat{big: new(big.Rat).SetInt64(n)}
	}
	return Rat{num: n, den: 1}
}

// RatFrac returns the reduced exact rational num/den. Panics if den == 0.
func RatFrac(num, den int64) Rat {
	if den == 0 {
		panic("smt: division by zero in RatFrac")
	}
	if num == 0 {
		return RatZero
	}
	if num == math.MinInt64 || den == math.MinInt64 {
		return ratFromBig(new(big.Rat).SetFrac(big.NewInt(num), big.NewInt(den)))
	}
	if den < 0 {
		num = -num
		den = -den
	}
	g := gcd64(abs64(num), den)
	return Rat{num: num / g, den: den / g}
}

// RatFloat converts a finite float64 to an exact Rat.
// Panics on NaN or Inf.
func RatFloat(f float64) Rat {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		panic(fmt.Sprintf("smt: non-finite float %v", f))
	}
	if f == 0 {
		return RatZero
	}
	if math.Trunc(f) == f && f >= math.MinInt64/2 && f <= math.MaxInt64/2 {
		return RatInt(int64(f))
	}
	// Fast-path for common dyadic floats (halves, quarters, eighths) without big.Rat allocation.
	if f2 := f * 2; math.Trunc(f2) == f2 && f2 >= math.MinInt64/2 && f2 <= math.MaxInt64/2 {
		return RatFrac(int64(f2), 2)
	}
	if f4 := f * 4; math.Trunc(f4) == f4 && f4 >= math.MinInt64/2 && f4 <= math.MaxInt64/2 {
		return RatFrac(int64(f4), 4)
	}
	br := new(big.Rat).SetFloat64(f)
	if br == nil {
		panic(fmt.Sprintf("smt: failed to convert float %v to Rat", f))
	}
	return ratFromBig(br)
}

func ratFromBig(br *big.Rat) Rat {
	if br.Sign() == 0 {
		return RatZero
	}
	n := br.Num()
	d := br.Denom()
	if n.IsInt64() && d.IsInt64() {
		ni := n.Int64()
		di := d.Int64()
		if ni != math.MinInt64 && di != math.MinInt64 && di > 0 {
			return Rat{num: ni, den: di}
		}
	}
	return Rat{big: new(big.Rat).Set(br)}
}

func (r Rat) normalized() Rat {
	if r.big == nil && r.den == 0 {
		return RatZero
	}
	return r
}

func (r Rat) toBig() *big.Rat {
	r = r.normalized()
	if r.big != nil {
		return new(big.Rat).Set(r.big)
	}
	return big.NewRat(r.num, r.den)
}

// IsZero reports whether r == 0.
func (r Rat) IsZero() bool {
	r = r.normalized()
	if r.big != nil {
		return r.big.Sign() == 0
	}
	return r.num == 0
}

// Sign returns -1 if r < 0, 0 if r == 0, and +1 if r > 0.
func (r Rat) Sign() int {
	r = r.normalized()
	if r.big != nil {
		return r.big.Sign()
	}
	if r.num < 0 {
		return -1
	}
	if r.num > 0 {
		return 1
	}
	return 0
}

// Neg returns -r.
func (r Rat) Neg() Rat {
	r = r.normalized()
	if r.big != nil {
		return ratFromBig(new(big.Rat).Neg(r.big))
	}
	if r.num == 0 {
		return RatZero
	}
	if r.num == math.MinInt64 {
		return ratFromBig(new(big.Rat).Neg(r.toBig()))
	}
	return Rat{num: -r.num, den: r.den}
}

// Add returns r + o.
func (r Rat) Add(o Rat) Rat {
	r = r.normalized()
	o = o.normalized()
	if r.IsZero() {
		return o
	}
	if o.IsZero() {
		return r
	}
	if r.big == nil && o.big == nil {
		if r.den == 1 && o.den == 1 {
			if s, ok := add64(r.num, o.num); ok {
				return Rat{num: s, den: 1}
			}
		} else if r.den == o.den {
			if s, ok := add64(r.num, o.num); ok {
				return RatFrac(s, r.den)
			}
		} else {
			g := gcd64(r.den, o.den)
			d1 := r.den / g
			d2 := o.den / g
			if p1, ok1 := mul64(r.num, d2); ok1 {
				if p2, ok2 := mul64(o.num, d1); ok2 {
					if num, ok3 := add64(p1, p2); ok3 {
						if den, ok4 := mul64(r.den, d2); ok4 {
							return RatFrac(num, den)
						}
					}
				}
			}
		}
	}
	return ratFromBig(new(big.Rat).Add(r.toBig(), o.toBig()))
}

// Sub returns r - o.
func (r Rat) Sub(o Rat) Rat {
	return r.Add(o.Neg())
}

// Mul returns r * o.
func (r Rat) Mul(o Rat) Rat {
	r = r.normalized()
	o = o.normalized()
	if r.IsZero() || o.IsZero() {
		return RatZero
	}
	if r.big == nil && o.big == nil {
		if r.den == 1 && o.den == 1 {
			if prod, ok := mul64(r.num, o.num); ok {
				return Rat{num: prod, den: 1}
			}
		}
		g1 := gcd64(abs64(r.num), o.den)
		g2 := gcd64(abs64(o.num), r.den)
		n1 := r.num / g1
		d2 := o.den / g1
		n2 := o.num / g2
		d1 := r.den / g2
		if num, ok1 := mul64(n1, n2); ok1 {
			if den, ok2 := mul64(d1, d2); ok2 {
				return RatFrac(num, den)
			}
		}
	}
	return ratFromBig(new(big.Rat).Mul(r.toBig(), o.toBig()))
}

// Div returns r / o. Panics if o == 0.
func (r Rat) Div(o Rat) Rat {
	r = r.normalized()
	o = o.normalized()
	if o.IsZero() {
		panic("smt: division by zero in Rat.Div")
	}
	if r.IsZero() {
		return RatZero
	}
	if o.big == nil {
		inv := RatFrac(o.den, o.num)
		return r.Mul(inv)
	}
	return ratFromBig(new(big.Rat).Quo(r.toBig(), o.toBig()))
}

// Cmp compares r and o, returning -1, 0, or +1.
func (r Rat) Cmp(o Rat) int {
	r = r.normalized()
	o = o.normalized()
	if r.big == nil && o.big == nil {
		if r.den == o.den {
			if r.num < o.num {
				return -1
			}
			if r.num > o.num {
				return 1
			}
			return 0
		}
		if lhs, ok1 := mul64(r.num, o.den); ok1 {
			if rhs, ok2 := mul64(o.num, r.den); ok2 {
				if lhs < rhs {
					return -1
				}
				if lhs > rhs {
					return 1
				}
				return 0
			}
		}
	}
	return r.toBig().Cmp(o.toBig())
}

// Float64 returns the nearest float64 value of r.
func (r Rat) Float64() float64 {
	r = r.normalized()
	if r.big != nil {
		f, _ := r.big.Float64()
		return f
	}
	return float64(r.num) / float64(r.den)
}

// String formats r concisely.
func (r Rat) String() string {
	r = r.normalized()
	if r.big != nil {
		if r.big.IsInt() {
			return r.big.Num().String()
		}
		return r.big.RatString()
	}
	if r.den == 1 {
		return fmt.Sprintf("%d", r.num)
	}
	return fmt.Sprintf("%d/%d", r.num, r.den)
}

// DeltaRat represents Real + Delta*δ where δ > 0 is an arbitrarily small
// positive infinitesimal, enabling exact strict inequality handling (<, >)
// in Dual-Simplex (Dutertre & de Moura, 2006).
type DeltaRat struct {
	Real  Rat
	Delta Rat
}

var (
	DeltaZero = DeltaRat{Real: RatZero, Delta: RatZero}
)

// DeltaFromRat returns r + 0*δ.
func DeltaFromRat(r Rat) DeltaRat {
	return DeltaRat{Real: r, Delta: RatZero}
}

// Add returns d + o.
func (d DeltaRat) Add(o DeltaRat) DeltaRat {
	return DeltaRat{Real: d.Real.Add(o.Real), Delta: d.Delta.Add(o.Delta)}
}

// Sub returns d - o.
func (d DeltaRat) Sub(o DeltaRat) DeltaRat {
	return DeltaRat{Real: d.Real.Sub(o.Real), Delta: d.Delta.Sub(o.Delta)}
}

// MulRat returns (d.Real * k) + (d.Delta * k)*δ.
func (d DeltaRat) MulRat(k Rat) DeltaRat {
	return DeltaRat{Real: d.Real.Mul(k), Delta: d.Delta.Mul(k)}
}

// Cmp compares d and o lexicographically in (Real, Delta).
func (d DeltaRat) Cmp(o DeltaRat) int {
	if c := d.Real.Cmp(o.Real); c != 0 {
		return c
	}
	return d.Delta.Cmp(o.Delta)
}

// Eval substitutes concrete delta0 > 0 into Real + Delta*delta0.
func (d DeltaRat) Eval(delta0 Rat) Rat {
	if d.Delta.IsZero() {
		return d.Real
	}
	return d.Real.Add(d.Delta.Mul(delta0))
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func gcd64(a, b int64) int64 {
	if a < 0 {
		a = -a
	}
	if b < 0 {
		b = -b
	}
	for b != 0 {
		a, b = b, a%b
	}
	if a == 0 {
		return 1
	}
	return a
}

func add64(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	res := a + b
	if res == math.MinInt64 {
		return 0, false
	}
	return res, true
}

func mul64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a == math.MinInt64 || b == math.MinInt64 {
		return 0, false
	}
	res := a * b
	if res == math.MinInt64 || res/b != a {
		return 0, false
	}
	return res, true
}
