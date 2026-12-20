package smt

import (
	"math"
	"math/big"
)

// Status represents the feasibility result of an SMT check.
type Status int

const (
	// Sat means the asserted constraints have a concrete satisfying assignment.
	Sat Status = iota
	// Unsat means the asserted constraints are mathematically contradictory.
	Unsat
	// Unknown means feasibility could not be decided within resource limits.
	Unknown
)

func (s Status) String() string {
	switch s {
	case Sat:
		return "sat"
	case Unsat:
		return "unsat"
	default:
		return "unknown"
	}
}

// octCell is a pointer-free representation of an upper bound (<= val, < val, or +Inf).
// Keeping octCell free of Go pointers places the DBM matrix and snapshot slab in
// GC noscan spans, eliminating ~35% of total GC scan CPU during whole-repo checks.
//
// Encoding:
//   - den == 0: +Inf
//   - den > 0:  exact inline rational num/den (gcd(|num|, den) == 1)
//   - den == -1: big rational stored at o.bigs[num]
type octCell struct {
	num    int64
	den    int64
	strict bool
}

var (
	octInf  = octCell{den: 0}
	octZero = octCell{num: 0, den: 1}
	ratHalf = RatFrac(1, 2)
	ratTwo  = RatInt(2)
)

func (c octCell) isInf() bool { return c.den == 0 }

func (o *Octagon) cellFromRat(r Rat, strict bool) octCell {
	r = r.normalized()
	if r.big == nil {
		return octCell{num: r.num, den: r.den, strict: strict}
	}
	idx := int64(len(o.bigs))
	o.bigs = append(o.bigs, r.big)
	return octCell{num: idx, den: -1, strict: strict}
}

func (o *Octagon) cellToRat(c octCell) Rat {
	if c.den > 0 {
		return Rat{num: c.num, den: c.den}
	}
	if c.den < 0 {
		return Rat{big: o.bigs[c.num]}
	}
	return RatZero
}

func (o *Octagon) cellAdd(a, b octCell) octCell {
	if a.den == 0 || b.den == 0 {
		return octInf
	}
	strict := a.strict || b.strict
	// Fast path: pure int64 bounds (den == 1).
	if a.den == 1 && b.den == 1 {
		if s, ok := add64(a.num, b.num); ok {
			return octCell{num: s, den: 1, strict: strict}
		}
	} else if a.den > 0 && b.den > 0 {
		if a.den == b.den {
			if s, ok := add64(a.num, b.num); ok {
				r := RatFrac(s, a.den)
				if r.big == nil {
					return octCell{num: r.num, den: r.den, strict: strict}
				}
			}
		} else {
			g := gcd64(a.den, b.den)
			d1 := a.den / g
			d2 := b.den / g
			if p1, ok1 := mul64(a.num, d2); ok1 {
				if p2, ok2 := mul64(b.num, d1); ok2 {
					if num, ok3 := add64(p1, p2); ok3 {
						if den, ok4 := mul64(a.den, d2); ok4 {
							r := RatFrac(num, den)
							if r.big == nil {
								return octCell{num: r.num, den: r.den, strict: strict}
							}
						}
					}
				}
			}
		}
	}
	return o.cellFromRat(o.cellToRat(a).Add(o.cellToRat(b)), strict)
}

func (o *Octagon) cellHalf(a octCell) octCell {
	if a.den == 0 {
		return octInf
	}
	if a.den > 0 {
		if a.num == 0 {
			return octCell{num: 0, den: 1, strict: a.strict}
		}
		if a.num&1 == 0 {
			return octCell{num: a.num >> 1, den: a.den, strict: a.strict}
		}
		if d2, ok := mul64(a.den, 2); ok {
			return octCell{num: a.num, den: d2, strict: a.strict}
		}
	}
	return o.cellFromRat(o.cellToRat(a).Mul(ratHalf), a.strict)
}

func (o *Octagon) cellLess(a, b octCell) bool {
	if a.den == 0 {
		return false
	}
	if b.den == 0 {
		return true
	}
	if a.den == 1 && b.den == 1 {
		if a.num != b.num {
			return a.num < b.num
		}
		return a.strict && !b.strict
	}
	if a.den > 0 && b.den > 0 {
		if a.den == b.den {
			if a.num != b.num {
				return a.num < b.num
			}
			return a.strict && !b.strict
		}
		if lhs, ok1 := mul64(a.num, b.den); ok1 {
			if rhs, ok2 := mul64(b.num, a.den); ok2 {
				if lhs != rhs {
					return lhs < rhs
				}
				return a.strict && !b.strict
			}
		}
	}
	if c := o.cellToRat(a).Cmp(o.cellToRat(b)); c != 0 {
		return c < 0
	}
	return a.strict && !b.strict
}

func (o *Octagon) cellIsNeg(a octCell) bool {
	if a.den == 0 {
		return false
	}
	if a.den > 0 {
		return a.num < 0 || (a.num == 0 && a.strict)
	}
	s := o.bigs[a.num].Sign()
	return s < 0 || (s == 0 && a.strict)
}

type octSnapshot struct {
	dim    int
	closed bool
	unsat  bool
	offset int
}

// Octagon is a Difference-Bound Matrix (DBM) solver over octagonal constraints
// of the form ±x ± y <= c, ±x ± y < c, ±x <= c, and ±x < c (Miné 2006).
//
// Variables 0..n-1 are encoded as 2n signed forms:
//   - 2*i     represents +x_i
//   - 2*i + 1 represents -x_i
//
// Matrix entry M[p*capDim + q] = c represents (v_q - v_p <= c) or (< c if strict).
type Octagon struct {
	names   []string
	nameMap map[string]int
	dim     int // 2 * len(names)
	capDim  int // allocated row stride (>= dim)
	m       []octCell
	bigs    []*big.Rat // overflow pool for >64-bit rationals (almost always empty)
	closed  bool
	unsat   bool
	stack   []octSnapshot
	snapBuf []octCell // reusable flat snapshot arena (zero allocs across Push/Pop cycles)
}

// NewOctagon creates an empty Octagon DBM solver.
func NewOctagon() *Octagon {
	return &Octagon{
		nameMap: make(map[string]int, 8),
		closed:  true,
	}
}

// Var returns the integer ID for variable name, creating it if needed.
func (o *Octagon) Var(name string) int {
	if id, ok := o.nameMap[name]; ok {
		return id
	}
	id := len(o.names)
	o.names = append(o.names, name)
	o.nameMap[name] = id
	o.grow(2 * len(o.names))
	return id
}

// NumVars returns the number of registered variables.
func (o *Octagon) NumVars() int {
	return len(o.names)
}

func (o *Octagon) grow(newDim int) {
	if newDim <= o.dim {
		return
	}
	if newDim <= o.capDim {
		// Fast path: reuse existing backing matrix without reallocation.
		stride := o.capDim
		for r := 0; r < o.dim; r++ {
			rowOff := r * stride
			for c := o.dim; c < newDim; c++ {
				o.m[rowOff+c] = octInf
			}
		}
		for r := o.dim; r < newDim; r++ {
			rowOff := r * stride
			for c := 0; c < newDim; c++ {
				o.m[rowOff+c] = octInf
			}
			o.m[rowOff+r] = octZero
		}
		o.dim = newDim
		return
	}

	// Geometric capacity growth (min 8) to avoid O(N^3) reallocations when adding vars.
	newCap := o.capDim * 2
	if newCap < 8 {
		newCap = 8
	}
	for newCap < newDim {
		newCap *= 2
	}

	next := make([]octCell, newCap*newCap)
	for r := 0; r < newDim; r++ {
		dstRow := r * newCap
		if r < o.dim {
			srcRow := r * o.capDim
			copy(next[dstRow:dstRow+o.dim], o.m[srcRow:srcRow+o.dim])
			for c := o.dim; c < newDim; c++ {
				next[dstRow+c] = octInf
			}
		} else {
			for c := 0; c < newDim; c++ {
				next[dstRow+c] = octInf
			}
			next[dstRow+r] = octZero
		}
	}
	o.m = next
	o.capDim = newCap
	o.dim = newDim
}

// Push saves the current DBM state onto the incremental scope stack using the
// reusable flat snapshot arena (zero allocations on steady-state Push/Pop).
func (o *Octagon) Push() {
	off := len(o.snapBuf)
	n := o.dim
	need := n * n
	if need > 0 {
		if cap(o.snapBuf)-off < need {
			newCap := len(o.snapBuf) + need
			if newCap < cap(o.snapBuf)*2 {
				newCap = cap(o.snapBuf) * 2
			}
			grown := make([]octCell, off, newCap)
			copy(grown, o.snapBuf)
			o.snapBuf = grown
		}
		o.snapBuf = o.snapBuf[:off+need]
		stride := o.capDim
		if stride == n {
			copy(o.snapBuf[off:off+need], o.m[:need])
		} else {
			for r := 0; r < n; r++ {
				copy(o.snapBuf[off+r*n:off+(r+1)*n], o.m[r*stride:r*stride+n])
			}
		}
	}
	o.stack = append(o.stack, octSnapshot{
		dim:    n,
		closed: o.closed,
		unsat:  o.unsat,
		offset: off,
	})
}

// Pop restores the most recently pushed DBM state.
func (o *Octagon) Pop() {
	if len(o.stack) == 0 {
		return
	}
	snap := o.stack[len(o.stack)-1]
	o.stack = o.stack[:len(o.stack)-1]
	o.closed = snap.closed
	o.unsat = snap.unsat

	sn := snap.dim
	src := o.snapBuf[snap.offset : snap.offset+sn*sn]
	stride := o.capDim

	if o.dim == sn {
		if stride == sn {
			copy(o.m[:sn*sn], src)
		} else {
			for r := 0; r < sn; r++ {
				copy(o.m[r*stride:r*stride+sn], src[r*sn:(r+1)*sn])
			}
		}
		o.snapBuf = o.snapBuf[:snap.offset]
		return
	}

	// Variables added after Push remain registered, with their constraints reset to +Inf.
	for r := 0; r < o.dim; r++ {
		dstRow := r * stride
		if r < sn {
			copy(o.m[dstRow:dstRow+sn], src[r*sn:(r+1)*sn])
			for c := sn; c < o.dim; c++ {
				o.m[dstRow+c] = octInf
			}
		} else {
			for c := 0; c < o.dim; c++ {
				o.m[dstRow+c] = octInf
			}
			o.m[dstRow+r] = octZero
		}
	}
	o.snapBuf = o.snapBuf[:snap.offset]
}

func (o *Octagon) tightenEdge(p, q int, b octCell) {
	idx := p*o.capDim + q
	if o.cellLess(b, o.m[idx]) {
		o.m[idx] = b
		o.closed = false
	}
}

// AssertUpper asserts x <= c (or x < c if strict).
func (o *Octagon) AssertUpper(x int, c float64, strict bool) {
	if math.IsInf(c, 1) {
		return
	}
	o.AssertUpperRat(x, RatFloat(c), strict)
}

// AssertUpperRat asserts x <= c (or x < c if strict) using an exact rational.
func (o *Octagon) AssertUpperRat(x int, c Rat, strict bool) {
	// (+x) - (-x) = 2x <= 2c => M[2x+1, 2x] <= 2c
	o.tightenEdge(2*x+1, 2*x, o.cellFromRat(c.Mul(ratTwo), strict))
}

// AssertLower asserts x >= c (or x > c if strict).
func (o *Octagon) AssertLower(x int, c float64, strict bool) {
	if math.IsInf(c, -1) {
		return
	}
	o.AssertLowerRat(x, RatFloat(c), strict)
}

// AssertLowerRat asserts x >= c (or x > c if strict) using an exact rational.
func (o *Octagon) AssertLowerRat(x int, c Rat, strict bool) {
	// (-x) - (+x) = -2x <= -2c => M[2x, 2x+1] <= -2c
	o.tightenEdge(2*x, 2*x+1, o.cellFromRat(c.Mul(ratTwo).Neg(), strict))
}

// AssertDiff asserts x - y <= c (or x - y < c if strict).
func (o *Octagon) AssertDiff(x, y int, c float64, strict bool) {
	if math.IsInf(c, 1) {
		return
	}
	o.AssertDiffRat(x, y, RatFloat(c), strict)
}

// AssertDiffRat asserts x - y <= c (or x - y < c if strict) using an exact rational.
func (o *Octagon) AssertDiffRat(x, y int, c Rat, strict bool) {
	if x == y {
		b := o.cellFromRat(c, strict)
		if o.cellIsNeg(b) {
			o.unsat = true
		}
		return
	}
	b := o.cellFromRat(c, strict)
	// (+x) - (+y) <= c  and  (-y) - (-x) <= c
	o.tightenEdge(2*y, 2*x, b)
	o.tightenEdge(2*x+1, 2*y+1, b)
}

// AssertSum asserts x + y <= c (or x + y < c if strict).
func (o *Octagon) AssertSum(x, y int, c float64, strict bool) {
	if math.IsInf(c, 1) {
		return
	}
	o.AssertSumRat(x, y, RatFloat(c), strict)
}

// AssertSumRat asserts x + y <= c (or x + y < c if strict) using an exact rational.
func (o *Octagon) AssertSumRat(x, y int, c Rat, strict bool) {
	if x == y {
		o.AssertUpperRat(x, c.Mul(ratHalf), strict)
		return
	}
	b := o.cellFromRat(c, strict)
	// (+x) - (-y) <= c  and  (+y) - (-x) <= c
	o.tightenEdge(2*y+1, 2*x, b)
	o.tightenEdge(2*x+1, 2*y, b)
}

// AssertNegSum asserts -x - y <= c (i.e. x + y >= -c; strict if -x - y < c).
func (o *Octagon) AssertNegSum(x, y int, c float64, strict bool) {
	if math.IsInf(c, 1) {
		return
	}
	o.AssertNegSumRat(x, y, RatFloat(c), strict)
}

// AssertNegSumRat asserts -x - y <= c using an exact rational.
func (o *Octagon) AssertNegSumRat(x, y int, c Rat, strict bool) {
	if x == y {
		o.AssertLowerRat(x, c.Mul(ratHalf).Neg(), strict)
		return
	}
	b := o.cellFromRat(c, strict)
	// (-x) - (+y) <= c  and  (-y) - (+x) <= c
	o.tightenEdge(2*y, 2*x+1, b)
	o.tightenEdge(2*x, 2*y+1, b)
}

// AssertOctagon asserts s1*x1 + s2*x2 <= c (or < c if strict), where s1, s2 in {-1, +1}.
func (o *Octagon) AssertOctagon(s1, x1, s2, x2 int, c float64, strict bool) {
	if math.IsInf(c, 1) {
		return
	}
	o.AssertOctagonRat(s1, x1, s2, x2, RatFloat(c), strict)
}

// AssertOctagonRat asserts s1*x1 + s2*x2 <= c (or < c if strict) using an exact rational.
func (o *Octagon) AssertOctagonRat(s1, x1, s2, x2 int, c Rat, strict bool) {
	switch {
	case s1 > 0 && s2 < 0:
		o.AssertDiffRat(x1, x2, c, strict)
	case s1 < 0 && s2 > 0:
		o.AssertDiffRat(x2, x1, c, strict)
	case s1 > 0 && s2 > 0:
		o.AssertSumRat(x1, x2, c, strict)
	case s1 < 0 && s2 < 0:
		o.AssertNegSumRat(x1, x2, c, strict)
	}
}

// close runs strong closure (Floyd-Warshall + Miné strengthening) on the DBM.
func (o *Octagon) close() {
	if o.closed || o.unsat {
		return
	}
	n := o.dim
	stride := o.capDim
	m := o.m

	// Floyd-Warshall shortest paths.
	for k := 0; k < n; k++ {
		kRow := k * stride
		for i := 0; i < n; i++ {
			iRow := i * stride
			ik := m[iRow+k]
			if ik.den == 0 {
				continue
			}
			for j := 0; j < n; j++ {
				kj := m[kRow+j]
				if kj.den == 0 {
					continue
				}
				cand := o.cellAdd(ik, kj)
				if o.cellLess(cand, m[iRow+j]) {
					m[iRow+j] = cand
				}
			}
		}
	}

	// Check negative diagonal cycles before strengthening.
	for i := 0; i < n; i++ {
		if o.cellIsNeg(m[i*stride+i]) {
			o.unsat = true
			o.closed = true
			return
		}
	}

	// Strong closure tightening: M[i, j] = min(M[i, j], (M[i, i^1] + M[j^1, j]) / 2).
	for i := 0; i < n; i++ {
		iBar := i ^ 1
		iRow := i * stride
		mi := m[iRow+iBar]
		if mi.den == 0 {
			continue
		}
		for j := 0; j < n; j++ {
			jBar := j ^ 1
			mj := m[jBar*stride+j]
			if mj.den == 0 {
				continue
			}
			cand := o.cellHalf(o.cellAdd(mi, mj))
			if o.cellLess(cand, m[iRow+j]) {
				m[iRow+j] = cand
			}
		}
	}

	// Re-check diagonal after strengthening.
	for i := 0; i < n; i++ {
		if o.cellIsNeg(m[i*stride+i]) {
			o.unsat = true
			o.closed = true
			return
		}
	}
	o.closed = true
}

// Check decides whether the current octagonal constraints are satisfiable.
func (o *Octagon) Check() Status {
	o.close()
	if o.unsat {
		return Unsat
	}
	return Sat
}

// BoundsRat returns the tightest implied exact rational lower and upper bounds on x.
func (o *Octagon) BoundsRat(x int) (lo Rat, loStrict bool, hasLo bool, hi Rat, hiStrict bool, hasHi bool) {
	o.close()
	if o.unsat || x < 0 || x >= len(o.names) {
		return RatZero, false, false, RatZero, false, false
	}
	stride := o.capDim
	ub := o.m[(2*x+1)*stride+2*x]
	if ub.den != 0 {
		hi = o.cellToRat(ub).Mul(ratHalf)
		hiStrict = ub.strict
		hasHi = true
	}
	lb := o.m[(2*x)*stride+(2*x+1)]
	if lb.den != 0 {
		lo = o.cellToRat(lb).Mul(ratHalf).Neg()
		loStrict = lb.strict
		hasLo = true
	}
	return lo, loStrict, hasLo, hi, hiStrict, hasHi
}

// Bounds returns the tightest implied lower and upper bounds on variable x.
func (o *Octagon) Bounds(x int) (lo float64, loStrict bool, hasLo bool, hi float64, hiStrict bool, hasHi bool) {
	loR, loS, hLo, hiR, hiS, hHi := o.BoundsRat(x)
	return loR.Float64(), loS, hLo, hiR.Float64(), hiS, hHi
}

// ModelRat extracts an exact rational satisfying assignment for all variables if Sat.
// Returns (nil, false) if Unsat.
func (o *Octagon) ModelRat() (map[string]Rat, bool) {
	if o.Check() != Sat {
		return nil, false
	}
	// Work on an isolated copy so we don't mutate the caller's octagon.
	tmp := &Octagon{
		names:   o.names,
		nameMap: o.nameMap,
		dim:     o.dim,
		capDim:  o.capDim,
		m:       make([]octCell, len(o.m)),
		bigs:    append([]*big.Rat(nil), o.bigs...),
		closed:  o.closed,
		unsat:   o.unsat,
	}
	copy(tmp.m, o.m)

	res := make(map[string]Rat, len(o.names))
	for i, name := range o.names {
		lo, loStrict, hasLo, hi, hiStrict, hasHi := tmp.BoundsRat(i)
		val := pickConcreteRat(lo, loStrict, hasLo, hi, hiStrict, hasHi)
		res[name] = val
		tmp.AssertUpperRat(i, val, false)
		tmp.AssertLowerRat(i, val, false)
		tmp.close()
		if tmp.unsat {
			return nil, false
		}
	}
	return res, true
}

// Model extracts a concrete float64 satisfying assignment for all variables if Sat.
// Returns (nil, false) if Unsat.
func (o *Octagon) Model() (map[string]float64, bool) {
	rm, ok := o.ModelRat()
	if !ok {
		return nil, false
	}
	res := make(map[string]float64, len(rm))
	for k, v := range rm {
		res[k] = v.Float64()
	}
	return res, true
}

func ratFloor(r Rat) Rat {
	r = r.normalized()
	if r.big == nil {
		if r.den == 1 {
			return r
		}
		q := r.num / r.den
		if r.num%r.den < 0 {
			q--
		}
		return RatInt(q)
	}
	br := r.toBig()
	q, rem := new(big.Int), new(big.Int)
	q.QuoRem(br.Num(), br.Denom(), rem)
	if rem.Sign() < 0 {
		q.Sub(q, big.NewInt(1))
	}
	return ratFromBig(new(big.Rat).SetInt(q))
}

func ratCeil(r Rat) Rat {
	r = r.normalized()
	if r.big == nil {
		if r.den == 1 {
			return r
		}
		q := r.num / r.den
		if r.num%r.den > 0 {
			q++
		}
		return RatInt(q)
	}
	br := r.toBig()
	q, rem := new(big.Int), new(big.Int)
	q.QuoRem(br.Num(), br.Denom(), rem)
	if rem.Sign() > 0 {
		q.Add(q, big.NewInt(1))
	}
	return ratFromBig(new(big.Rat).SetInt(q))
}

// pickConcreteRat selects a clean, deterministic exact rational inside the interval.
func pickConcreteRat(lo Rat, loStrict, hasLo bool, hi Rat, hiStrict, hasHi bool) Rat {
	switch {
	case !hasLo && !hasHi:
		return RatZero
	case hasLo && !hasHi:
		if lo.Sign() < 0 || (lo.IsZero() && !loStrict) {
			return RatZero
		}
		if loStrict {
			return ratFloor(lo).Add(RatOne)
		}
		return lo
	case !hasLo && hasHi:
		if hi.Sign() > 0 || (hi.IsZero() && !hiStrict) {
			return RatZero
		}
		if hiStrict {
			return ratCeil(hi).Sub(RatOne)
		}
		return hi
	default:
		if !loStrict && !hiStrict {
			if lo.Sign() <= 0 && hi.Sign() >= 0 {
				return RatZero
			}
			c := ratCeil(lo)
			if c.Cmp(hi) <= 0 {
				return c
			}
			return lo.Add(hi).Mul(ratHalf)
		}
		if !loStrict && hiStrict {
			if lo.Sign() <= 0 && hi.Sign() > 0 {
				return RatZero
			}
			return lo
		}
		if loStrict && !hiStrict {
			if lo.Sign() < 0 && hi.Sign() >= 0 {
				return RatZero
			}
			return hi
		}
		// Both strict: lo < val < hi.
		if lo.Sign() < 0 && hi.Sign() > 0 {
			return RatZero
		}
		return lo.Add(hi).Mul(ratHalf)
	}
}
