package smt

import (
	"math"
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

// octBound represents an upper bound <= val (or < val if strict) or +Inf.
type octBound struct {
	val    float64
	strict bool
	inf    bool
}

var octInf = octBound{inf: true}

func makeOctBound(v float64, strict bool) octBound {
	if math.IsInf(v, 1) {
		return octInf
	}
	return octBound{val: v, strict: strict, inf: false}
}

func (a octBound) add(b octBound) octBound {
	if a.inf || b.inf {
		return octInf
	}
	return octBound{
		val:    a.val + b.val,
		strict: a.strict || b.strict,
	}
}

func (a octBound) half() octBound {
	if a.inf {
		return octInf
	}
	return octBound{val: a.val * 0.5, strict: a.strict}
}

func (a octBound) less(b octBound) bool {
	if a.inf {
		return false
	}
	if b.inf {
		return true
	}
	if a.val != b.val {
		return a.val < b.val
	}
	return a.strict && !b.strict
}

func (a octBound) min(b octBound) octBound {
	if b.less(a) {
		return b
	}
	return a
}

func (a octBound) isNeg() bool {
	if a.inf {
		return false
	}
	return a.val < 0 || (a.val == 0 && a.strict)
}

type octSnapshot struct {
	dim    int
	closed bool
	unsat  bool
	m      []octBound
}

// Octagon is a Difference-Bound Matrix (DBM) solver over octagonal constraints
// of the form ±x ± y <= c, ±x ± y < c, ±x <= c, and ±x < c (Miné 2006).
//
// Variables 0..n-1 are encoded as 2n signed forms:
//   - 2*i     represents +x_i
//   - 2*i + 1 represents -x_i
//
// Matrix entry M[p*dim + q] = c represents (v_q - v_p <= c) or (< c if strict).
type Octagon struct {
	names   []string
	nameMap map[string]int
	dim     int // 2 * len(names)
	m       []octBound
	closed  bool
	unsat   bool
	stack   []octSnapshot
}

// NewOctagon creates an empty Octagon DBM solver.
func NewOctagon() *Octagon {
	return &Octagon{
		nameMap: make(map[string]int),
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
	next := make([]octBound, newDim*newDim)
	for i := range next {
		next[i] = octInf
	}
	for i := 0; i < newDim; i++ {
		next[i*newDim+i] = octBound{val: 0}
	}
	for r := 0; r < o.dim; r++ {
		copy(next[r*newDim:r*newDim+o.dim], o.m[r*o.dim:r*o.dim+o.dim])
	}
	o.m = next
	o.dim = newDim
}

// Push saves the current DBM state onto the incremental scope stack.
func (o *Octagon) Push() {
	cp := make([]octBound, len(o.m))
	copy(cp, o.m)
	o.stack = append(o.stack, octSnapshot{
		dim:    o.dim,
		closed: o.closed,
		unsat:  o.unsat,
		m:      cp,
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
	if o.dim == snap.dim {
		copy(o.m, snap.m)
		return
	}
	// Variables added after Push remain registered, but their constraints reset to +Inf.
	for i := range o.m {
		o.m[i] = octInf
	}
	for i := 0; i < o.dim; i++ {
		o.m[i*o.dim+i] = octBound{val: 0}
	}
	for r := 0; r < snap.dim; r++ {
		copy(o.m[r*o.dim:r*o.dim+snap.dim], snap.m[r*snap.dim:r*snap.dim+snap.dim])
	}
}

func (o *Octagon) tightenEdge(p, q int, b octBound) {
	idx := p*o.dim + q
	if b.less(o.m[idx]) {
		o.m[idx] = b
		o.closed = false
	}
}

// AssertUpper asserts x <= c (or x < c if strict).
func (o *Octagon) AssertUpper(x int, c float64, strict bool) {
	// (+x) - (-x) = 2x <= 2c => M[2x+1, 2x] <= 2c
	o.tightenEdge(2*x+1, 2*x, makeOctBound(2*c, strict))
}

// AssertLower asserts x >= c (or x > c if strict).
func (o *Octagon) AssertLower(x int, c float64, strict bool) {
	// (-x) - (+x) = -2x <= -2c => M[2x, 2x+1] <= -2c
	o.tightenEdge(2*x, 2*x+1, makeOctBound(-2*c, strict))
}

// AssertDiff asserts x - y <= c (or x - y < c if strict).
func (o *Octagon) AssertDiff(x, y int, c float64, strict bool) {
	if x == y {
		b := makeOctBound(c, strict)
		if b.isNeg() {
			o.unsat = true
		}
		return
	}
	b := makeOctBound(c, strict)
	// (+x) - (+y) <= c  and  (-y) - (-x) <= c
	o.tightenEdge(2*y, 2*x, b)
	o.tightenEdge(2*x+1, 2*y+1, b)
}

// AssertSum asserts x + y <= c (or x + y < c if strict).
func (o *Octagon) AssertSum(x, y int, c float64, strict bool) {
	if x == y {
		o.AssertUpper(x, c*0.5, strict)
		return
	}
	b := makeOctBound(c, strict)
	// (+x) - (-y) <= c  and  (+y) - (-x) <= c
	o.tightenEdge(2*y+1, 2*x, b)
	o.tightenEdge(2*x+1, 2*y, b)
}

// AssertNegSum asserts -x - y <= c (i.e. x + y >= -c; strict if -x - y < c).
func (o *Octagon) AssertNegSum(x, y int, c float64, strict bool) {
	if x == y {
		o.AssertLower(x, -c*0.5, strict)
		return
	}
	b := makeOctBound(c, strict)
	// (-x) - (+y) <= c  and  (-y) - (+x) <= c
	o.tightenEdge(2*y, 2*x+1, b)
	o.tightenEdge(2*x, 2*y+1, b)
}

// AssertOctagon asserts s1*x1 + s2*x2 <= c (or < c if strict), where s1, s2 in {-1, +1}.
func (o *Octagon) AssertOctagon(s1, x1, s2, x2 int, c float64, strict bool) {
	switch {
	case s1 > 0 && s2 < 0:
		o.AssertDiff(x1, x2, c, strict)
	case s1 < 0 && s2 > 0:
		o.AssertDiff(x2, x1, c, strict)
	case s1 > 0 && s2 > 0:
		o.AssertSum(x1, x2, c, strict)
	case s1 < 0 && s2 < 0:
		o.AssertNegSum(x1, x2, c, strict)
	}
}

// close runs strong closure (Floyd-Warshall + Miné strengthening) on the DBM.
func (o *Octagon) close() {
	if o.closed || o.unsat {
		return
	}
	n := o.dim
	m := o.m

	// Floyd-Warshall shortest paths.
	for k := 0; k < n; k++ {
		kRow := k * n
		for i := 0; i < n; i++ {
			ik := m[i*n+k]
			if ik.inf {
				continue
			}
			iRow := i * n
			for j := 0; j < n; j++ {
				kj := m[kRow+j]
				if kj.inf {
					continue
				}
				cand := ik.add(kj)
				if cand.less(m[iRow+j]) {
					m[iRow+j] = cand
				}
			}
		}
	}

	// Check negative diagonal cycles before strengthening.
	for i := 0; i < n; i++ {
		if m[i*n+i].isNeg() {
			o.unsat = true
			o.closed = true
			return
		}
	}

	// Strong closure tightening: M[i, j] = min(M[i, j], (M[i, i^1] + M[j^1, j]) / 2).
	for i := 0; i < n; i++ {
		iBar := i ^ 1
		mi := m[i*n+iBar]
		if mi.inf {
			continue
		}
		iRow := i * n
		for j := 0; j < n; j++ {
			jBar := j ^ 1
			mj := m[jBar*n+j]
			if mj.inf {
				continue
			}
			cand := mi.add(mj).half()
			if cand.less(m[iRow+j]) {
				m[iRow+j] = cand
			}
		}
	}

	// Re-check diagonal after strengthening.
	for i := 0; i < n; i++ {
		if m[i*n+i].isNeg() {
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

// Bounds returns the tightest implied lower and upper bounds on variable x.
func (o *Octagon) Bounds(x int) (lo float64, loStrict bool, hasLo bool, hi float64, hiStrict bool, hasHi bool) {
	o.close()
	if o.unsat || x < 0 || x >= len(o.names) {
		return 0, false, false, 0, false, false
	}
	ub := o.m[(2*x+1)*o.dim+2*x]
	if !ub.inf {
		hi = ub.val * 0.5
		hiStrict = ub.strict
		hasHi = true
	}
	lb := o.m[(2*x)*o.dim+(2*x+1)]
	if !lb.inf {
		lo = -lb.val * 0.5
		loStrict = lb.strict
		hasLo = true
	}
	return lo, loStrict, hasLo, hi, hiStrict, hasHi
}

// Model extracts a concrete satisfying assignment for all variables if Sat.
// Returns (nil, false) if Unsat.
func (o *Octagon) Model() (map[string]float64, bool) {
	if o.Check() != Sat {
		return nil, false
	}
	// Work on an isolated copy so we don't mutate the caller's octagon.
	tmp := &Octagon{
		names:   o.names,
		nameMap: o.nameMap,
		dim:     o.dim,
		m:       make([]octBound, len(o.m)),
		closed:  o.closed,
		unsat:   o.unsat,
	}
	copy(tmp.m, o.m)

	res := make(map[string]float64, len(o.names))
	for i, name := range o.names {
		lo, loStrict, hasLo, hi, hiStrict, hasHi := tmp.Bounds(i)
		val := pickConcrete(lo, loStrict, hasLo, hi, hiStrict, hasHi)
		res[name] = val
		tmp.AssertUpper(i, val, false)
		tmp.AssertLower(i, val, false)
		tmp.close()
		if tmp.unsat {
			return nil, false
		}
	}
	return res, true
}

// pickConcrete selects a clean, deterministic value inside the interval.
func pickConcrete(lo float64, loStrict, hasLo bool, hi float64, hiStrict, hasHi bool) float64 {
	switch {
	case !hasLo && !hasHi:
		return 0
	case hasLo && !hasHi:
		if lo < 0 || (lo == 0 && !loStrict) {
			return 0
		}
		if loStrict {
			return math.Floor(lo) + 1
		}
		return lo
	case !hasLo && hasHi:
		if hi > 0 || (hi == 0 && !hiStrict) {
			return 0
		}
		if hiStrict {
			return math.Ceil(hi) - 1
		}
		return hi
	default:
		// Both lo and hi exist.
		if !loStrict && !hiStrict {
			if lo <= 0 && 0 <= hi {
				return 0
			}
			// Prefer an integer if one lies in [lo, hi].
			c := math.Ceil(lo)
			if c <= hi {
				return c
			}
			return 0.5 * (lo + hi)
		}
		if !loStrict && hiStrict {
			if lo <= 0 && 0 < hi {
				return 0
			}
			return lo
		}
		if loStrict && !hiStrict {
			if lo < 0 && 0 <= hi {
				return 0
			}
			return hi
		}
		// Both strict: lo < val < hi.
		if lo < 0 && 0 < hi {
			return 0
		}
		return 0.5 * (lo + hi)
	}
}
