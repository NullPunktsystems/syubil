package smt

import "sort"

type boundTrailEntry struct {
	v            int
	hasLower     bool
	lower        DeltaRat
	hasUpper     bool
	upper        DeltaRat
}

type simplexScope struct {
	trailLen int
	unsat    bool
}

// Simplex implements Dutertre & de Moura's Dual-Simplex algorithm over exact
// rationals with infinitesimal δ for strict inequalities, Bland's rule for
// guaranteed termination, incremental Push/Pop scopes, and concrete model extraction.
type Simplex struct {
	names   []string
	nameMap map[string]int
	numOrig int

	// Per-variable state (indexed by variable ID 0..totalVars-1).
	hasLower []bool
	lower    []DeltaRat
	hasUpper []bool
	upper    []DeltaRat
	val      []DeltaRat
	basic    []bool

	// Sparse tableau: for each basic variable i, rows[i] maps non-basic j -> a_{ij}
	// representing the invariant x_i = sum_j a_{ij} * x_j.
	rows []map[int]Rat

	// Reverse column index: cols[j] holds the set of basic variables i where rows[i][j] != 0.
	cols []map[int]struct{}

	unsat bool
	trail []boundTrailEntry
	stack []simplexScope
}

// NewSimplex creates an empty Dual-Simplex solver.
func NewSimplex() *Simplex {
	return &Simplex{
		nameMap: make(map[string]int),
	}
}

// Var returns the ID of an original variable, creating it if not yet registered.
func (s *Simplex) Var(name string) int {
	if id, ok := s.nameMap[name]; ok {
		return id
	}
	id := s.allocVar(false)
	s.nameMap[name] = id
	// Keep names slice aligned with original var IDs via sparse/direct growth.
	for len(s.names) <= id {
		s.names = append(s.names, "")
	}
	s.names[id] = name
	s.numOrig++
	return id
}

func (s *Simplex) allocVar(isBasic bool) int {
	id := len(s.val)
	s.hasLower = append(s.hasLower, false)
	s.lower = append(s.lower, DeltaZero)
	s.hasUpper = append(s.hasUpper, false)
	s.upper = append(s.upper, DeltaZero)
	s.val = append(s.val, DeltaZero)
	s.basic = append(s.basic, isBasic)
	if isBasic {
		s.rows = append(s.rows, make(map[int]Rat))
	} else {
		s.rows = append(s.rows, nil)
	}
	s.cols = append(s.cols, make(map[int]struct{}))
	return id
}

// Push saves the current bound state for incremental backtracking.
func (s *Simplex) Push() {
	s.stack = append(s.stack, simplexScope{
		trailLen: len(s.trail),
		unsat:    s.unsat,
	})
}

// Pop restores bounds to the matching Push point while preserving the valid basis.
func (s *Simplex) Pop() {
	if len(s.stack) == 0 {
		return
	}
	sc := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	s.unsat = sc.unsat
	for len(s.trail) > sc.trailLen {
		e := s.trail[len(s.trail)-1]
		s.trail = s.trail[:len(s.trail)-1]
		s.hasLower[e.v] = e.hasLower
		s.lower[e.v] = e.lower
		s.hasUpper[e.v] = e.hasUpper
		s.upper[e.v] = e.upper
	}
}

func (s *Simplex) recordBound(v int) {
	if len(s.stack) == 0 {
		return
	}
	s.trail = append(s.trail, boundTrailEntry{
		v:        v,
		hasLower: s.hasLower[v],
		lower:    s.lower[v],
		hasUpper: s.hasUpper[v],
		upper:    s.upper[v],
	})
}

// updateNonBasic updates non-basic variable j to newVal and propagates the
// delta to all basic variables depending on j, preserving tableau equations.
func (s *Simplex) updateNonBasic(j int, newVal DeltaRat) {
	diff := newVal.Sub(s.val[j])
	if diff.Real.IsZero() && diff.Delta.IsZero() {
		return
	}
	s.val[j] = newVal
	for i := range s.cols[j] {
		aij := s.rows[i][j]
		s.val[i] = s.val[i].Add(diff.MulRat(aij))
	}
}

// assertVarUpper tightens v <= bound (exact DeltaRat).
func (s *Simplex) assertVarUpper(v int, bound DeltaRat) {
	if s.hasUpper[v] && bound.Cmp(s.upper[v]) >= 0 {
		return
	}
	s.recordBound(v)
	s.hasUpper[v] = true
	s.upper[v] = bound
	if s.hasLower[v] && s.lower[v].Cmp(s.upper[v]) > 0 {
		s.unsat = true
		return
	}
	if !s.basic[v] && s.val[v].Cmp(bound) > 0 {
		s.updateNonBasic(v, bound)
	}
}

// assertVarLower tightens v >= bound (exact DeltaRat).
func (s *Simplex) assertVarLower(v int, bound DeltaRat) {
	if s.hasLower[v] && bound.Cmp(s.lower[v]) <= 0 {
		return
	}
	s.recordBound(v)
	s.hasLower[v] = true
	s.lower[v] = bound
	if s.hasUpper[v] && s.lower[v].Cmp(s.upper[v]) > 0 {
		s.unsat = true
		return
	}
	if !s.basic[v] && s.val[v].Cmp(bound) < 0 {
		s.updateNonBasic(v, bound)
	}
}

// Term represents coeff * var.
type Term struct {
	Var   int
	Coeff Rat
}

// AssertLE asserts sum(terms) <= rhs (or < rhs if strict).
func (s *Simplex) AssertLE(terms []Term, rhs Rat, strict bool) {
	// Combine duplicate variable terms and drop zeros.
	combined := make(map[int]Rat, len(terms))
	for _, t := range terms {
		if t.Coeff.IsZero() {
			continue
		}
		if cur, ok := combined[t.Var]; ok {
			sum := cur.Add(t.Coeff)
			if sum.IsZero() {
				delete(combined, t.Var)
			} else {
				combined[t.Var] = sum
			}
		} else {
			combined[t.Var] = t.Coeff
		}
	}

	// Constant constraint 0 <= rhs (or 0 < rhs).
	if len(combined) == 0 {
		cmp := rhs.Sign()
		if cmp < 0 || (cmp == 0 && strict) {
			s.unsat = true
		}
		return
	}

	// Single-variable constraint c*x <= rhs: directly tighten bound on x.
	if len(combined) == 1 {
		for v, c := range combined {
			b := rhs.Div(c)
			if c.Sign() > 0 {
				ub := DeltaFromRat(b)
				if strict {
					ub.Delta = RatNeg1
				}
				s.assertVarUpper(v, ub)
			} else {
				lb := DeltaFromRat(b)
				if strict {
					lb.Delta = RatOne
				}
				s.assertVarLower(v, lb)
			}
			return
		}
	}

	// Multi-variable constraint: introduce a new basic slack variable
	// slack = sum_v c_v * x_v, expressed in terms of current non-basic variables.
	slack := s.allocVar(true)
	row := s.rows[slack]
	for v, c := range combined {
		if !s.basic[v] {
			addRowCoeff(row, v, c)
		} else {
			for nb, a := range s.rows[v] {
				addRowCoeff(row, nb, c.Mul(a))
			}
		}
	}
	// Register column indices and compute initial val[slack].
	val := DeltaZero
	for nb, coeff := range row {
		s.cols[nb][slack] = struct{}{}
		val = val.Add(s.val[nb].MulRat(coeff))
	}
	s.val[slack] = val

	ub := DeltaFromRat(rhs)
	if strict {
		ub.Delta = RatNeg1
	}
	s.assertVarUpper(slack, ub)
}

// AssertGE asserts sum(terms) >= rhs (or > rhs if strict).
func (s *Simplex) AssertGE(terms []Term, rhs Rat, strict bool) {
	neg := make([]Term, len(terms))
	for i, t := range terms {
		neg[i] = Term{Var: t.Var, Coeff: t.Coeff.Neg()}
	}
	s.AssertLE(neg, rhs.Neg(), strict)
}

// AssertEQ asserts sum(terms) == rhs.
func (s *Simplex) AssertEQ(terms []Term, rhs Rat) {
	s.AssertLE(terms, rhs, false)
	s.AssertGE(terms, rhs, false)
}

func addRowCoeff(row map[int]Rat, col int, delta Rat) {
	if delta.IsZero() {
		return
	}
	if cur, ok := row[col]; ok {
		sum := cur.Add(delta)
		if sum.IsZero() {
			delete(row, col)
		} else {
			row[col] = sum
		}
	} else {
		row[col] = delta
	}
}

// Check runs Dual-Simplex with Bland's rule to decide Sat or Unsat.
func (s *Simplex) Check() Status {
	if s.unsat {
		return Unsat
	}
	const maxPivots = 100000
	n := len(s.val)

	for iter := 0; iter < maxPivots; iter++ {
		// Bland's rule: pick smallest basic variable i violating its bounds.
		leaving := -1
		needIncrease := false
		var target DeltaRat
		for i := 0; i < n; i++ {
			if !s.basic[i] {
				continue
			}
			if s.hasLower[i] && s.val[i].Cmp(s.lower[i]) < 0 {
				leaving = i
				needIncrease = true
				target = s.lower[i]
				break
			}
			if s.hasUpper[i] && s.val[i].Cmp(s.upper[i]) > 0 {
				leaving = i
				needIncrease = false
				target = s.upper[i]
				break
			}
		}
		if leaving == -1 {
			return Sat
		}

		// Bland's rule: pick smallest non-basic j in row[leaving] that can move leaving toward target.
		entering := -1
		row := s.rows[leaving]
		for j, aij := range row {
			if entering != -1 && j > entering {
				continue
			}
			sgn := aij.Sign()
			if sgn == 0 {
				continue
			}
			eligible := false
			if needIncrease {
				if sgn > 0 && (!s.hasUpper[j] || s.val[j].Cmp(s.upper[j]) < 0) {
					eligible = true
				} else if sgn < 0 && (!s.hasLower[j] || s.val[j].Cmp(s.lower[j]) > 0) {
					eligible = true
				}
			} else {
				if sgn < 0 && (!s.hasUpper[j] || s.val[j].Cmp(s.upper[j]) < 0) {
					eligible = true
				} else if sgn > 0 && (!s.hasLower[j] || s.val[j].Cmp(s.lower[j]) > 0) {
					eligible = true
				}
			}
			if eligible {
				entering = j
			}
		}
		if entering == -1 {
			return Unsat
		}
		s.pivotAndUpdate(leaving, entering, target)
	}
	return Unknown
}

// pivotAndUpdate swaps basic variable i with non-basic variable j and sets val[i] = target.
func (s *Simplex) pivotAndUpdate(i, j int, target DeltaRat) {
	aij := s.rows[i][j]
	theta := target.Sub(s.val[i]).MulRat(RatOne.Div(aij))

	s.val[i] = target
	s.val[j] = s.val[j].Add(theta)
	for k := range s.cols[j] {
		if k == i {
			continue
		}
		akj := s.rows[k][j]
		s.val[k] = s.val[k].Add(theta.MulRat(akj))
	}

	// Remove i from column indices of all non-basics in row[i].
	oldRowI := s.rows[i]
	for col := range oldRowI {
		delete(s.cols[col], i)
	}

	// Build new row for j: x_j = (1/aij)*x_i + sum_{l != j} (-a_il/aij)*x_l.
	invAij := RatOne.Div(aij)
	newRowJ := make(map[int]Rat, len(oldRowI))
	newRowJ[i] = invAij
	s.cols[i][j] = struct{}{}
	for l, ail := range oldRowI {
		if l == j {
			continue
		}
		c := ail.Neg().Mul(invAij)
		if !c.IsZero() {
			newRowJ[l] = c
			s.cols[l][j] = struct{}{}
		}
	}

	s.rows[i] = nil
	s.rows[j] = newRowJ
	s.basic[i] = false
	s.basic[j] = true

	// Substitute x_j into every other basic row k that referenced j.
	// Snapshot k list first since we mutate s.cols[j].
	others := make([]int, 0, len(s.cols[j]))
	for k := range s.cols[j] {
		others = append(others, k)
	}
	for _, k := range others {
		rowK := s.rows[k]
		akj := rowK[j]
		delete(rowK, j)
		delete(s.cols[j], k)
		for col, cj := range newRowJ {
			delta := akj.Mul(cj)
			_, existed := rowK[col]
			addRowCoeff(rowK, col, delta)
			_, existsNow := rowK[col]
			if !existed && existsNow {
				s.cols[col][k] = struct{}{}
			} else if existed && !existsNow {
				delete(s.cols[col], k)
			}
		}
	}
}

// ModelRat extracts an exact rational satisfying assignment for all original
// variables if the system is Sat. Returns (nil, false) otherwise.
func (s *Simplex) ModelRat() (map[string]Rat, bool) {
	if s.Check() != Sat {
		return nil, false
	}

	// Choose a concrete delta0 > 0 small enough that all strict and non-strict
	// bounds are simultaneously preserved when substituting δ = delta0.
	delta0 := RatOne
	hasMaxDelta := false
	var maxDelta Rat

	for v := 0; v < len(s.val); v++ {
		val := s.val[v]
		if s.hasLower[v] {
			lb := s.lower[v]
			// Need val.Real + val.Delta*d0 >= lb.Real + lb.Delta*d0
			// i.e. (lb.Delta - val.Delta)*d0 <= val.Real - lb.Real
			if val.Real.Cmp(lb.Real) > 0 && val.Delta.Cmp(lb.Delta) < 0 {
				cand := val.Real.Sub(lb.Real).Div(lb.Delta.Sub(val.Delta))
				if !hasMaxDelta || cand.Cmp(maxDelta) < 0 {
					maxDelta = cand
					hasMaxDelta = true
				}
			}
		}
		if s.hasUpper[v] {
			ub := s.upper[v]
			// Need val.Real + val.Delta*d0 <= ub.Real + ub.Delta*d0
			// i.e. (val.Delta - ub.Delta)*d0 <= ub.Real - val.Real
			if val.Real.Cmp(ub.Real) < 0 && val.Delta.Cmp(ub.Delta) > 0 {
				cand := ub.Real.Sub(val.Real).Div(val.Delta.Sub(ub.Delta))
				if !hasMaxDelta || cand.Cmp(maxDelta) < 0 {
					maxDelta = cand
					hasMaxDelta = true
				}
			}
		}
	}
	if hasMaxDelta {
		// Pick delta0 = maxDelta / 2 so strict inequalities remain strictly satisfied.
		delta0 = maxDelta.Mul(RatFrac(1, 2))
	}

	res := make(map[string]Rat, s.numOrig)
	for name, id := range s.nameMap {
		res[name] = s.val[id].Eval(delta0)
	}
	return res, true
}

// Model extracts a concrete float64 satisfying assignment for all original
// variables if Sat.
func (s *Simplex) Model() (map[string]float64, bool) {
	rm, ok := s.ModelRat()
	if !ok {
		return nil, false
	}
	out := make(map[string]float64, len(rm))
	for k, r := range rm {
		out[k] = r.Float64()
	}
	return out, true
}

// SortedVarNames returns the registered original variable names in sorted order.
func (s *Simplex) SortedVarNames() []string {
	out := make([]string, 0, len(s.nameMap))
	for name := range s.nameMap {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
