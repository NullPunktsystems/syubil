package domain

import (
	"fmt"
	"math"
)

// IntInterval conservatively over-approximates a set of signed 64-bit integers.
// Arithmetic operations detect signed int64 overflow and safely widen to
// IntTop() rather than silently wrapping unsoundly.
type IntInterval struct {
	Min      int64
	Max      int64
	Empty    bool
	ExclZero bool
}

// IntTop represents all signed 64-bit integers.
func IntTop() IntInterval {
	return IntInterval{Min: math.MinInt64, Max: math.MaxInt64}
}

// IntNonNeg represents all non-negative integers [0, MaxInt64].
func IntNonNeg() IntInterval {
	return IntInterval{Min: 0, Max: math.MaxInt64}
}

// IntBottom represents the empty integer set.
func IntBottom() IntInterval {
	return IntInterval{Empty: true}
}

// IntConst returns the singleton interval [v, v].
func IntConst(v int64) IntInterval {
	return IntInterval{Min: v, Max: v}
}

// IntRange returns [lo, hi], or IntBottom if lo > hi.
func IntRange(lo, hi int64) IntInterval {
	if lo > hi {
		return IntBottom()
	}
	return IntInterval{Min: lo, Max: hi}
}

// IsBottom reports whether the interval is empty.
func (i IntInterval) IsBottom() bool {
	return i.Empty || i.Min > i.Max
}

// ExcludesZero reports whether 0 is not in i.
func (i IntInterval) ExcludesZero() bool {
	if i.IsBottom() || i.ExclZero {
		return true
	}
	return i.Max < 0 || i.Min > 0
}

// Contains reports whether v is inside i.
func (i IntInterval) Contains(v int64) bool {
	if v == 0 && i.ExclZero {
		return false
	}
	return !i.IsBottom() && v >= i.Min && v <= i.Max
}

// Join returns the sound union of a and b.
func (a IntInterval) Join(b IntInterval) IntInterval {
	if a.IsBottom() {
		return b
	}
	if b.IsBottom() {
		return a
	}
	lo := a.Min
	if b.Min < lo {
		lo = b.Min
	}
	hi := a.Max
	if b.Max > hi {
		hi = b.Max
	}
	return IntInterval{Min: lo, Max: hi, ExclZero: a.ExcludesZero() && b.ExcludesZero()}
}

// Meet returns the sound intersection of a and b.
func (a IntInterval) Meet(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	lo := a.Min
	if b.Min > lo {
		lo = b.Min
	}
	hi := a.Max
	if b.Max < hi {
		hi = b.Max
	}
	if lo > hi {
		return IntBottom()
	}
	excl := a.ExclZero || b.ExclZero
	if excl && lo == 0 && hi == 0 {
		return IntBottom()
	}
	return IntInterval{Min: lo, Max: hi, ExclZero: excl}
}

// Widen accelerates fixed-point convergence across loops.
func (a IntInterval) Widen(b IntInterval) IntInterval {
	if a.IsBottom() {
		return b
	}
	if b.IsBottom() {
		return a
	}
	lo := a.Min
	widenedLo := false
	if b.Min < a.Min {
		lo = math.MinInt64
		widenedLo = true
	}
	hi := a.Max
	widenedHi := false
	if b.Max > a.Max {
		hi = math.MaxInt64
		widenedHi = true
	}
	exclZero := a.ExcludesZero() && b.ExcludesZero()
	if (widenedLo && hi >= 0) || (widenedHi && lo <= 0) {
		exclZero = false
	}
	return IntInterval{Min: lo, Max: hi, ExclZero: exclZero}
}

func safeAdd64(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}

func safeSub64(a, b int64) (int64, bool) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, false
	}
	return a - b, true
}

func safeMul64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if a == math.MinInt64 && b == -1 || b == math.MinInt64 && a == -1 {
		return 0, false
	}
	res := a * b
	if res/b != a {
		return 0, false
	}
	return res, true
}

// Neg computes overflow-safe -i.
func (i IntInterval) Neg() IntInterval {
	if i.IsBottom() {
		return i
	}
	if i.Min == math.MinInt64 {
		return IntTop()
	}
	return IntInterval{Min: -i.Max, Max: -i.Min, ExclZero: i.ExclZero}
}

// Add computes overflow-safe a + b.
func (a IntInterval) Add(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	lo, ok1 := safeAdd64(a.Min, b.Min)
	hi, ok2 := safeAdd64(a.Max, b.Max)
	if !ok1 || !ok2 {
		return IntTop()
	}
	return IntInterval{Min: lo, Max: hi}
}

// Sub computes overflow-safe a - b.
func (a IntInterval) Sub(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	lo, ok1 := safeSub64(a.Min, b.Max)
	hi, ok2 := safeSub64(a.Max, b.Min)
	if !ok1 || !ok2 {
		return IntTop()
	}
	return IntInterval{Min: lo, Max: hi}
}

// Mul computes overflow-safe a * b.
func (a IntInterval) Mul(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	p1, ok1 := safeMul64(a.Min, b.Min)
	p2, ok2 := safeMul64(a.Min, b.Max)
	p3, ok3 := safeMul64(a.Max, b.Min)
	p4, ok4 := safeMul64(a.Max, b.Max)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return IntTop()
	}
	lo := min(min(p1, p2), min(p3, p4))
	hi := max(max(p1, p2), max(p3, p4))
	return IntInterval{Min: lo, Max: hi, ExclZero: a.ExcludesZero() && b.ExcludesZero()}
}

// Div computes overflow-safe truncated integer division a / b.
func (a IntInterval) Div(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	if !b.ExcludesZero() {
		return IntTop()
	}
	if a.Min == math.MinInt64 && b.Contains(-1) {
		return IntTop()
	}
	q1 := a.Min / b.Min
	q2 := a.Min / b.Max
	q3 := a.Max / b.Min
	q4 := a.Max / b.Max
	return IntInterval{
		Min: min(min(q1, q2), min(q3, q4)),
		Max: max(max(q1, q2), max(q3, q4)),
	}
}

// Mod computes conservative Go integer remainder a % b.
func (a IntInterval) Mod(b IntInterval) IntInterval {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom()
	}
	if !b.ExcludesZero() {
		return IntTop()
	}
	maxAbsB := int64(0)
	if b.Min == math.MinInt64 {
		return IntTop()
	}
	absMin := b.Min
	if absMin < 0 {
		absMin = -absMin
	}
	absMax := b.Max
	if absMax < 0 {
		absMax = -absMax
	}
	maxAbsB = max(absMin, absMax) - 1
	lo := -maxAbsB
	hi := maxAbsB
	if a.Min >= 0 {
		lo = 0
	}
	if a.Max <= 0 {
		hi = 0
	}
	return IntInterval{Min: lo, Max: hi}
}

// RefineIntLT refines (a, b) under a < b.
func RefineIntLT(a, b IntInterval) (IntInterval, IntInterval) {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom(), IntBottom()
	}
	if b.Max == math.MinInt64 || a.Min == math.MaxInt64 {
		return IntBottom(), IntBottom()
	}
	a2 := a.Meet(IntRange(math.MinInt64, b.Max-1))
	b2 := b.Meet(IntRange(a.Min+1, math.MaxInt64))
	if a2.IsBottom() || b2.IsBottom() {
		return IntBottom(), IntBottom()
	}
	return a2, b2
}

// RefineIntLE refines (a, b) under a <= b.
func RefineIntLE(a, b IntInterval) (IntInterval, IntInterval) {
	if a.IsBottom() || b.IsBottom() {
		return IntBottom(), IntBottom()
	}
	a2 := a.Meet(IntRange(math.MinInt64, b.Max))
	b2 := b.Meet(IntRange(a.Min, math.MaxInt64))
	if a2.IsBottom() || b2.IsBottom() {
		return IntBottom(), IntBottom()
	}
	return a2, b2
}

// PickWitness returns a representative int64 value in i for counterexamples.
func (i IntInterval) PickWitness() int64 {
	if i.IsBottom() {
		return 0
	}
	if i.Contains(0) {
		return 0
	}
	if i.Contains(-1) {
		return -1
	}
	if i.Min > 0 {
		return i.Min
	}
	return i.Max
}

// String renders the integer interval.
func (i IntInterval) String() string {
	if i.IsBottom() {
		return "bottom"
	}
	if i.Min == i.Max {
		return fmt.Sprintf("[%d]", i.Min)
	}
	return fmt.Sprintf("[%d, %d]", i.Min, i.Max)
}
