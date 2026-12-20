// SPDX-License-Identifier: Apache-2.0

package infer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

func parseTestFiles(t *testing.T, sources map[string]string) (*token.FileSet, []*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	for name, src := range sources {
		f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	return fset, files
}

func TestInferPackageSummaries_MultiHopNilAndDivZero(t *testing.T) {
	src := `package demo

type Item struct {
	Val int
}

// 4-hop nil dereference chain: Caller -> StepA -> StepB -> StepC -> LeafDeref
func LeafDeref(it *Item) int {
	return it.Val
}

func StepC(it *Item) int {
	return LeafDeref(it)
}

func StepB(it *Item) int {
	return StepC(it)
}

func StepA(it *Item) int {
	return StepB(it)
}

func BadNilCaller() int {
	return StepA(nil)
}

func SafeNilCaller() int {
	it := &Item{Val: 7}
	return StepA(it)
}

// 3-hop division by zero chain: BadDivCaller -> MidDiv -> LeafDiv
func LeafDiv(x, d float64) float64 {
	return x / d
}

func MidDiv(x, d float64) float64 {
	return LeafDiv(x, d)
}

func BadDivCaller(x float64) float64 {
	return MidDiv(x, 0)
}

func BadDivZeroVarCaller(x float64) float64 {
	var denom float64
	return MidDiv(x, denom)
}

func SafeDivCaller(x float64) float64 {
	return MidDiv(x, 2.5)
}
`
	fset, files := parseTestFiles(t, map[string]string{"chain.go": src})
	table := InferPackageSummaries(fset, "demo", files)

	stepA := table.Lookup("demo", "", "StepA")
	if stepA == nil {
		t.Fatal("missing summary for StepA")
	}
	if !containsInt(stepA.RequiresNonNilParams, 0) {
		t.Fatalf("expected StepA to require non-nil param 0, got %v", stepA.RequiresNonNilParams)
	}
	chain := FormatParamChain(stepA.Key, stepA.NonNilParamChains[0])
	if !strings.Contains(chain, "demo.StepB") || !strings.Contains(chain, "demo.LeafDeref") {
		t.Fatalf("expected multi-hop chain through StepB..LeafDeref, got %q", chain)
	}

	midDiv := table.Lookup("demo", "", "MidDiv")
	if midDiv == nil || !containsInt(midDiv.RequiresNonZeroParams, 1) {
		t.Fatalf("expected MidDiv to require non-zero param 1, got %+v", midDiv)
	}

	hazards := CheckCallGraphHazards(fset, "demo", files, table)
	var gotNil, gotDivLit, gotDivVar bool
	for _, h := range hazards {
		switch h.Function {
		case "BadNilCaller":
			if h.RuleID == "SYUBIL005" && strings.Contains(h.Message, "inferred via") {
				gotNil = true
			}
		case "BadDivCaller":
			if h.RuleID == "SYUBIL001" && strings.Contains(h.Message, "inferred via") {
				gotDivLit = true
			}
		case "BadDivZeroVarCaller":
			if h.RuleID == "SYUBIL001" && strings.Contains(h.Message, "inferred via") {
				gotDivVar = true
			}
		case "SafeNilCaller", "SafeDivCaller":
			t.Errorf("unexpected false positive in %s: %s", h.Function, h.Message)
		}
	}
	if !gotNil {
		t.Errorf("expected SYUBIL005 for BadNilCaller; hazards=%+v", hazards)
	}
	if !gotDivLit {
		t.Errorf("expected SYUBIL001 for BadDivCaller; hazards=%+v", hazards)
	}
	if !gotDivVar {
		t.Errorf("expected SYUBIL001 for BadDivZeroVarCaller; hazards=%+v", hazards)
	}
}

func TestInferPackageSummaries_NilOnErrorAndMayReturnNilNil(t *testing.T) {
	src := `package demo

import "errors"

type User struct {
	Name string
}

func LoadUserStrict(id int) (*User, error) {
	if id <= 0 {
		return nil, errors.New("invalid id")
	}
	return &User{Name: "ok"}, nil
}

func FindUserOptional(id int) (*User, error) {
	if id < 0 {
		return nil, errors.New("bad id")
	}
	if id == 0 {
		return nil, nil
	}
	return &User{Name: "found"}, nil
}

func SafeUseStrict(id int) string {
	u, err := LoadUserStrict(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func UnsafeUseOptional(id int) string {
	u, err := FindUserOptional(id)
	if err != nil {
		return ""
	}
	return u.Name
}

func SafeUseOptional(id int) string {
	u, err := FindUserOptional(id)
	if err != nil || u == nil {
		return ""
	}
	return u.Name
}
`
	fset, files := parseTestFiles(t, map[string]string{"err.go": src})
	table := InferPackageSummaries(fset, "demo", files)

	strict := table.Lookup("demo", "", "LoadUserStrict")
	if strict == nil || !strict.NilOnError || strict.MayReturnNilOnNilErr {
		t.Fatalf("expected LoadUserStrict NilOnError=true, MayReturnNilOnNilErr=false; got %+v", strict)
	}

	opt := table.Lookup("demo", "", "FindUserOptional")
	if opt == nil || opt.NilOnError || !opt.MayReturnNilOnNilErr {
		t.Fatalf("expected FindUserOptional NilOnError=false, MayReturnNilOnNilErr=true; got %+v", opt)
	}

	hazards := CheckCallGraphHazards(fset, "demo", files, table)
	gotOptionalBug := false
	for _, h := range hazards {
		switch h.Function {
		case "UnsafeUseOptional":
			if h.RuleID == "SYUBIL005" && strings.Contains(h.Message, "FindUserOptional") {
				gotOptionalBug = true
			}
		case "SafeUseStrict", "SafeUseOptional":
			t.Errorf("unexpected false positive in %s: %s", h.Function, h.Message)
		}
	}
	if !gotOptionalBug {
		t.Fatalf("expected SYUBIL005 for UnsafeUseOptional; hazards=%+v", hazards)
	}
}

func TestInferPackageSummaries_ReturnsBoundsSlicesAndMutualRecursion(t *testing.T) {
	src := `package demo

import "math"

type Box struct{ X int }

func NewBox() *Box {
	return &Box{X: 1}
}

func Clamped(x float64) float64 {
	if math.IsNaN(x) {
		return 0
	}
	if x < 0 {
		return 0
	}
	if x > 10 {
		return 10
	}
	return x
}

func SliceLen(xs []int) int {
	return len(xs)
}

func MapSlice(xs []int) []int {
	out := make([]int, len(xs))
	copy(out, xs)
	return out
}

func NonEmptySlice() []int {
	return []int{1, 2, 3}
}

func AlwaysPanics() {
	panic("boom")
}

func CallsPanic() {
	AlwaysPanics()
}

func RecA(p *Box, n int) int {
	if n <= 0 {
		return 0
	}
	return RecB(p, n-1)
}

func RecB(p *Box, n int) int {
	return p.X + RecA(p, n-1)
}
`
	fset, files := parseTestFiles(t, map[string]string{"props.go": src})
	table := InferPackageSummaries(fset, "demo", files)

	if nb := table.Lookup("demo", "", "NewBox"); nb == nil || !containsInt(nb.NonNilReturns, 0) {
		t.Fatalf("expected NewBox NonNilReturns=[0], got %+v", nb)
	}
	cl := table.Lookup("demo", "", "Clamped")
	if cl == nil || !containsInt(cl.FiniteReturns, 0) {
		t.Fatalf("expected Clamped FiniteReturns=[0], got %+v", cl)
	}
	if iv, ok := cl.ReturnBounds[0]; !ok || !iv.HasMin || !iv.HasMax || iv.Min != 0 || iv.Max != 10 {
		t.Fatalf("expected Clamped ReturnBounds[0]=[0,10], got %+v", cl.ReturnBounds)
	}
	sl := table.Lookup("demo", "", "SliceLen")
	if sl == nil || !sl.ReturnBounds[0].HasMin || sl.ReturnBounds[0].Min != 0 {
		t.Fatalf("expected SliceLen ReturnBounds[0].Min=0, got %+v", sl)
	}
	ms := table.Lookup("demo", "", "MapSlice")
	if ms == nil || len(ms.SliceLenRelations) != 1 || ms.SliceLenRelations[0] != (LenRel{RetIndex: 0, ParamIndex: 0, Op: "=="}) {
		t.Fatalf("expected MapSlice SliceLenRelations len(ret[0])==len(param[0]), got %+v", ms)
	}
	ne := table.Lookup("demo", "", "NonEmptySlice")
	if ne == nil || len(ne.SliceLenRelations) != 1 || ne.SliceLenRelations[0].Op != ">=" || ne.SliceLenRelations[0].Const != 3 {
		t.Fatalf("expected NonEmptySlice SliceLenRelations >=3, got %+v", ne)
	}
	cp := table.Lookup("demo", "", "CallsPanic")
	if cp == nil || !cp.MayPanic {
		t.Fatalf("expected CallsPanic MayPanic=true, got %+v", cp)
	}
	recA := table.Lookup("demo", "", "RecA")
	if recA == nil || !containsInt(recA.RequiresNonNilParams, 0) {
		t.Fatalf("expected RecA (via mutual recursion with RecB) to require non-nil param 0, got %+v", recA)
	}
}
