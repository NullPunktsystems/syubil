// SPDX-License-Identifier: Apache-2.0

// Package testspec parses zero-*_test.go inline test and property directives
// embedded in Go doc comments:
//
//	//syubil:case Foo(1, 2) == 3
//	//syubil:error_case Parse("")
//	//syubil:table Foo | (1,2)->3 | (0,0)->0 | (-1,5)->4
//	//syubil:prop forall x in [-100..100]: Abs(x) >= 0
//	//syubil:roundtrip Decode(Encode(x)) == x
//	//syubil:idempotent Normalize(Normalize(x)) == Normalize(x)
//	//syubil:state_machine NewPool -> Put,Get,Reset,Close
package testspec

import (
	"go/ast"
	"go/token"
)

// Kind identifies an inline test directive kind.
type Kind string

const (
	KindCase         Kind = "case"
	KindErrorCase    Kind = "error_case"
	KindTable        Kind = "table"
	KindProp         Kind = "prop"
	KindRoundTrip    Kind = "roundtrip"
	KindIdempotent   Kind = "idempotent"
	KindStateMachine Kind = "state_machine"
	KindScenario     Kind = "scenario"
	KindMethod       Kind = "method"
)

// Directive is a single parsed //syubil:<kind> inline test directive.
type Directive struct {
	Kind         Kind              `json:"kind"`
	File         string            `json:"file,omitempty"`
	Line         int               `json:"line,omitempty"`
	Pos          token.Pos         `json:"-"`
	Raw          string            `json:"raw"`
	FuncName     string            `json:"func_name,omitempty"`
	RecvType     string            `json:"recv_type,omitempty"`
	Case         *CaseSpec         `json:"case,omitempty"`
	ErrorCase    *ErrorCaseSpec    `json:"error_case,omitempty"`
	Table        *TableSpec        `json:"table,omitempty"`
	Prop         *PropSpec         `json:"prop,omitempty"`
	RoundTrip    *RoundTripSpec    `json:"roundtrip,omitempty"`
	Idempotent   *IdempotentSpec   `json:"idempotent,omitempty"`
	StateMachine *StateMachineSpec `json:"state_machine,omitempty"`
	Scenario     *ScenarioSpec     `json:"scenario,omitempty"`
}

// ScenarioStep is either a Go statement or an `assert <expr>` check inside a //syubil:scenario.
type ScenarioStep struct {
	Raw      string   `json:"raw"`
	IsAssert bool     `json:"is_assert,omitempty"`
	Stmt     ast.Stmt `json:"-"`
	Expr     ast.Expr `json:"-"`
}

// ScenarioSpec represents `//syubil:scenario <name>: s := NewX(); s.Add(1); assert s.Len() == 1`.
type ScenarioSpec struct {
	Name  string         `json:"name"`
	Steps []ScenarioStep `json:"steps"`
}

// CaseSpec represents `//syubil:case <lhs> <op> <rhs>` or a boolean assertion `//syubil:case <expr>`.
type CaseSpec struct {
	LHS      string   `json:"lhs"`
	Op       string   `json:"op"` // "==", "!=", "<", "<=", ">", ">=", or "" for boolean expr
	RHS      string   `json:"rhs,omitempty"`
	LHSExpr  ast.Expr `json:"-"`
	RHSExprs []ast.Expr `json:"-"` // multiple when comparing multi-return tuples `(a, b)`
}

// ErrorCaseSpec represents `//syubil:error_case <call> [contains "<substr>" | is <ErrSym>]`.
type ErrorCaseSpec struct {
	Call     string   `json:"call"`
	CallExpr ast.Expr `json:"-"`
	Contains string   `json:"contains,omitempty"`
	IsTarget string   `json:"is_target,omitempty"`
}

// TableRow is one `(arg1, arg2) -> expected` row in a `//syubil:table` directive.
type TableRow struct {
	ArgsRaw     string     `json:"args"`
	ExpectedRaw string     `json:"expected"`
	Args        []ast.Expr `json:"-"`
	Expected    []ast.Expr `json:"-"`
	ExpectErr   bool       `json:"expect_err,omitempty"`   // `-> err`
	ExpectNoErr bool       `json:"expect_no_err,omitempty"` // `-> !err`
}

// TableSpec represents `//syubil:table <Func> | (a,b)->c | ...`.
type TableSpec struct {
	Target string     `json:"target"`
	Rows   []TableRow `json:"rows"`
}

// QuantVar binds a universally quantified variable in `//syubil:prop` or `//syubil:roundtrip`.
type QuantVar struct {
	Name       string     `json:"name"`
	IsRange    bool       `json:"is_range"`
	RangeStart int64      `json:"range_start,omitempty"`
	RangeEnd   int64      `json:"range_end,omitempty"`
	Step       int64      `json:"step,omitempty"` // default 1
	ValuesRaw  []string   `json:"values,omitempty"`
	Values     []ast.Expr `json:"-"`
}

// PropSpec represents `//syubil:prop forall x in [-100..100]: Abs(x) >= 0`.
type PropSpec struct {
	Vars      []QuantVar `json:"vars"`
	Predicate string     `json:"predicate"`
	PredExpr  ast.Expr   `json:"-"`
}

// RoundTripSpec represents `//syubil:roundtrip [forall x in ...:] Decode(Encode(x)) == x`.
type RoundTripSpec struct {
	Vars      []QuantVar `json:"vars,omitempty"`
	OuterFunc string     `json:"outer_func"`
	InnerFunc string     `json:"inner_func"`
	VarName   string     `json:"var_name"`
	ExprRaw   string     `json:"expr"`
	Expr      ast.Expr   `json:"-"`
}

// IdempotentSpec represents `//syubil:idempotent Normalize(Normalize(x)) == Normalize(x)`
// or shorthand `//syubil:idempotent Normalize`.
type IdempotentSpec struct {
	Vars     []QuantVar `json:"vars,omitempty"`
	FuncName string     `json:"func_name"`
	VarName  string     `json:"var_name"`
	ExprRaw  string     `json:"expr"`
	Expr     ast.Expr   `json:"-"`
}

// StateMachineSpec represents `//syubil:state_machine NewPool -> Put,Get,Reset,Close`.
type StateMachineSpec struct {
	Constructor string   `json:"constructor"`
	Methods     []string `json:"methods"`
}

// FuncSpecs groups all inline test directives attached to one function declaration.
type FuncSpecs struct {
	FuncName   string      `json:"func_name"`
	RecvType   string      `json:"recv_type,omitempty"`
	File       string      `json:"file,omitempty"`
	Line       int         `json:"line,omitempty"`
	Directives []Directive `json:"directives"`
}

// PackageSpecs aggregates all inline test directives found in a Go package.
type PackageSpecs struct {
	PkgName     string       `json:"pkg_name"`
	PkgDir      string       `json:"pkg_dir"`
	Funcs       []FuncSpecs  `json:"funcs"`
	TopLevel    []Directive  `json:"top_level,omitempty"`
	Diagnostics []Diagnostic `json:"diagnostics,omitempty"`
}

// TotalDirectives returns the total number of parsed directives in the package.
func (p *PackageSpecs) TotalDirectives() int {
	n := len(p.TopLevel)
	for _, f := range p.Funcs {
		n += len(f.Directives)
	}
	return n
}

// AllDirectives returns a flat slice of all directives in deterministic order.
func (p *PackageSpecs) AllDirectives() []Directive {
	out := make([]Directive, 0, p.TotalDirectives())
	out = append(out, p.TopLevel...)
	for _, f := range p.Funcs {
		out = append(out, f.Directives...)
	}
	return out
}

// Diagnostic reports a syntax or semantic error in an inline test directive.
type Diagnostic struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
	Raw     string `json:"raw"`
}

func (d Diagnostic) Error() string {
	return d.Message
}
