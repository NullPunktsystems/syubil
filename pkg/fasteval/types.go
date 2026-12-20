// SPDX-License-Identifier: Apache-2.0

// Package fasteval is a zero-compiler, pure-AST Go evaluator with a strict fuel
// budget. It executes pure //syubil:case, //syubil:error_case, //syubil:table,
// //syubil:prop, //syubil:roundtrip, and //syubil:idempotent directives in
// microseconds without invoking `go test`, returning a clean StatusFallback
// signal whenever a function touches I/O, unsupported packages, concurrency, or
// exhausts its fuel budget.
package fasteval

import (
	"fmt"
	"go/ast"
	"math"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/testspec"
)

// Status describes the outcome of evaluating a single inline directive.
type Status string

const (
	StatusPass     Status = "pass"
	StatusFail     Status = "fail"
	StatusFallback Status = "fallback"
)

// Options controls execution limits for fasteval.
type Options struct {
	Fuel         int // max AST evaluation steps per test case (default 100000)
	MaxDepth     int // max call recursion depth (default 128)
	MaxPropCases int // max enumerated points per //syubil:prop (default 1024)
}

// DefaultOptions returns safe default budgets.
func DefaultOptions() Options {
	return Options{
		Fuel:         100_000,
		MaxDepth:     128,
		MaxPropCases: 1024,
	}
}

func (o Options) withDefaults() Options {
	d := DefaultOptions()
	if o.Fuel <= 0 {
		o.Fuel = d.Fuel
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = d.MaxDepth
	}
	if o.MaxPropCases <= 0 {
		o.MaxPropCases = d.MaxPropCases
	}
	return o
}

// CaseResult is the outcome of evaluating one testspec.Directive.
type CaseResult struct {
	Directive      testspec.Directive `json:"directive"`
	Status         Status             `json:"status"`
	Message        string             `json:"message,omitempty"`
	FallbackReason string             `json:"fallback_reason,omitempty"`
	Counterexample map[string]string  `json:"counterexample,omitempty"`
	CasesRun       int                `json:"cases_run"`
	ElapsedUs      int64              `json:"elapsed_us"`
}

// PackageReport summarizes fasteval results for one Go package.
type PackageReport struct {
	PkgName    string       `json:"pkg_name"`
	PkgDir     string       `json:"pkg_dir"`
	Results    []CaseResult `json:"results"`
	Passed     int          `json:"passed"`
	Failed     int          `json:"failed"`
	Fallbacks  int          `json:"fallbacks"`
	TotalCases int          `json:"total_cases"`
	ElapsedMs  float64      `json:"elapsed_ms"`
}

// --- runtime value representation ---

type valKind uint8

const (
	vkNil valKind = iota
	vkBool
	vkInt
	vkUint
	vkFloat
	vkString
	vkSlice
	vkMap
	vkStruct
	vkPtr
	vkError
	vkFunc
)

type funcVal struct {
	lit      *ast.FuncLit
	captured []map[string]*Value
}

type structVal struct {
	typeName string
	fields   map[string]Value
}

type mapVal struct {
	entries map[any]Value
}

type ptrVal struct {
	elem *Value
}

type errVal struct {
	msg string
	sym string
}

// Value is a dynamically typed pure-Go runtime value inside fasteval.
type Value struct {
	kind  valKind
	b     bool
	i     int64
	u     uint64
	f     float64
	s     string
	sl    []Value
	isNil bool // distinguishes nil slice/map from empty slice/map
	mp    *mapVal
	st    *structVal
	ptr   *ptrVal
	err   *errVal
	fn    *funcVal
}

func nilVal() Value             { return Value{kind: vkNil, isNil: true} }
func boolVal(b bool) Value      { return Value{kind: vkBool, b: b} }
func intVal(i int64) Value      { return Value{kind: vkInt, i: i} }
func uintVal(u uint64) Value    { return Value{kind: vkUint, u: u} }
func floatVal(f float64) Value  { return Value{kind: vkFloat, f: f} }
func stringVal(s string) Value  { return Value{kind: vkString, s: s} }
func errorVal(msg, sym string) Value {
	return Value{kind: vkError, err: &errVal{msg: msg, sym: sym}}
}

func sliceVal(elems []Value) Value {
	if elems == nil {
		return Value{kind: vkSlice, isNil: true}
	}
	return Value{kind: vkSlice, sl: elems}
}

func newMapVal() Value {
	return Value{kind: vkMap, mp: &mapVal{entries: make(map[any]Value)}}
}

func (v Value) isZeroNil() bool {
	if v.kind == vkNil {
		return true
	}
	if (v.kind == vkSlice || v.kind == vkMap || v.kind == vkPtr) && v.isNil {
		return true
	}
	return false
}

func (v Value) asFloat() (float64, bool) {
	switch v.kind {
	case vkFloat:
		return v.f, true
	case vkInt:
		return float64(v.i), true
	case vkUint:
		return float64(v.u), true
	default:
		return 0, false
	}
}

func (v Value) asInt() (int64, bool) {
	switch v.kind {
	case vkInt:
		return v.i, true
	case vkUint:
		return int64(v.u), true
	default:
		return 0, false
	}
}

func (v Value) mapKey() (any, bool) {
	switch v.kind {
	case vkBool:
		return v.b, true
	case vkInt:
		return v.i, true
	case vkUint:
		return v.u, true
	case vkFloat:
		return v.f, true
	case vkString:
		return v.s, true
	default:
		return nil, false
	}
}

func formatValue(v Value) string {
	switch v.kind {
	case vkNil:
		return "nil"
	case vkBool:
		if v.b {
			return "true"
		}
		return "false"
	case vkInt:
		return fmt.Sprintf("%d", v.i)
	case vkUint:
		return fmt.Sprintf("%d", v.u)
	case vkFloat:
		return fmt.Sprintf("%g", v.f)
	case vkString:
		return fmt.Sprintf("%q", v.s)
	case vkSlice:
		if v.isNil {
			return "nil"
		}
		parts := make([]string, len(v.sl))
		for i, el := range v.sl {
			parts[i] = formatValue(el)
		}
		return "[" + strings.Join(parts, " ") + "]"
	case vkMap:
		if v.isNil || v.mp == nil {
			return "nil"
		}
		return fmt.Sprintf("map[len=%d]", len(v.mp.entries))
	case vkStruct:
		if v.st == nil {
			return "{}"
		}
		return fmt.Sprintf("%s{%d fields}", v.st.typeName, len(v.st.fields))
	case vkPtr:
		if v.isNil || v.ptr == nil || v.ptr.elem == nil {
			return "nil"
		}
		return "&" + formatValue(*v.ptr.elem)
	case vkError:
		if v.err == nil {
			return "nil"
		}
		return fmt.Sprintf("error(%q)", v.err.msg)
	case vkFunc:
		return "<func>"
	default:
		return "<unknown>"
	}
}

func valuesEqual(a, b Value) bool {
	if a.isZeroNil() && b.isZeroNil() {
		return true
	}
	if a.kind == vkFloat || b.kind == vkFloat {
		fa, ok1 := a.asFloat()
		fb, ok2 := b.asFloat()
		if ok1 && ok2 {
			if math.IsNaN(fa) && math.IsNaN(fb) {
				return false
			}
			return fa == fb
		}
		return false
	}
	if (a.kind == vkInt || a.kind == vkUint) && (b.kind == vkInt || b.kind == vkUint) {
		ia, _ := a.asInt()
		ib, _ := b.asInt()
		return ia == ib
	}
	if a.kind != b.kind {
		return false
	}
	switch a.kind {
	case vkBool:
		return a.b == b.b
	case vkString:
		return a.s == b.s
	case vkSlice:
		if len(a.sl) != len(b.sl) {
			return false
		}
		for i := range a.sl {
			if !valuesEqual(a.sl[i], b.sl[i]) {
				return false
			}
		}
		return true
	case vkMap:
		if a.mp == nil || b.mp == nil {
			return a.mp == b.mp
		}
		if len(a.mp.entries) != len(b.mp.entries) {
			return false
		}
		for k, va := range a.mp.entries {
			vb, ok := b.mp.entries[k]
			if !ok || !valuesEqual(va, vb) {
				return false
			}
		}
		return true
	case vkStruct:
		if a.st == nil || b.st == nil {
			return a.st == b.st
		}
		if a.st.typeName != b.st.typeName || len(a.st.fields) != len(b.st.fields) {
			return false
		}
		for k, va := range a.st.fields {
			vb, ok := b.st.fields[k]
			if !ok || !valuesEqual(va, vb) {
				return false
			}
		}
		return true
	case vkPtr:
		if a.ptr == nil || b.ptr == nil {
			return a.ptr == b.ptr
		}
		if a.ptr.elem == b.ptr.elem {
			return true
		}
		if a.ptr.elem != nil && b.ptr.elem != nil {
			return valuesEqual(*a.ptr.elem, *b.ptr.elem)
		}
		return false
	case vkError:
		if a.err == nil || b.err == nil {
			return a.err == b.err
		}
		return a.err.msg == b.err.msg
	default:
		return false
	}
}

func compareValues(a, b Value) (int, error) {
	if a.kind == vkFloat || b.kind == vkFloat {
		fa, ok1 := a.asFloat()
		fb, ok2 := b.asFloat()
		if !ok1 || !ok2 {
			return 0, errFallback{reason: "incomparable types"}
		}
		if fa < fb {
			return -1, nil
		}
		if fa > fb {
			return 1, nil
		}
		return 0, nil
	}
	if (a.kind == vkInt || a.kind == vkUint) && (b.kind == vkInt || b.kind == vkUint) {
		ia, _ := a.asInt()
		ib, _ := b.asInt()
		if ia < ib {
			return -1, nil
		}
		if ia > ib {
			return 1, nil
		}
		return 0, nil
	}
	if a.kind == vkString && b.kind == vkString {
		if a.s < b.s {
			return -1, nil
		}
		if a.s > b.s {
			return 1, nil
		}
		return 0, nil
	}
	return 0, errFallback{reason: "unsupported ordered comparison"}
}

type errFallback struct {
	reason string
}

func (e errFallback) Error() string { return "fasteval fallback: " + e.reason }

type errPanic struct {
	msg string
}

func (e errPanic) Error() string { return "panic: " + e.msg }
