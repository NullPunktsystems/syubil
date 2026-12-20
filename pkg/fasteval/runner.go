// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/testspec"
)

// RunDir parses a Go package directory, extracts all inline //syubil:* test
// directives, and evaluates pure ones without compiling `go test`.
func RunDir(pkgDir string, opts Options) (*PackageReport, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil, fmt.Errorf("fasteval: read dir %q: %w", pkgDir, err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	pkgName := ""
	specs := &testspec.PackageSpecs{PkgDir: pkgDir}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		fp := filepath.Join(pkgDir, name)
		f, err := parser.ParseFile(fset, fp, nil, parser.ParseComments)
		if err != nil || f.Name == nil {
			continue
		}
		if pkgName == "" {
			pkgName = f.Name.Name
			specs.PkgName = pkgName
		}
		files = append(files, f)
		funcs, top, diags := testspec.ExtractFile(fset, f)
		specs.Funcs = append(specs.Funcs, funcs...)
		specs.TopLevel = append(specs.TopLevel, top...)
		specs.Diagnostics = append(specs.Diagnostics, diags...)
	}

	return RunPackage(pkgName, pkgDir, files, specs, opts), nil
}

// RunPackage evaluates all directives in specs against the package AST files.
func RunPackage(pkgName, pkgDir string, files []*ast.File, specs *testspec.PackageSpecs, opts Options) *PackageReport {
	start := time.Now()
	opts = opts.withDefaults()
	rep := &PackageReport{
		PkgName: pkgName,
		PkgDir:  pkgDir,
	}
	if specs == nil || specs.TotalDirectives() == 0 {
		rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
		return rep
	}

	env := NewPackageEnv(pkgName, files)
	for _, dir := range specs.AllDirectives() {
		res := EvalDirective(env, dir, opts)
		rep.Results = append(rep.Results, res)
		rep.TotalCases += res.CasesRun
		switch res.Status {
		case StatusPass:
			rep.Passed++
		case StatusFail:
			rep.Failed++
		case StatusFallback:
			rep.Fallbacks++
		}
	}
	rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep
}

// EvalDirective evaluates a single testspec.Directive against env.
func EvalDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	start := time.Now()
	opts = opts.withDefaults()
	res := CaseResult{Directive: dir}

	switch dir.Kind {
	case testspec.KindCase, testspec.KindMethod:
		res = evalCaseDirective(env, dir, opts)
	case testspec.KindScenario:
		res = evalScenarioDirective(env, dir, opts)
	case testspec.KindErrorCase:
		res = evalErrorCaseDirective(env, dir, opts)
	case testspec.KindTable:
		res = evalTableDirective(env, dir, opts)
	case testspec.KindProp:
		res = evalPropDirective(env, dir, opts)
	case testspec.KindRoundTrip:
		res = evalRoundTripDirective(env, dir, opts)
	case testspec.KindIdempotent:
		res = evalIdempotentDirective(env, dir, opts)
	case testspec.KindStateMachine:
		res.Status = StatusFallback
		res.FallbackReason = "state_machine requires compiled execution"
	default:
		res.Status = StatusFallback
		res.FallbackReason = "unsupported directive kind"
	}

	res.Directive = dir
	res.ElapsedUs = time.Since(start).Microseconds()
	return res
}

func classifyErr(dir testspec.Directive, err error, cases int) CaseResult {
	var fb errFallback
	if errors.As(err, &fb) {
		return CaseResult{
			Directive:      dir,
			Status:         StatusFallback,
			FallbackReason: fb.reason,
			CasesRun:       cases,
		}
	}
	var pn errPanic
	if errors.As(err, &pn) {
		return CaseResult{
			Directive: dir,
			Status:    StatusFail,
			Message:   pn.Error(),
			CasesRun:  cases,
		}
	}
	return CaseResult{
		Directive:      dir,
		Status:         StatusFallback,
		FallbackReason: err.Error(),
		CasesRun:       cases,
	}
}

func evalScenarioDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	sc := dir.Scenario
	if sc == nil || len(sc.Steps) == 0 {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing scenario steps"}
	}
	ev := newEvaluator(env, opts)
	assertsRun := 0
	for i, step := range sc.Steps {
		if step.IsAssert {
			assertsRun++
			v, err := ev.evalExpr(step.Expr)
			if err != nil {
				return classifyErr(dir, err, assertsRun)
			}
			if v.kind != vkBool {
				return CaseResult{
					Status:   StatusFail,
					Message:  fmt.Sprintf("scenario %q step %d assert %q did not return bool (got %s)", sc.Name, i+1, step.Raw, formatValue(v)),
					CasesRun: assertsRun,
				}
			}
			if !v.b {
				return CaseResult{
					Status:   StatusFail,
					Message:  fmt.Sprintf("scenario %q step %d assertion failed: %s", sc.Name, i+1, step.Raw),
					CasesRun: assertsRun,
				}
			}
			continue
		}
		if _, err := ev.execStmt(step.Stmt); err != nil {
			return classifyErr(dir, err, max(1, assertsRun))
		}
	}
	if assertsRun == 0 {
		assertsRun = 1
	}
	return CaseResult{Status: StatusPass, CasesRun: assertsRun}
}

func evalCaseDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	cs := dir.Case
	if cs == nil || cs.LHSExpr == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing case AST"}
	}
	ev := newEvaluator(env, opts)
	lhsVals, err := ev.evalExprMulti(cs.LHSExpr)
	if err != nil {
		return classifyErr(dir, err, 1)
	}
	if cs.Op == "" {
		if len(lhsVals) != 1 || lhsVals[0].kind != vkBool {
			return CaseResult{Status: StatusFail, Message: fmt.Sprintf("expected bool, got %v", lhsVals), CasesRun: 1}
		}
		if !lhsVals[0].b {
			return CaseResult{Status: StatusFail, Message: fmt.Sprintf("assertion failed: %s is false", cs.LHS), CasesRun: 1}
		}
		return CaseResult{Status: StatusPass, CasesRun: 1}
	}

	rhsVals := make([]Value, len(cs.RHSExprs))
	for i, re := range cs.RHSExprs {
		v, err := ev.evalExpr(re)
		if err != nil {
			return classifyErr(dir, err, 1)
		}
		rhsVals[i] = v
	}

	ok, msg, err := checkComparison(cs.Op, lhsVals, rhsVals)
	if err != nil {
		return classifyErr(dir, err, 1)
	}
	if !ok {
		return CaseResult{Status: StatusFail, Message: msg, CasesRun: 1}
	}
	return CaseResult{Status: StatusPass, CasesRun: 1}
}

func evalErrorCaseDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	ec := dir.ErrorCase
	if ec == nil || ec.CallExpr == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing error_case AST"}
	}
	ev := newEvaluator(env, opts)
	vals, err := ev.evalExprMulti(ec.CallExpr)
	if err != nil {
		return classifyErr(dir, err, 1)
	}
	if len(vals) == 0 {
		return CaseResult{Status: StatusFail, Message: "call returned no values, expected error", CasesRun: 1}
	}
	last := vals[len(vals)-1]
	if last.isZeroNil() || last.kind != vkError || last.err == nil {
		return CaseResult{Status: StatusFail, Message: fmt.Sprintf("expected non-nil error from %s, got %s", ec.Call, formatValue(last)), CasesRun: 1}
	}
	if ec.Contains != "" && !strings.Contains(last.err.msg, ec.Contains) {
		return CaseResult{
			Status:   StatusFail,
			Message:  fmt.Sprintf("error %q does not contain %q", last.err.msg, ec.Contains),
			CasesRun: 1,
		}
	}
	if ec.IsTarget != "" && last.err.sym != ec.IsTarget {
		// Try comparing with target symbol value if present in env.
		if tv, err := ev.lookup(ec.IsTarget); err == nil && tv.kind == vkError && tv.err != nil {
			if tv.err.msg != last.err.msg {
				return CaseResult{
					Status:   StatusFail,
					Message:  fmt.Sprintf("error %q does not match %s (%q)", last.err.msg, ec.IsTarget, tv.err.msg),
					CasesRun: 1,
				}
			}
		} else {
			return CaseResult{Status: StatusFallback, FallbackReason: "cannot resolve error target " + ec.IsTarget, CasesRun: 1}
		}
	}
	return CaseResult{Status: StatusPass, CasesRun: 1}
}

func evalTableDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	ts := dir.Table
	if ts == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing table spec"}
	}
	fn, ok := env.Funcs[ts.Target]
	if !ok {
		return CaseResult{Status: StatusFallback, FallbackReason: fmt.Sprintf("table target %q not found in package", ts.Target)}
	}

	for idx, row := range ts.Rows {
		ev := newEvaluator(env, opts)
		args := make([]Value, len(row.Args))
		for i, ae := range row.Args {
			v, err := ev.evalExpr(ae)
			if err != nil {
				return classifyErr(dir, err, idx+1)
			}
			args[i] = v
		}
		got, err := ev.callFuncDecl(fn, nil, args)
		if err != nil {
			return classifyErr(dir, err, idx+1)
		}

		if row.ExpectErr {
			if len(got) == 0 || got[len(got)-1].kind != vkError || got[len(got)-1].isZeroNil() {
				return CaseResult{
					Status:   StatusFail,
					Message:  fmt.Sprintf("row %d %s%s: expected error, got %v", idx, ts.Target, row.ArgsRaw, formatValues(got)),
					CasesRun: idx + 1,
				}
			}
			continue
		}
		if row.ExpectNoErr {
			if len(got) > 0 && got[len(got)-1].kind == vkError && !got[len(got)-1].isZeroNil() {
				return CaseResult{
					Status:   StatusFail,
					Message:  fmt.Sprintf("row %d %s%s: unexpected error %s", idx, ts.Target, row.ArgsRaw, formatValue(got[len(got)-1])),
					CasesRun: idx + 1,
				}
			}
			continue
		}

		want := make([]Value, len(row.Expected))
		for i, ee := range row.Expected {
			v, err := ev.evalExpr(ee)
			if err != nil {
				return classifyErr(dir, err, idx+1)
			}
			want[i] = v
		}
		if eq, msg, err := checkComparison("==", got, want); err != nil {
			return classifyErr(dir, err, idx+1)
		} else if !eq {
			return CaseResult{
				Status:   StatusFail,
				Message:  fmt.Sprintf("row %d %s%s: %s", idx, ts.Target, row.ArgsRaw, msg),
				CasesRun: idx + 1,
			}
		}
	}
	return CaseResult{Status: StatusPass, CasesRun: len(ts.Rows)}
}

func evalPropDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	ps := dir.Prop
	if ps == nil || ps.PredExpr == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing prop AST"}
	}
	domains, err := materializeDomains(env, ps.Vars, opts)
	if err != nil {
		return classifyErr(dir, err, 0)
	}

	cases := 0
	var failRes *CaseResult
	var walk func(idx int, cur map[string]Value)
	walk = func(idx int, cur map[string]Value) {
		if failRes != nil || cases >= opts.MaxPropCases {
			return
		}
		if idx == len(ps.Vars) {
			cases++
			ev := newEvaluator(env, opts)
			for k, v := range cur {
				ev.define(k, v)
			}
			res, err := ev.evalExpr(ps.PredExpr)
			if err != nil {
				r := classifyErr(dir, err, cases)
				r.Counterexample = formatBindings(cur)
				failRes = &r
				return
			}
			if res.kind != vkBool {
				r := CaseResult{
					Status:         StatusFail,
					Message:        fmt.Sprintf("property predicate did not return bool: %s", formatValue(res)),
					Counterexample: formatBindings(cur),
					CasesRun:       cases,
				}
				failRes = &r
				return
			}
			if !res.b {
				r := CaseResult{
					Status:         StatusFail,
					Message:        fmt.Sprintf("property falsified: %s", ps.Predicate),
					Counterexample: formatBindings(cur),
					CasesRun:       cases,
				}
				failRes = &r
			}
			return
		}
		vname := ps.Vars[idx].Name
		for _, val := range domains[idx] {
			cur[vname] = val
			walk(idx+1, cur)
			if failRes != nil || cases >= opts.MaxPropCases {
				return
			}
		}
	}

	walk(0, make(map[string]Value, len(ps.Vars)))
	if failRes != nil {
		return *failRes
	}
	return CaseResult{Status: StatusPass, CasesRun: cases}
}

func evalRoundTripDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	rt := dir.RoundTrip
	if rt == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing roundtrip spec"}
	}
	outerFn, ok1 := env.Funcs[rt.OuterFunc]
	innerFn, ok2 := env.Funcs[rt.InnerFunc]
	if !ok1 || !ok2 {
		return CaseResult{Status: StatusFallback, FallbackReason: "roundtrip functions not found in package"}
	}
	samples := defaultSamplesForFunc(innerFn)
	if len(rt.Vars) == 1 {
		doms, err := materializeDomains(env, rt.Vars, opts)
		if err != nil {
			return classifyErr(dir, err, 0)
		}
		samples = doms[0]
	}
	if len(samples) == 0 {
		return CaseResult{Status: StatusFallback, FallbackReason: "no sample domain for roundtrip param type"}
	}

	for i, s := range samples {
		ev := newEvaluator(env, opts)
		enc, err := ev.callFuncDecl(innerFn, nil, []Value{s})
		if err != nil {
			return classifyErr(dir, err, i+1)
		}
		if len(enc) == 0 {
			return CaseResult{Status: StatusFallback, FallbackReason: "inner roundtrip func returned no values"}
		}
		// If inner returned an error, skip this sample (not a valid encoded value).
		if len(enc) == 2 && enc[1].kind == vkError && !enc[1].isZeroNil() {
			continue
		}
		dec, err := ev.callFuncDecl(outerFn, nil, []Value{enc[0]})
		if err != nil {
			return classifyErr(dir, err, i+1)
		}
		if len(dec) == 0 {
			return CaseResult{Status: StatusFail, Message: "outer roundtrip func returned no values", CasesRun: i + 1}
		}
		if len(dec) == 2 && dec[1].kind == vkError && !dec[1].isZeroNil() {
			return CaseResult{
				Status:         StatusFail,
				Message:        fmt.Sprintf("roundtrip decode error for %s: %s", formatValue(s), formatValue(dec[1])),
				Counterexample: map[string]string{rt.VarName: formatValue(s)},
				CasesRun:       i + 1,
			}
		}
		if !valuesEqual(dec[0], s) {
			return CaseResult{
				Status:         StatusFail,
				Message:        fmt.Sprintf("roundtrip mismatch: %s(%s(%s)) = %s", rt.OuterFunc, rt.InnerFunc, formatValue(s), formatValue(dec[0])),
				Counterexample: map[string]string{rt.VarName: formatValue(s)},
				CasesRun:       i + 1,
			}
		}
	}
	return CaseResult{Status: StatusPass, CasesRun: len(samples)}
}

func evalIdempotentDirective(env *PackageEnv, dir testspec.Directive, opts Options) CaseResult {
	id := dir.Idempotent
	if id == nil {
		return CaseResult{Status: StatusFallback, FallbackReason: "missing idempotent spec"}
	}
	fn, ok := env.Funcs[id.FuncName]
	if !ok {
		return CaseResult{Status: StatusFallback, FallbackReason: "idempotent function not found in package"}
	}
	samples := defaultSamplesForFunc(fn)
	if len(id.Vars) == 1 {
		doms, err := materializeDomains(env, id.Vars, opts)
		if err != nil {
			return classifyErr(dir, err, 0)
		}
		samples = doms[0]
	}
	if len(samples) == 0 {
		return CaseResult{Status: StatusFallback, FallbackReason: "no sample domain for idempotent param type"}
	}

	for i, s := range samples {
		ev := newEvaluator(env, opts)
		once, err := ev.callFuncDecl(fn, nil, []Value{s})
		if err != nil {
			return classifyErr(dir, err, i+1)
		}
		if len(once) == 0 {
			return CaseResult{Status: StatusFallback, FallbackReason: "idempotent func returned no values"}
		}
		if len(once) == 2 && once[1].kind == vkError && !once[1].isZeroNil() {
			continue
		}
		twice, err := ev.callFuncDecl(fn, nil, []Value{once[0]})
		if err != nil {
			return classifyErr(dir, err, i+1)
		}
		if len(twice) == 0 || !valuesEqual(once[0], twice[0]) {
			return CaseResult{
				Status:         StatusFail,
				Message:        fmt.Sprintf("not idempotent: %s(%s)=%s, %s(%s)=%s", id.FuncName, formatValue(s), formatValue(once[0]), id.FuncName, formatValue(once[0]), formatValues(twice)),
				Counterexample: map[string]string{id.VarName: formatValue(s)},
				CasesRun:       i + 1,
			}
		}
	}
	return CaseResult{Status: StatusPass, CasesRun: len(samples)}
}

func materializeDomains(env *PackageEnv, vars []testspec.QuantVar, opts Options) ([][]Value, error) {
	ev := newEvaluator(env, opts)
	domains := make([][]Value, len(vars))
	for i, qv := range vars {
		if qv.IsRange {
			step := qv.Step
			if step <= 0 {
				step = 1
			}
			span := qv.RangeEnd - qv.RangeStart + 1
			if span > int64(opts.MaxPropCases) {
				step = span / int64(opts.MaxPropCases)
				if step < 1 {
					step = 1
				}
			}
			var vals []Value
			for v := qv.RangeStart; v <= qv.RangeEnd && len(vals) < opts.MaxPropCases; v += step {
				vals = append(vals, intVal(v))
			}
			// Always include endpoints.
			if len(vals) == 0 || vals[len(vals)-1].i != qv.RangeEnd {
				vals = append(vals, intVal(qv.RangeEnd))
			}
			domains[i] = vals
		} else {
			vals := make([]Value, 0, len(qv.Values))
			for _, ex := range qv.Values {
				v, err := ev.evalExpr(ex)
				if err != nil {
					return nil, err
				}
				vals = append(vals, v)
			}
			domains[i] = vals
		}
	}
	return domains, nil
}

func defaultSamplesForFunc(fn *ast.FuncDecl) []Value {
	if fn == nil || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return nil
	}
	pt := fn.Type.Params.List[0].Type
	switch t := pt.(type) {
	case *ast.Ident:
		switch t.Name {
		case "int", "int64", "int32":
			return []Value{intVal(0), intVal(-1), intVal(1), intVal(42), intVal(-100)}
		case "uint", "uint64", "uint32":
			return []Value{uintVal(0), uintVal(1), uintVal(42)}
		case "float64", "float32":
			return []Value{floatVal(0), floatVal(-1), floatVal(1), floatVal(3.5)}
		case "string":
			return []Value{stringVal(""), stringVal(" "), stringVal("hello"), stringVal("  MiXeD  "), stringVal("a/b/../c")}
		case "bool":
			return []Value{boolVal(false), boolVal(true)}
		}
	case *ast.ArrayType:
		if id, ok := t.Elt.(*ast.Ident); ok && id.Name == "byte" {
			return []Value{
				sliceVal([]Value{}),
				sliceVal([]Value{intVal('a'), intVal('b')}),
				sliceVal([]Value{intVal(0), intVal(255)}),
			}
		}
	}
	return nil
}

func checkComparison(op string, lhs, rhs []Value) (bool, string, error) {
	if len(lhs) != len(rhs) {
		return false, fmt.Sprintf("arity mismatch: got %s, want %s", formatValues(lhs), formatValues(rhs)), nil
	}
	if op == "==" || op == "!=" {
		allEq := true
		for i := range lhs {
			if !valuesEqual(lhs[i], rhs[i]) {
				allEq = false
				break
			}
		}
		if op == "==" && !allEq {
			return false, fmt.Sprintf("got %s, want %s", formatValues(lhs), formatValues(rhs)), nil
		}
		if op == "!=" && allEq {
			return false, fmt.Sprintf("got %s, expected != %s", formatValues(lhs), formatValues(rhs)), nil
		}
		return true, "", nil
	}
	if len(lhs) != 1 {
		return false, "", errFallback{reason: "ordered comparison on multi-return"}
	}
	cmp, err := compareValues(lhs[0], rhs[0])
	if err != nil {
		return false, "", err
	}
	ok := false
	switch op {
	case "<":
		ok = cmp < 0
	case "<=":
		ok = cmp <= 0
	case ">":
		ok = cmp > 0
	case ">=":
		ok = cmp >= 0
	}
	if !ok {
		return false, fmt.Sprintf("got %s, expected %s %s", formatValue(lhs[0]), op, formatValue(rhs[0])), nil
	}
	return true, "", nil
}

func formatValues(vals []Value) string {
	if len(vals) == 1 {
		return formatValue(vals[0])
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = formatValue(v)
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func formatBindings(m map[string]Value) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = formatValue(v)
	}
	return out
}
