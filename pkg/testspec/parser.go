// SPDX-License-Identifier: Apache-2.0

package testspec

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var directivePrefixes = []struct {
	prefix string
	kind   Kind
}{
	{"//syubil:error_case", KindErrorCase},
	{"//syubil:state_machine", KindStateMachine},
	{"//syubil:roundtrip", KindRoundTrip},
	{"//syubil:idempotent", KindIdempotent},
	{"//syubil:scenario", KindScenario},
	{"//syubil:method", KindMethod},
	{"//syubil:table", KindTable},
	{"//syubil:case", KindCase},
	{"//syubil:prop", KindProp},
}

// IsTestSpecComment reports whether a comment line starts with an inline test directive.
func IsTestSpecComment(line string) bool {
	trimmed := strings.TrimSpace(line)
	for _, dp := range directivePrefixes {
		if strings.HasPrefix(trimmed, dp.prefix) {
			rest := trimmed[len(dp.prefix):]
			if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
				return true
			}
		}
	}
	return false
}

// ParseDirectiveLine parses a single `//syubil:<kind> ...` comment line.
// Returns (dir, true, nil) on success, (zero, false, nil) if not a testspec comment,
// or (zero, true, err) if it is a testspec comment with invalid syntax.
func ParseDirectiveLine(line string) (Directive, bool, error) {
	trimmed := strings.TrimSpace(line)
	var kind Kind
	var body string
	matched := false
	for _, dp := range directivePrefixes {
		if strings.HasPrefix(trimmed, dp.prefix) {
			rest := trimmed[len(dp.prefix):]
			if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
				kind = dp.kind
				body = strings.TrimSpace(rest)
				matched = true
				break
			}
		}
	}
	if !matched {
		return Directive{}, false, nil
	}

	dir := Directive{
		Kind: kind,
		Raw:  trimmed,
	}
	if body == "" {
		return Directive{}, true, Diagnostic{
			Message: fmt.Sprintf("empty //syubil:%s directive", kind),
			Raw:     trimmed,
		}
	}

	var err error
	switch kind {
	case KindCase:
		dir.Case, err = parseCaseSpec(body)
	case KindErrorCase:
		dir.ErrorCase, err = parseErrorCaseSpec(body)
	case KindTable:
		dir.Table, err = parseTableSpec(body)
	case KindProp:
		dir.Prop, err = parsePropSpec(body)
	case KindRoundTrip:
		dir.RoundTrip, err = parseRoundTripSpec(body)
	case KindIdempotent:
		dir.Idempotent, err = parseIdempotentSpec(body)
	case KindStateMachine:
		dir.StateMachine, err = parseStateMachineSpec(body)
	case KindScenario:
		dir.Scenario, err = parseScenarioSpec(body)
	case KindMethod:
		dir.Case, err = parseCaseSpec(body)
	}
	if err != nil {
		return Directive{}, true, Diagnostic{
			Message: fmt.Sprintf("invalid //syubil:%s: %v", kind, err),
			Raw:     trimmed,
		}
	}
	return dir, true, nil
}

// ExtractFunc extracts all inline test directives attached to a function declaration.
func ExtractFunc(fset *token.FileSet, fn *ast.FuncDecl) (*FuncSpecs, []Diagnostic) {
	if fn == nil || fn.Doc == nil {
		return nil, nil
	}
	fs := &FuncSpecs{
		FuncName: fn.Name.Name,
		RecvType: receiverTypeName(fn),
	}
	if fset != nil && fn.Pos().IsValid() {
		pos := fset.Position(fn.Pos())
		fs.File = pos.Filename
		fs.Line = pos.Line
	}

	var diags []Diagnostic
	for _, c := range fn.Doc.List {
		dir, ok, err := ParseDirectiveLine(c.Text)
		if !ok {
			continue
		}
		var file string
		var line int
		if fset != nil && c.Pos().IsValid() {
			pos := fset.Position(c.Pos())
			file = pos.Filename
			line = pos.Line
		}
		if err != nil {
			d := Diagnostic{File: file, Line: line, Message: err.Error(), Raw: c.Text}
			diags = append(diags, d)
			continue
		}
		dir.File = file
		dir.Line = line
		dir.Pos = c.Pos()
		dir.FuncName = fs.FuncName
		dir.RecvType = fs.RecvType
		fs.Directives = append(fs.Directives, dir)
	}

	if len(fs.Directives) == 0 && len(diags) == 0 {
		return nil, nil
	}
	return fs, diags
}

// ExtractFile extracts all inline test directives from a parsed Go file, both
// function-attached and free-standing package-level comments.
func ExtractFile(fset *token.FileSet, file *ast.File) ([]FuncSpecs, []Directive, []Diagnostic) {
	if file == nil {
		return nil, nil, nil
	}
	var funcs []FuncSpecs
	var topLevel []Directive
	var diags []Diagnostic

	claimedComments := make(map[*ast.Comment]bool)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Doc == nil {
			continue
		}
		for _, c := range fn.Doc.List {
			claimedComments[c] = true
		}
		fs, fdiags := ExtractFunc(fset, fn)
		if fs != nil && len(fs.Directives) > 0 {
			funcs = append(funcs, *fs)
		}
		diags = append(diags, fdiags...)
	}

	for _, cg := range file.Comments {
		for _, c := range cg.List {
			if claimedComments[c] {
				continue
			}
			dir, ok, err := ParseDirectiveLine(c.Text)
			if !ok {
				continue
			}
			var fname string
			var line int
			if fset != nil && c.Pos().IsValid() {
				pos := fset.Position(c.Pos())
				fname = pos.Filename
				line = pos.Line
			}
			if err != nil {
				diags = append(diags, Diagnostic{File: fname, Line: line, Message: err.Error(), Raw: c.Text})
				continue
			}
			dir.File = fname
			dir.Line = line
			dir.Pos = c.Pos()
			topLevel = append(topLevel, dir)
		}
	}

	return funcs, topLevel, diags
}

// ExtractDir scans all non-test `.go` files in pkgDir and extracts inline test directives.
func ExtractDir(pkgDir string) (*PackageSpecs, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil, fmt.Errorf("testspec: read dir %q: %w", pkgDir, err)
	}

	fset := token.NewFileSet()
	out := &PackageSpecs{PkgDir: pkgDir}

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
		if out.PkgName == "" {
			out.PkgName = f.Name.Name
		}
		funcs, top, diags := ExtractFile(fset, f)
		out.Funcs = append(out.Funcs, funcs...)
		out.TopLevel = append(out.TopLevel, top...)
		out.Diagnostics = append(out.Diagnostics, diags...)
	}

	return out, nil
}

// --- individual directive parsers ---

func parseCaseSpec(body string) (*CaseSpec, error) {
	lhs, op, rhs := splitTopLevelComparison(body)
	if op == "" {
		expr, err := parser.ParseExpr(body)
		if err != nil {
			return nil, fmt.Errorf("parse case expr %q: %w", body, err)
		}
		return &CaseSpec{LHS: body, LHSExpr: expr}, nil
	}

	lhsExpr, err := parser.ParseExpr(lhs)
	if err != nil {
		return nil, fmt.Errorf("parse case lhs %q: %w", lhs, err)
	}
	rhsExprs, err := parseTupleOrExpr(rhs)
	if err != nil {
		return nil, fmt.Errorf("parse case rhs %q: %w", rhs, err)
	}
	return &CaseSpec{
		LHS:      lhs,
		Op:       op,
		RHS:      rhs,
		LHSExpr:  lhsExpr,
		RHSExprs: rhsExprs,
	}, nil
}

func parseErrorCaseSpec(body string) (*ErrorCaseSpec, error) {
	spec := &ErrorCaseSpec{}
	callStr := body

	if idx := findTopLevelKeyword(body, "contains"); idx >= 0 {
		callStr = strings.TrimSpace(body[:idx])
		rest := strings.TrimSpace(body[idx+len("contains"):])
		unq, err := strconv.Unquote(rest)
		if err != nil {
			return nil, fmt.Errorf("expected quoted string after 'contains': %w", err)
		}
		spec.Contains = unq
	} else if idx := findTopLevelKeyword(body, "is"); idx >= 0 {
		callStr = strings.TrimSpace(body[:idx])
		spec.IsTarget = strings.TrimSpace(body[idx+len("is"):])
		if spec.IsTarget == "" {
			return nil, fmt.Errorf("expected error symbol after 'is'")
		}
	}

	expr, err := parser.ParseExpr(callStr)
	if err != nil {
		return nil, fmt.Errorf("parse error_case call %q: %w", callStr, err)
	}
	spec.Call = callStr
	spec.CallExpr = expr
	return spec, nil
}

func parseTableSpec(body string) (*TableSpec, error) {
	parts := splitTopLevel(body, '|')
	if len(parts) < 2 {
		return nil, fmt.Errorf("expected '<Func> | (args)->expected | ...'")
	}
	target := strings.TrimSpace(parts[0])
	if target == "" {
		return nil, fmt.Errorf("missing target function name")
	}

	spec := &TableSpec{Target: target}
	for _, rawRow := range parts[1:] {
		rowStr := strings.TrimSpace(rawRow)
		if rowStr == "" {
			continue
		}
		arrowIdx := findTopLevelSubstr(rowStr, "->")
		if arrowIdx < 0 {
			return nil, fmt.Errorf("table row %q missing '->'", rowStr)
		}
		argsRaw := strings.TrimSpace(rowStr[:arrowIdx])
		expRaw := strings.TrimSpace(rowStr[arrowIdx+2:])
		if expRaw == "" {
			return nil, fmt.Errorf("table row %q missing expected value", rowStr)
		}

		argsExprs, err := parseArgsList(argsRaw)
		if err != nil {
			return nil, fmt.Errorf("table row args %q: %w", argsRaw, err)
		}

		row := TableRow{
			ArgsRaw:     argsRaw,
			ExpectedRaw: expRaw,
			Args:        argsExprs,
		}
		switch expRaw {
		case "err":
			row.ExpectErr = true
		case "!err":
			row.ExpectNoErr = true
		default:
			expExprs, err := parseTupleOrExpr(expRaw)
			if err != nil {
				return nil, fmt.Errorf("table row expected %q: %w", expRaw, err)
			}
			row.Expected = expExprs
		}
		spec.Rows = append(spec.Rows, row)
	}
	if len(spec.Rows) == 0 {
		return nil, fmt.Errorf("table has no rows")
	}
	return spec, nil
}

func parsePropSpec(body string) (*PropSpec, error) {
	vars, predRaw, err := parseForallPrefix(body)
	if err != nil {
		return nil, err
	}
	if len(vars) == 0 {
		return nil, fmt.Errorf("prop directive requires 'forall <var> in <domain>: <predicate>'")
	}
	predExpr, err := parser.ParseExpr(predRaw)
	if err != nil {
		return nil, fmt.Errorf("parse predicate %q: %w", predRaw, err)
	}
	return &PropSpec{
		Vars:      vars,
		Predicate: predRaw,
		PredExpr:  predExpr,
	}, nil
}

func parseRoundTripSpec(body string) (*RoundTripSpec, error) {
	var vars []QuantVar
	exprRaw := body
	if strings.HasPrefix(strings.TrimSpace(body), "forall ") {
		var err error
		vars, exprRaw, err = parseForallPrefix(body)
		if err != nil {
			return nil, err
		}
	}

	expr, err := parser.ParseExpr(exprRaw)
	if err != nil {
		return nil, fmt.Errorf("parse roundtrip expr %q: %w", exprRaw, err)
	}
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return nil, fmt.Errorf("roundtrip must be of the form Outer(Inner(x)) == x")
	}
	outerCall, ok := bin.X.(*ast.CallExpr)
	if !ok || len(outerCall.Args) != 1 {
		return nil, fmt.Errorf("roundtrip lhs must be Outer(Inner(x))")
	}
	innerCall, ok := outerCall.Args[0].(*ast.CallExpr)
	if !ok || len(innerCall.Args) != 1 {
		return nil, fmt.Errorf("roundtrip lhs must be Outer(Inner(x))")
	}
	varIdent, ok := innerCall.Args[0].(*ast.Ident)
	if !ok {
		return nil, fmt.Errorf("roundtrip inner argument must be an identifier")
	}

	return &RoundTripSpec{
		Vars:      vars,
		OuterFunc: exprName(outerCall.Fun),
		InnerFunc: exprName(innerCall.Fun),
		VarName:   varIdent.Name,
		ExprRaw:   exprRaw,
		Expr:      expr,
	}, nil
}

func parseIdempotentSpec(body string) (*IdempotentSpec, error) {
	var vars []QuantVar
	exprRaw := strings.TrimSpace(body)
	if strings.HasPrefix(exprRaw, "forall ") {
		var err error
		vars, exprRaw, err = parseForallPrefix(exprRaw)
		if err != nil {
			return nil, err
		}
	}

	// Shorthand: `//syubil:idempotent Normalize`
	if !strings.Contains(exprRaw, "(") && !strings.Contains(exprRaw, "==") {
		exprRaw = fmt.Sprintf("%s(%s(x)) == %s(x)", exprRaw, exprRaw, exprRaw)
	}

	expr, err := parser.ParseExpr(exprRaw)
	if err != nil {
		return nil, fmt.Errorf("parse idempotent expr %q: %w", exprRaw, err)
	}
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return nil, fmt.Errorf("idempotent must be of the form F(F(x)) == F(x)")
	}
	outerCall, ok := bin.X.(*ast.CallExpr)
	if !ok || len(outerCall.Args) != 1 {
		return nil, fmt.Errorf("idempotent lhs must be F(F(x))")
	}
	innerCall, ok := outerCall.Args[0].(*ast.CallExpr)
	if !ok || len(innerCall.Args) != 1 {
		return nil, fmt.Errorf("idempotent lhs must be F(F(x))")
	}
	fnName := exprName(outerCall.Fun)
	if fnName == "" || fnName != exprName(innerCall.Fun) {
		return nil, fmt.Errorf("idempotent outer and inner functions must match")
	}
	varName := "x"
	if id, ok := innerCall.Args[0].(*ast.Ident); ok {
		varName = id.Name
	}

	return &IdempotentSpec{
		Vars:     vars,
		FuncName: fnName,
		VarName:  varName,
		ExprRaw:  exprRaw,
		Expr:     expr,
	}, nil
}

func parseStateMachineSpec(body string) (*StateMachineSpec, error) {
	arrowIdx := findTopLevelSubstr(body, "->")
	if arrowIdx < 0 {
		return nil, fmt.Errorf("expected '<Constructor> -> Method1,Method2,...'")
	}
	ctor := strings.TrimSpace(body[:arrowIdx])
	rest := strings.TrimSpace(body[arrowIdx+2:])
	if ctor == "" || rest == "" {
		return nil, fmt.Errorf("missing constructor or methods")
	}
	rawMethods := strings.Split(rest, ",")
	methods := make([]string, 0, len(rawMethods))
	for _, m := range rawMethods {
		m = strings.TrimSpace(m)
		if m != "" {
			methods = append(methods, m)
		}
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("state_machine requires at least one method")
	}
	return &StateMachineSpec{
		Constructor: ctor,
		Methods:     methods,
	}, nil
}

// --- helpers ---

func parseForallPrefix(body string) ([]QuantVar, string, error) {
	s := strings.TrimSpace(body)
	if !strings.HasPrefix(s, "forall ") {
		return nil, s, nil
	}
	s = strings.TrimSpace(s[len("forall "):])
	colonIdx := findTopLevelChar(s, ':')
	if colonIdx < 0 {
		return nil, "", fmt.Errorf("missing ':' after forall bindings")
	}
	bindingsRaw := strings.TrimSpace(s[:colonIdx])
	predRaw := strings.TrimSpace(s[colonIdx+1:])
	if predRaw == "" {
		return nil, "", fmt.Errorf("missing predicate after ':'")
	}

	parts := splitTopLevel(bindingsRaw, ',')
	vars := make([]QuantVar, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		inIdx := findTopLevelKeyword(part, "in")
		if inIdx < 0 {
			return nil, "", fmt.Errorf("binding %q missing 'in'", part)
		}
		varName := strings.TrimSpace(part[:inIdx])
		domRaw := strings.TrimSpace(part[inIdx+2:])
		if varName == "" || domRaw == "" {
			return nil, "", fmt.Errorf("invalid binding %q", part)
		}

		qv, err := parseDomain(varName, domRaw)
		if err != nil {
			return nil, "", err
		}
		vars = append(vars, qv)
	}
	return vars, predRaw, nil
}

func parseDomain(name, dom string) (QuantVar, error) {
	qv := QuantVar{Name: name, Step: 1}
	if strings.HasPrefix(dom, "[") && strings.HasSuffix(dom, "]") {
		inner := strings.TrimSpace(dom[1 : len(dom)-1])
		dots := strings.Index(inner, "..")
		if dots < 0 {
			return QuantVar{}, fmt.Errorf("range domain %q must use '..' (e.g. [-10..10])", dom)
		}
		loStr := strings.TrimSpace(inner[:dots])
		hiStr := strings.TrimSpace(inner[dots+2:])
		lo, err := strconv.ParseInt(loStr, 0, 64)
		if err != nil {
			return QuantVar{}, fmt.Errorf("invalid range start %q: %w", loStr, err)
		}
		hi, err := strconv.ParseInt(hiStr, 0, 64)
		if err != nil {
			return QuantVar{}, fmt.Errorf("invalid range end %q: %w", hiStr, err)
		}
		if lo > hi {
			return QuantVar{}, fmt.Errorf("range start %d > end %d", lo, hi)
		}
		qv.IsRange = true
		qv.RangeStart = lo
		qv.RangeEnd = hi
		return qv, nil
	}

	if strings.HasPrefix(dom, "{") && strings.HasSuffix(dom, "}") {
		inner := strings.TrimSpace(dom[1 : len(dom)-1])
		if inner == "" {
			return QuantVar{}, fmt.Errorf("empty set domain %q", dom)
		}
		elems := splitTopLevel(inner, ',')
		for _, el := range elems {
			el = strings.TrimSpace(el)
			if el == "" {
				continue
			}
			expr, err := parser.ParseExpr(el)
			if err != nil {
				return QuantVar{}, fmt.Errorf("invalid domain value %q: %w", el, err)
			}
			qv.ValuesRaw = append(qv.ValuesRaw, el)
			qv.Values = append(qv.Values, expr)
		}
		return qv, nil
	}

	return QuantVar{}, fmt.Errorf("unsupported domain %q (use [lo..hi] or {v1, v2, ...})", dom)
}

func parseArgsList(raw string) ([]ast.Expr, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && matchingOuterParens(s) {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return nil, nil
		}
		parts := splitTopLevel(inner, ',')
		out := make([]ast.Expr, 0, len(parts))
		for _, p := range parts {
			expr, err := parser.ParseExpr(strings.TrimSpace(p))
			if err != nil {
				return nil, err
			}
			out = append(out, expr)
		}
		return out, nil
	}
	expr, err := parser.ParseExpr(s)
	if err != nil {
		return nil, err
	}
	return []ast.Expr{expr}, nil
}

func parseTupleOrExpr(raw string) ([]ast.Expr, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && matchingOuterParens(s) {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		parts := splitTopLevel(inner, ',')
		if len(parts) > 1 {
			out := make([]ast.Expr, 0, len(parts))
			for _, p := range parts {
				expr, err := parser.ParseExpr(strings.TrimSpace(p))
				if err != nil {
					return nil, err
				}
				out = append(out, expr)
			}
			return out, nil
		}
	}
	parts := splitTopLevel(s, ',')
	if len(parts) > 1 {
		out := make([]ast.Expr, 0, len(parts))
		for _, p := range parts {
			expr, err := parser.ParseExpr(strings.TrimSpace(p))
			if err != nil {
				return nil, err
			}
			out = append(out, expr)
		}
		return out, nil
	}
	expr, err := parser.ParseExpr(s)
	if err != nil {
		return nil, err
	}
	return []ast.Expr{expr}, nil
}

func splitTopLevelComparison(s string) (string, string, string) {
	ops := []string{"==", "!=", "<=", ">=", "<", ">"}
	depth := 0
	inStr := byte(0)
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				for _, op := range ops {
					if strings.HasPrefix(s[i:], op) {
						// Avoid matching `<-` channel op when checking `<`.
						if op == "<" && i+1 < len(s) && s[i+1] == '-' {
							continue
						}
						return strings.TrimSpace(s[:i]), op, strings.TrimSpace(s[i+len(op):])
					}
				}
			}
		}
	}
	return s, "", ""
}

func splitTopLevel(s string, sep byte) []string {
	var parts []string
	depth := 0
	inStr := byte(0)
	escaped := false
	start := 0

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && ch == sep {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func findTopLevelChar(s string, target byte) int {
	depth := 0
	inStr := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && ch == target {
				return i
			}
		}
	}
	return -1
}

func findTopLevelSubstr(s, sub string) int {
	depth := 0
	inStr := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.HasPrefix(s[i:], sub) {
				return i
			}
		}
	}
	return -1
}

func findTopLevelKeyword(s, kw string) int {
	depth := 0
	inStr := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.HasPrefix(s[i:], kw) {
				beforeOK := i == 0 || s[i-1] == ' ' || s[i-1] == '\t'
				afterPos := i + len(kw)
				afterOK := afterPos == len(s) || s[afterPos] == ' ' || s[afterPos] == '\t'
				if beforeOK && afterOK {
					return i
				}
			}
		}
	}
	return -1
}

func matchingOuterParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	inStr := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inStr != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' && inStr != '`' {
				escaped = true
				continue
			}
			if ch == inStr {
				inStr = 0
			}
			continue
		}
		switch ch {
		case '"', '\'', '`':
			inStr = ch
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func exprName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		return exprName(t.X) + "." + t.Sel.Name
	default:
		return ""
	}
}

func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	return recvExprName(fn.Recv.List[0].Type)
}

func recvExprName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + recvExprName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvExprName(t.X)
	case *ast.IndexListExpr:
		return recvExprName(t.X)
	default:
		return ""
	}
}
