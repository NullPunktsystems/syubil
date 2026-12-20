// SPDX-License-Identifier: Apache-2.0

// Package logiccheck implements SYUBIL037, a zero-domain-knowledge structural
// logic, symmetry, copy-paste, and enum exhaustiveness prover for Go.
package logiccheck

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleLogicCheck is the canonical Syubil rule ID for logic, symmetry,
	// copy-paste, and enum exhaustiveness checks.
	RuleLogicCheck = "SYUBIL037"

	kindIdenticalBranches    = "logic_identical_branches"
	kindDuplicateCondition   = "logic_duplicate_condition"
	kindSelfOperation        = "logic_self_operation"
	kindCopyPasteSymmetry    = "logic_copypaste_symmetry"
	kindNonExhaustiveEnum    = "logic_non_exhaustive_enum"
	kindLostReceiverMutation = "logic_lost_receiver_mutation"
	kindDeadStructField      = "logic_dead_struct_field"
	kindImpossibleRange      = "logic_impossible_range"
)

// AllRuleIDs returns all rule IDs implemented by pkg/logiccheck.
func AllRuleIDs() []string {
	return []string{RuleLogicCheck}
}

// Options configures pkg/logiccheck.
type Options struct {
	Enabled  map[string]bool
	Disabled map[string]bool
}

// RuleEnabled reports whether ruleID should be checked under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		if v, ok := o.Enabled[ruleID]; ok {
			return v
		}
	}
	return true
}

// CheckSources analyzes in-memory Go files belonging to pkgName.
func CheckSources(pkgName string, files map[string]string, opts Options) ([]report.Finding, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("logiccheck: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all non-test Go packages under dir.
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	pkgDirs := make(map[string][]string)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && p != dir) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			parent := filepath.Dir(p)
			pkgDirs[parent] = append(pkgDirs[parent], p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("logiccheck: walk %s: %w", dir, err)
	}

	dirs := make([]string, 0, len(pkgDirs))
	for d := range pkgDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var all []report.Finding
	for _, d := range dirs {
		files := pkgDirs[d]
		sort.Strings(files)
		fset := token.NewFileSet()
		var parsed []*ast.File
		pkgName := ""
		for _, fp := range files {
			src, rerr := os.ReadFile(fp)
			if rerr != nil {
				return nil, fmt.Errorf("logiccheck: read %s: %w", fp, rerr)
			}
			af, perr := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if perr != nil {
				continue
			}
			if pkgName == "" && af.Name != nil {
				pkgName = af.Name.Name
			}
			parsed = append(parsed, af)
		}
		if len(parsed) > 0 {
			all = append(all, CheckFiles(fset, pkgName, parsed, opts)...)
		}
	}
	sortFindings(all)
	return all, nil
}

// CheckFiles analyzes parsed AST files belonging to one Go package.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if len(files) == 0 || !opts.RuleEnabled(RuleLogicCheck) {
		return nil
	}
	var findings []report.Finding

	// Per-function AST logic checks.
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnName := funcDisplayName(fn)
			floatVars := collectFloatVars(fn)
			findings = append(findings, checkFuncLogic(fset, pkgName, fnName, fn.Body, floatVars)...)
		}
	}

	// Package-level structural checks.
	findings = append(findings, checkEnumExhaustiveness(fset, pkgName, files)...)
	findings = append(findings, checkLostReceiverMutations(fset, pkgName, files)...)
	findings = append(findings, checkDeadStructFields(fset, pkgName, files)...)

	sortFindings(findings)
	return findings
}

func checkFuncLogic(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt, floatVars map[string]bool) []report.Finding {
	var out []report.Finding
	visitedIf := make(map[*ast.IfStmt]bool)

	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.IfStmt:
			if !visitedIf[x] {
				out = append(out, checkIfChain(fset, pkgName, fnName, x, visitedIf)...)
			}
		case *ast.SwitchStmt:
			out = append(out, checkSwitchDuplicates(fset, pkgName, fnName, x)...)
		case *ast.AssignStmt:
			if x.Tok == token.ASSIGN && len(x.Lhs) == len(x.Rhs) {
				for i := range x.Lhs {
					lStr := renderNode(x.Lhs[i])
					rStr := renderNode(x.Rhs[i])
					if lStr != "" && lStr != "_" && lStr == rStr {
						out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindSelfOperation,
							report.StatusFailed, report.SeverityError,
							fmt.Sprintf("self-assignment %s = %s has no effect", lStr, rStr),
							"Remove the redundant assignment or fix the intended variable name."))
					}
				}
			}
		case *ast.BinaryExpr:
			out = append(out, checkBinaryLogic(fset, pkgName, fnName, x, floatVars)...)
			out = append(out, checkBitwiseAndShift(fset, pkgName, fnName, x)...)
		}
		return true
	})

	return out
}

func checkIfChain(fset *token.FileSet, pkgName, fnName string, root *ast.IfStmt, visited map[*ast.IfStmt]bool) []report.Finding {
	var out []report.Finding
	seenConds := make(map[string]bool)

	cur := root
	for cur != nil {
		visited[cur] = true
		// Duplicate condition in if / else if chain (only when no Init shadows state).
		if cur.Init == nil && cur.Cond != nil && !exprHasSideEffects(cur.Cond) {
			cStr := renderNode(cur.Cond)
			if cStr != "" {
				if seenConds[cStr] {
					out = append(out, makeFinding(fset, pkgName, fnName, cur.Cond.Pos(), kindDuplicateCondition,
						report.StatusFailed, report.SeverityError,
						fmt.Sprintf("duplicate condition %q in if/else-if chain; branch is unreachable", cStr),
						"Remove the duplicate branch or fix the intended condition."))
				}
				seenConds[cStr] = true
			}
		}

		// Identical if / else branches.
		if eb, ok := cur.Else.(*ast.BlockStmt); ok && len(cur.Body.List) > 0 && len(eb.List) > 0 {
			thenStr := renderNode(cur.Body)
			elseStr := renderNode(eb)
			if thenStr != "" && thenStr == elseStr {
				out = append(out, makeFinding(fset, pkgName, fnName, cur.Pos(), kindIdenticalBranches,
					report.StatusFailed, report.SeverityError,
					"if and else branches have identical bodies",
					"Fix the intended logic difference between branches or simplify the conditional."))
			}
		}

		if nextIf, ok := cur.Else.(*ast.IfStmt); ok {
			cur = nextIf
		} else {
			break
		}
	}
	return out
}

func checkSwitchDuplicates(fset *token.FileSet, pkgName, fnName string, sw *ast.SwitchStmt) []report.Finding {
	if sw.Body == nil {
		return nil
	}
	var out []report.Finding
	seen := make(map[string]bool)
	for _, stmt := range sw.Body.List {
		cc, ok := stmt.(*ast.CaseClause)
		if !ok {
			continue
		}
		for _, expr := range cc.List {
			if exprHasSideEffects(expr) {
				continue
			}
			s := renderNode(expr)
			if s == "" {
				continue
			}
			if seen[s] {
				out = append(out, makeFinding(fset, pkgName, fnName, expr.Pos(), kindDuplicateCondition,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("duplicate switch case condition %q", s),
					"Remove or correct the duplicate case expression."))
			}
			seen[s] = true
		}
	}
	return out
}

func checkBinaryLogic(fset *token.FileSet, pkgName, fnName string, be *ast.BinaryExpr, floatVars map[string]bool) []report.Finding {
	var out []report.Finding

	// 1. Self-comparison (x == x, x != x, x < x, x <= x, x > x, x >= x).
	switch be.Op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		if !exprHasSideEffects(be.X) && !exprHasSideEffects(be.Y) {
			lStr := renderNode(be.X)
			rStr := renderNode(be.Y)
			if lStr != "" && lStr == rStr {
				// Allow idiomatic NaN check `x != x` or `x == x` on float variables.
				if (be.Op == token.NEQ || be.Op == token.EQL) && isLikelyFloatExpr(be.X, floatVars) {
					return nil
				}
				out = append(out, makeFinding(fset, pkgName, fnName, be.Pos(), kindSelfOperation,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("self-comparison %s %s %s is always constant", lStr, be.Op.String(), rStr),
					"Compare distinct operands or replace with the intended constant."))
			}
		}
		return out
	}

	// 2. Boolean operators: redundant, contradictory, impossible ranges, and copy-paste symmetry.
	if be.Op == token.LAND || be.Op == token.LOR {
		if !exprHasSideEffects(be.X) && !exprHasSideEffects(be.Y) {
			lStr := renderNode(be.X)
			rStr := renderNode(be.Y)
			if lStr != "" && lStr == rStr {
				out = append(out, makeFinding(fset, pkgName, fnName, be.Pos(), kindSelfOperation,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("redundant boolean operand: %s %s %s", lStr, be.Op.String(), rStr),
					"Remove the duplicated operand or fix the copy-paste typo."))
				return out
			}
			if isNegationPair(be.X, be.Y) {
				kindDesc := "always false"
				if be.Op == token.LOR {
					kindDesc = "always true"
				}
				out = append(out, makeFinding(fset, pkgName, fnName, be.Pos(), kindSelfOperation,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("contradictory/tautological boolean expression %s %s %s is %s", lStr, be.Op.String(), rStr, kindDesc),
					"Fix the boolean condition."))
				return out
			}
		}

		// Impossible or tautological numeric range check on same variable.
		if f, ok := checkRangePair(fset, pkgName, fnName, be); ok {
			out = append(out, f)
			return out
		}

		// Copy-paste symmetry check: a.X == b.X && a.Y == b.X
		if f, ok := checkCopyPasteSymmetry(fset, pkgName, fnName, be); ok {
			out = append(out, f)
		}
	}

	return out
}

func checkRangePair(fset *token.FileSet, pkgName, fnName string, be *ast.BinaryExpr) (report.Finding, bool) {
	lb, lok := be.X.(*ast.BinaryExpr)
	rb, rok := be.Y.(*ast.BinaryExpr)
	if !lok || !rok {
		return report.Finding{}, false
	}
	lv, lop, lnum, lvalid := parseVarConstCmp(lb)
	rv, rop, rnum, rvalid := parseVarConstCmp(rb)
	if !lvalid || !rvalid || lv != rv {
		return report.Finding{}, false
	}

	if be.Op == token.LAND {
		// x == a && x == b (a != b)
		if lop == token.EQL && rop == token.EQL && lnum != rnum {
			return makeFinding(fset, pkgName, fnName, be.Pos(), kindImpossibleRange,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("impossible condition: %s cannot equal both %d and %d", lv, lnum, rnum),
				"Use || instead of && or fix the comparison bounds."), true
		}
		// x < lo && x > hi where lo <= hi (or <= / >= variants)
		if isImpossibleAndBounds(lop, lnum, rop, rnum) || isImpossibleAndBounds(rop, rnum, lop, lnum) {
			return makeFinding(fset, pkgName, fnName, be.Pos(), kindImpossibleRange,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("impossible range check on %s: %s", lv, renderNode(be)),
				"Check whether || was intended instead of && or whether the bounds are inverted."), true
		}
	}

	if be.Op == token.LOR {
		// x > lo || x < hi where lo < hi is always true for all integers.
		if isTautologicalOrBounds(lop, lnum, rop, rnum) || isTautologicalOrBounds(rop, rnum, lop, lnum) {
			return makeFinding(fset, pkgName, fnName, be.Pos(), kindImpossibleRange,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("tautological range check on %s (always true): %s", lv, renderNode(be)),
				"Check whether && was intended instead of || or whether the bounds are inverted."), true
		}
	}

	return report.Finding{}, false
}

func isImpossibleAndBounds(op1 token.Token, n1 int64, op2 token.Token, n2 int64) bool {
	// op1 bounds upper (x < n1 or x <= n1), op2 bounds lower (x > n2 or x >= n2).
	var maxVal int64
	switch op1 {
	case token.LSS:
		maxVal = n1 - 1
	case token.LEQ:
		maxVal = n1
	default:
		return false
	}
	var minVal int64
	switch op2 {
	case token.GTR:
		minVal = n2 + 1
	case token.GEQ:
		minVal = n2
	default:
		return false
	}
	return maxVal < minVal
}

func isTautologicalOrBounds(op1 token.Token, n1 int64, op2 token.Token, n2 int64) bool {
	// Require strictly overlapping bounds (n1 > n2) so float checks like
	// `alpha <= 0 || alpha >= 1` are never misclassified as integer tautologies.
	if op1 != token.LSS && op1 != token.LEQ {
		return false
	}
	if op2 != token.GTR && op2 != token.GEQ {
		return false
	}
	if op1 == token.LEQ && op2 == token.GEQ {
		return n1 >= n2
	}
	return n1 > n2
}

func parseVarConstCmp(be *ast.BinaryExpr) (string, token.Token, int64, bool) {
	switch be.Op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
	default:
		return "", token.ILLEGAL, 0, false
	}
	if n, ok := parseIntConst(be.Y); ok && !exprHasSideEffects(be.X) {
		v := renderNode(be.X)
		if v != "" {
			return v, be.Op, n, true
		}
	}
	if n, ok := parseIntConst(be.X); ok && !exprHasSideEffects(be.Y) {
		v := renderNode(be.Y)
		if v != "" {
			return v, flipCmpOp(be.Op), n, true
		}
	}
	return "", token.ILLEGAL, 0, false
}

func flipCmpOp(op token.Token) token.Token {
	switch op {
	case token.LSS:
		return token.GTR
	case token.LEQ:
		return token.GEQ
	case token.GTR:
		return token.LSS
	case token.GEQ:
		return token.LEQ
	default:
		return op
	}
}

func parseIntConst(e ast.Expr) (int64, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, err := strconv.ParseInt(x.Value, 0, 64)
			return v, err == nil
		}
	case *ast.UnaryExpr:
		if x.Op == token.SUB {
			if v, ok := parseIntConst(x.X); ok {
				return -v, true
			}
		}
	}
	return 0, false
}

// checkCopyPasteSymmetry flags `a.X == b.X && a.Y == b.X` where one side varies
// the field while the paired side repeats the same field on the same base.
func checkCopyPasteSymmetry(fset *token.FileSet, pkgName, fnName string, be *ast.BinaryExpr) (report.Finding, bool) {
	lb, lok := be.X.(*ast.BinaryExpr)
	rb, rok := be.Y.(*ast.BinaryExpr)
	if !lok || !rok || lb.Op != rb.Op {
		return report.Finding{}, false
	}
	if lb.Op != token.EQL && lb.Op != token.NEQ {
		return report.Finding{}, false
	}
	l1Base, l1Field, ok1 := splitSelector(lb.X)
	r1Base, r1Field, ok2 := splitSelector(lb.Y)
	l2Base, l2Field, ok3 := splitSelector(rb.X)
	r2Base, r2Field, ok4 := splitSelector(rb.Y)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return report.Finding{}, false
	}
	if l1Base == r1Base || l1Base != l2Base || r1Base != r2Base {
		return report.Finding{}, false
	}
	// Pattern: a.X == b.X && a.Y == b.X (first pair matched fields, second pair repeated b.X).
	if l1Field == r1Field && l2Field != l1Field && r2Field == r1Field {
		return makeFinding(fset, pkgName, fnName, rb.Pos(), kindCopyPasteSymmetry,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("copy-paste symmetry bug: %s.%s compared with %s.%s after %s.%s == %s.%s",
				l2Base, l2Field, r2Base, r2Field, l1Base, l1Field, r1Base, r1Field),
			fmt.Sprintf("Did you mean %s.%s %s %s.%s?", l2Base, l2Field, rb.Op.String(), r2Base, l2Field)), true
	}
	// Mirror pattern: a.X == b.X && a.X == b.Y
	if l1Field == r1Field && r2Field != r1Field && l2Field == l1Field {
		return makeFinding(fset, pkgName, fnName, rb.Pos(), kindCopyPasteSymmetry,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("copy-paste symmetry bug: %s.%s compared with %s.%s after %s.%s == %s.%s",
				l2Base, l2Field, r2Base, r2Field, l1Base, l1Field, r1Base, r1Field),
			fmt.Sprintf("Did you mean %s.%s %s %s.%s?", l2Base, r2Field, rb.Op.String(), r2Base, r2Field)), true
	}
	return report.Finding{}, false
}

func splitSelector(e ast.Expr) (string, string, bool) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", "", false
	}
	base := renderNode(sel.X)
	if base == "" {
		return "", "", false
	}
	return base, sel.Sel.Name, true
}

func isNegationPair(a, b ast.Expr) bool {
	if ua, ok := a.(*ast.UnaryExpr); ok && ua.Op == token.NOT {
		if renderNode(ua.X) == renderNode(b) {
			return true
		}
	}
	if ub, ok := b.(*ast.UnaryExpr); ok && ub.Op == token.NOT {
		if renderNode(ub.X) == renderNode(a) {
			return true
		}
	}
	return false
}

func exprHasSideEffects(e ast.Expr) bool {
	has := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			// Allow pure builtin len/cap calls in condition comparisons.
			if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
				return true
			}
			has = true
			return false
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				has = true
				return false
			}
		}
		return true
	})
	return has
}

func collectFloatVars(fn *ast.FuncDecl) map[string]bool {
	res := make(map[string]bool)
	if fn.Type != nil && fn.Type.Params != nil {
		for _, p := range fn.Type.Params.List {
			if isFloatTypeExpr(p.Type) {
				for _, nm := range p.Names {
					res[nm.Name] = true
				}
			}
		}
	}
	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				if isFloatTypeExpr(x.Type) {
					for _, nm := range x.Names {
						res[nm.Name] = true
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range x.Rhs {
					if i < len(x.Lhs) && isFloatLiteralOrCast(rhs) {
						if id, ok := x.Lhs[i].(*ast.Ident); ok {
							res[id.Name] = true
						}
					}
				}
			}
			return true
		})
	}
	return res
}

func isFloatTypeExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && (id.Name == "float32" || id.Name == "float64")
}

func isFloatLiteralOrCast(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.FLOAT
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "float32" || id.Name == "float64") {
			return true
		}
	}
	return false
}

func isLikelyFloatExpr(e ast.Expr, floatVars map[string]bool) bool {
	if id, ok := e.(*ast.Ident); ok {
		return floatVars[id.Name]
	}
	return isFloatLiteralOrCast(e)
}

func renderNode(n ast.Node) string {
	if n == nil {
		return ""
	}
	var buf bytes.Buffer
	fset := token.NewFileSet()
	if err := format.Node(&buf, fset, n); err != nil {
		return ""
	}
	return strings.TrimSpace(buf.String())
}

func makeFinding(fset *token.FileSet, pkg, fn string, pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string) report.Finding {
	f := report.Finding{
		RuleID:     RuleLogicCheck,
		Kind:       kind,
		Status:     status,
		Severity:   sev,
		Package:    pkg,
		Function:   fn,
		Message:    msg,
		Suggestion: sugg,
	}
	if fset != nil && pos.IsValid() {
		p := fset.Position(pos)
		f.File = p.Filename
		f.Line = p.Line
		f.Col = p.Column
	}
	return f
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return ""
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		if rt := typeBaseName(fn.Recv.List[0].Type); rt != "" {
			return rt + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func typeBaseName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return typeBaseName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return typeBaseName(t.X)
	case *ast.IndexListExpr:
		return typeBaseName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return ""
	}
}
