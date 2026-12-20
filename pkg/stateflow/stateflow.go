// SPDX-License-Identifier: Apache-2.0

// Package stateflow implements SYUBIL040, a general zero-special-code CFG
// dataflow anomaly prover for Go. It detects:
//   - use-before-nil-check (dereferencing p.X then checking if p == nil),
//   - overwritten unchecked err (err = a(); err = b() without checking err),
//   - single-iteration loops (unconditional break/return on first pass),
//   - truncating integer division cast to float (float64(a / b)),
//   - defer-shadowed named return err (defer func() { err := ... }()), and
//   - loop-index skip on in-place slice shrink without i--.
package stateflow

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleStateflow is the canonical Syubil rule ID for CFG dataflow anomalies.
	RuleStateflow = "SYUBIL040"

	kindUseBeforeNilCheck    = "stateflow_use_before_nil_check"
	kindOverwrittenErr       = "stateflow_overwritten_err"
	kindSingleIterLoop       = "stateflow_single_iter_loop"
	kindTruncatingIntDiv     = "stateflow_truncating_int_div"
	kindDeferShadowedReturn  = "stateflow_defer_shadowed_return"
	kindLoopIndexSliceShrink = "stateflow_loop_index_slice_shrink"
)

// AllRuleIDs returns all rule IDs implemented by pkg/stateflow.
func AllRuleIDs() []string {
	return []string{RuleStateflow}
}

// Options configures pkg/stateflow.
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
			return nil, fmt.Errorf("stateflow: parse %s: %w", name, err)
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
		return nil, fmt.Errorf("stateflow: walk %s: %w", dir, err)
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
				return nil, fmt.Errorf("stateflow: read %s: %w", fp, rerr)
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
	if len(files) == 0 || !opts.RuleEnabled(RuleStateflow) {
		return nil
	}
	var findings []report.Finding
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			findings = append(findings, analyzeFunc(fset, pkgName, fn)...)
		}
	}
	sortFindings(findings)
	return findings
}

func analyzeFunc(fset *token.FileSet, pkgName string, fn *ast.FuncDecl) []report.Finding {
	fnName := funcDisplayName(fn)
	var out []report.Finding

	namedErrReturns := collectNamedErrReturns(fn)
	intVars, ptrVars := collectLocalTypes(fn)

	// 1. Block-level sequential checks: use-before-nil-check, overwritten err,
	//    single-iteration loops, defer-shadowed named return, loop-index slice shrink.
	var walkBlock func(stmts []ast.Stmt)
	walkBlock = func(stmts []ast.Stmt) {
		// Track pointer vars dereferenced in this straight-line block before any reassignment.
		derefPos := make(map[string]token.Pos)
		// Track error vars assigned and not yet read/checked.
		uncheckedErrPos := make(map[string]token.Pos)

		for _, stmt := range stmts {
			// Check for defer-shadowed named return err.
			if ds, ok := stmt.(*ast.DeferStmt); ok && len(namedErrReturns) > 0 && ds.Call != nil {
				if fl, ok := ds.Call.Fun.(*ast.FuncLit); ok && fl.Body != nil {
					out = append(out, checkDeferShadowedReturn(fset, pkgName, fnName, fl.Body, namedErrReturns)...)
				}
			}

			// Check if this statement is `if p == nil` or `if p != nil` after `p` was already dereferenced.
			if ifs, ok := stmt.(*ast.IfStmt); ok && ifs.Init == nil && ifs.Cond != nil {
				if checkedVar, isNilCmp := extractDirectNilCheckVar(ifs.Cond); isNilCmp {
					if prevPos, wasDerefed := derefPos[checkedVar]; wasDerefed {
						prevLine := 0
						if fset != nil && prevPos.IsValid() {
							prevLine = fset.Position(prevPos).Line
						}
						out = append(out, makeFinding(fset, pkgName, fnName, ifs.Cond.Pos(), kindUseBeforeNilCheck,
							report.StatusFailed, report.SeverityError,
							fmt.Sprintf("pointer %q is checked against nil here after already being dereferenced on line %d", checkedVar, prevLine),
							fmt.Sprintf("Move the nil check for %q before its first dereference.", checkedVar)))
						delete(derefPos, checkedVar)
					}
				}
			}

			// Check overwritten unchecked err on AssignStmt.
			if as, ok := stmt.(*ast.AssignStmt); ok {
				// First, any RHS read clears uncheckedErrPos for vars read on RHS.
				for _, rhs := range as.Rhs {
					clearMentionedVars(rhs, uncheckedErrPos)
				}
				// Check LHS writes.
				for _, lhs := range as.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || id.Name == "_" {
						continue
					}
					// Reassignment invalidates prior dereference tracking for this var.
					delete(derefPos, id.Name)

					if isErrVarName(id.Name) {
						// Only flag if previous assignment was an unchecked call result and this is another assignment.
						if prevPos, hadUnchecked := uncheckedErrPos[id.Name]; hadUnchecked {
							// Ignore `err = nil` reset if not overwriting a real call? No, overwriting unchecked err with anything loses it.
							prevLine := 0
							if fset != nil && prevPos.IsValid() {
								prevLine = fset.Position(prevPos).Line
							}
							out = append(out, makeFinding(fset, pkgName, fnName, as.Pos(), kindOverwrittenErr,
								report.StatusFailed, report.SeverityError,
								fmt.Sprintf("error variable %q assigned on line %d is overwritten here without being checked", id.Name, prevLine),
								fmt.Sprintf("Check `if %s != nil` before overwriting %q.", id.Name, id.Name)))
						}
						if rhsHasCall(as.Rhs) {
							uncheckedErrPos[id.Name] = as.Pos()
						} else {
							delete(uncheckedErrPos, id.Name)
						}
					}
				}
			} else {
				// Any non-assign statement that mentions an err var counts as reading/checking it.
				clearMentionedVarsInStmt(stmt, uncheckedErrPos)
			}

			// Record pointer dereferences directly in this statement (not inside nested branches).
			recordDirectPtrDerefs(stmt, ptrVars, derefPos)

			// Check truncating integer division cast to float in direct expressions.
			out = append(out, checkTruncatingIntDivInStmt(fset, pkgName, fnName, stmt, intVars)...)

			// Recurse into sub-blocks + loop-specific checks.
			switch s := stmt.(type) {
			case *ast.IfStmt:
				walkBlock(s.Body.List)
				if eb, ok := s.Else.(*ast.BlockStmt); ok {
					walkBlock(eb.List)
				} else if ei, ok := s.Else.(*ast.IfStmt); ok {
					walkBlock([]ast.Stmt{ei})
				}
			case *ast.ForStmt:
				if fnd, hit := checkSingleIterLoop(fset, pkgName, fnName, s.Pos(), s.Body); hit {
					out = append(out, fnd)
				}
				if fnd, hit := checkLoopIndexSliceShrink(fset, pkgName, fnName, s); hit {
					out = append(out, fnd)
				}
				walkBlock(s.Body.List)
			case *ast.RangeStmt:
				if fnd, hit := checkSingleIterLoop(fset, pkgName, fnName, s.Pos(), s.Body); hit {
					out = append(out, fnd)
				}
				walkBlock(s.Body.List)
			case *ast.SwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.TypeSwitchStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.SelectStmt:
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CommClause); ok {
						walkBlock(cc.Body)
					}
				}
			case *ast.BlockStmt:
				walkBlock(s.List)
			}
		}
	}

	walkBlock(fn.Body.List)
	out = append(out, checkLostOuterShadowing(fset, pkgName, fnName, fn)...)
	out = append(out, checkUncheckedIndexNeg1(fset, pkgName, fnName, fn.Body)...)
	out = append(out, checkMismatchedLockUnlock(fset, pkgName, fnName, fn.Body)...)
	return out
}

func checkSingleIterLoop(fset *token.FileSet, pkgName, fnName string, loopPos token.Pos, body *ast.BlockStmt) (report.Finding, bool) {
	if body == nil || len(body.List) == 0 {
		return report.Finding{}, false
	}
	// If the loop body contains any `continue`, it can iterate more than once.
	hasContinue := false
	ast.Inspect(body, func(n ast.Node) bool {
		if hasContinue {
			return false
		}
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
			return false
		case *ast.BranchStmt:
			if x.Tok == token.CONTINUE {
				hasContinue = true
				return false
			}
		}
		return true
	})
	if hasContinue {
		return report.Finding{}, false
	}

	last := body.List[len(body.List)-1]
	switch s := last.(type) {
	case *ast.ReturnStmt:
		return makeFinding(fset, pkgName, fnName, loopPos, kindSingleIterLoop,
			report.StatusWarning, report.SeverityWarning,
			"loop unconditionally returns on the first iteration (no continue statement)",
			"Verify whether the return belongs inside a conditional or after the loop."), true
	case *ast.BranchStmt:
		if s.Tok == token.BREAK && s.Label == nil {
			return makeFinding(fset, pkgName, fnName, loopPos, kindSingleIterLoop,
				report.StatusWarning, report.SeverityWarning,
				"loop unconditionally breaks on the first iteration (no continue statement)",
				"Verify whether the break belongs inside a conditional."), true
		}
	}
	return report.Finding{}, false
}

func checkLoopIndexSliceShrink(fset *token.FileSet, pkgName, fnName string, loop *ast.ForStmt) (report.Finding, bool) {
	// Match `for i := 0; i < len(s); i++`
	if loop.Init == nil || loop.Cond == nil || loop.Post == nil || loop.Body == nil {
		return report.Finding{}, false
	}
	inc, ok := loop.Post.(*ast.IncDecStmt)
	if !ok || inc.Tok != token.INC {
		return report.Finding{}, false
	}
	idxID, ok := inc.X.(*ast.Ident)
	if !ok {
		return report.Finding{}, false
	}
	idxName := idxID.Name

	// Cond should compare idxName < len(sliceName)
	be, ok := loop.Cond.(*ast.BinaryExpr)
	if !ok || be.Op != token.LSS {
		return report.Finding{}, false
	}
	lhsID, ok := be.X.(*ast.Ident)
	if !ok || lhsID.Name != idxName {
		return report.Finding{}, false
	}
	lenCall, ok := be.Y.(*ast.CallExpr)
	if !ok || len(lenCall.Args) != 1 {
		return report.Finding{}, false
	}
	lenFn, ok := lenCall.Fun.(*ast.Ident)
	if !ok || lenFn.Name != "len" {
		return report.Finding{}, false
	}
	sliceID, ok := lenCall.Args[0].(*ast.Ident)
	if !ok {
		return report.Finding{}, false
	}
	sliceName := sliceID.Name

	// Look for `s = append(s[:i], s[i+1:]...)` inside loop.Body without `i--`.
	var shrinkPos token.Pos
	hasIdxDec := false

	ast.Inspect(loop.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IncDecStmt:
			if x.Tok == token.DEC {
				if id, ok := x.X.(*ast.Ident); ok && id.Name == idxName {
					hasIdxDec = true
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == idxName && (x.Tok == token.SUB_ASSIGN || x.Tok == token.ASSIGN) {
					hasIdxDec = true
				}
			}
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if lhsID, ok := x.Lhs[0].(*ast.Ident); ok && lhsID.Name == sliceName {
					if isSliceDeleteAtIndex(x.Rhs[0], sliceName, idxName) {
						shrinkPos = x.Pos()
					}
				}
			}
		}
		return true
	})

	if shrinkPos.IsValid() && !hasIdxDec {
		return makeFinding(fset, pkgName, fnName, shrinkPos, kindLoopIndexSliceShrink,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("deleting element %s[%s] inside ascending loop without decrementing %s skips the next element", sliceName, idxName, idxName),
			fmt.Sprintf("Decrement %s-- after shrinking %s, iterate backwards, or filter in-place.", idxName, sliceName)), true
	}
	return report.Finding{}, false
}

func isSliceDeleteAtIndex(rhs ast.Expr, sliceName, idxName string) bool {
	ce, ok := rhs.(*ast.CallExpr)
	if !ok || len(ce.Args) != 2 || !ce.Ellipsis.IsValid() {
		return false
	}
	fnID, ok := ce.Fun.(*ast.Ident)
	if !ok || fnID.Name != "append" {
		return false
	}
	se1, ok1 := ce.Args[0].(*ast.SliceExpr)
	se2, ok2 := ce.Args[1].(*ast.SliceExpr)
	if !ok1 || !ok2 {
		return false
	}
	s1, ok1 := se1.X.(*ast.Ident)
	s2, ok2 := se2.X.(*ast.Ident)
	if !ok1 || !ok2 || s1.Name != sliceName || s2.Name != sliceName {
		return false
	}
	// s[:i] and s[i+1:]
	if se1.High == nil || se2.Low == nil {
		return false
	}
	hiID, ok := se1.High.(*ast.Ident)
	if !ok || hiID.Name != idxName {
		return false
	}
	return exprMentionsIdent(se2.Low, idxName)
}

func checkDeferShadowedReturn(fset *token.FileSet, pkgName, fnName string, deferBody *ast.BlockStmt, namedErrs map[string]bool) []report.Finding {
	var out []report.Finding
	ast.Inspect(deferBody, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.DEFINE {
			return true
		}
		for _, lhs := range as.Lhs {
			if id, ok := lhs.(*ast.Ident); ok && namedErrs[id.Name] {
				out = append(out, makeFinding(fset, pkgName, fnName, id.Pos(), kindDeferShadowedReturn,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("deferred closure shadows named return %q with :=; outer return value is not updated", id.Name),
					fmt.Sprintf("Assign to the outer %q with `=` (or assign conditionally if %s == nil) instead of `:=`.", id.Name, id.Name)))
			}
		}
		return true
	})
	return out
}

func checkTruncatingIntDivInStmt(fset *token.FileSet, pkgName, fnName string, stmt ast.Stmt, intVars map[string]bool) []report.Finding {
	var out []report.Finding
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt, *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if len(x.Args) != 1 {
				return true
			}
			fnID, ok := x.Fun.(*ast.Ident)
			if !ok || (fnID.Name != "float64" && fnID.Name != "float32") {
				return true
			}
			be, ok := unwrapParens(x.Args[0]).(*ast.BinaryExpr)
			if !ok || be.Op != token.QUO {
				return true
			}
			if isKnownIntExpr(be.X, intVars) && isKnownIntExpr(be.Y, intVars) {
				out = append(out, makeFinding(fset, pkgName, fnName, x.Pos(), kindTruncatingIntDiv,
					report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("%s(...) wraps integer division, truncating the fractional part before converting to float", fnID.Name),
					fmt.Sprintf("Convert at least one operand before dividing: `%s(a) / %s(b)`.", fnID.Name, fnID.Name)))
			}
		}
		return true
	})
	return out
}

func unwrapParens(e ast.Expr) ast.Expr {
	for {
		pe, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = pe.X
	}
}

func isKnownIntExpr(e ast.Expr, intVars map[string]bool) bool {
	switch x := unwrapParens(e).(type) {
	case *ast.BasicLit:
		return x.Kind == token.INT
	case *ast.Ident:
		return intVars[x.Name]
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok {
			return id.Name == "len" || id.Name == "cap" || isIntTypeName(id.Name)
		}
	}
	return false
}

func isIntTypeName(name string) bool {
	switch name {
	case "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune":
		return true
	}
	return false
}

func collectNamedErrReturns(fn *ast.FuncDecl) map[string]bool {
	out := make(map[string]bool)
	if fn.Type == nil || fn.Type.Results == nil {
		return out
	}
	for _, res := range fn.Type.Results.List {
		if id, ok := res.Type.(*ast.Ident); ok && id.Name == "error" {
			for _, nm := range res.Names {
				if nm.Name != "_" {
					out[nm.Name] = true
				}
			}
		}
	}
	return out
}

func collectLocalTypes(fn *ast.FuncDecl) (intVars map[string]bool, ptrVars map[string]bool) {
	intVars = make(map[string]bool)
	ptrVars = make(map[string]bool)

	addFieldList := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			switch t := f.Type.(type) {
			case *ast.Ident:
				if isIntTypeName(t.Name) {
					for _, nm := range f.Names {
						intVars[nm.Name] = true
					}
				}
			case *ast.StarExpr:
				for _, nm := range f.Names {
					ptrVars[nm.Name] = true
				}
			}
		}
	}
	addFieldList(fn.Recv)
	if fn.Type != nil {
		addFieldList(fn.Type.Params)
		addFieldList(fn.Type.Results)
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			if id, ok := x.Type.(*ast.Ident); ok && isIntTypeName(id.Name) {
				for _, nm := range x.Names {
					intVars[nm.Name] = true
				}
			} else if _, ok := x.Type.(*ast.StarExpr); ok {
				for _, nm := range x.Names {
					ptrVars[nm.Name] = true
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if i >= len(x.Lhs) {
					continue
				}
				id, ok := x.Lhs[i].(*ast.Ident)
				if !ok {
					continue
				}
				if isKnownIntExpr(rhs, intVars) {
					intVars[id.Name] = true
				}
			}
		}
		return true
	})
	return intVars, ptrVars
}

func recordDirectPtrDerefs(stmt ast.Stmt, ptrVars map[string]bool, derefPos map[string]token.Pos) {
	if stmt == nil {
		return
	}
	// Do not walk into declarations' type expressions (e.g. `var filter *filter`
	// has a *ast.StarExpr in ValueSpec.Type which is a type, not a dereference).
	if ds, ok := stmt.(*ast.DeclStmt); ok {
		if gd, ok := ds.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						recordDirectPtrDerefsInExpr(val, ptrVars, derefPos)
					}
				}
			}
		}
		return
	}
	// If an IfStmt condition already guards a pointer against nil (e.g.
	// `if c != nil && c.Store != nil`), skip recording guarded vars as unguarded derefs.
	var nilGuardedInCond map[string]bool
	if ifs, ok := stmt.(*ast.IfStmt); ok && ifs.Cond != nil {
		nilGuardedInCond = extractNilGuardedVars(ifs.Cond)
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt, *ast.FuncLit,
			*ast.TypeSpec, *ast.FuncType, *ast.ArrayType, *ast.MapType, *ast.ChanType,
			*ast.StructType, *ast.InterfaceType:
			return false
		case *ast.ValueSpec:
			for _, val := range x.Values {
				recordDirectPtrDerefsInExpr(val, ptrVars, derefPos)
			}
			return false
		case *ast.TypeAssertExpr:
			recordDirectPtrDerefsInExpr(x.X, ptrVars, derefPos)
			return false
		case *ast.CompositeLit:
			for _, elt := range x.Elts {
				recordDirectPtrDerefsInExpr(elt, ptrVars, derefPos)
			}
			return false
		case *ast.StarExpr:
			if id, ok := x.X.(*ast.Ident); ok && ptrVars[id.Name] && !nilGuardedInCond[id.Name] {
				if _, exists := derefPos[id.Name]; !exists {
					derefPos[id.Name] = x.Pos()
				}
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && ptrVars[id.Name] && !nilGuardedInCond[id.Name] {
				if _, exists := derefPos[id.Name]; !exists {
					derefPos[id.Name] = x.Pos()
				}
			}
		}
		return true
	})
}

func extractNilGuardedVars(cond ast.Expr) map[string]bool {
	var guarded map[string]bool
	ast.Inspect(cond, func(n ast.Node) bool {
		if be, ok := n.(*ast.BinaryExpr); ok && (be.Op == token.NEQ || be.Op == token.EQL) {
			if name, ok := extractDirectNilCheckVar(be); ok {
				if guarded == nil {
					guarded = make(map[string]bool)
				}
				guarded[name] = true
			}
		}
		return true
	})
	return guarded
}

func recordDirectPtrDerefsInExpr(expr ast.Expr, ptrVars map[string]bool, derefPos map[string]token.Pos) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BlockStmt, *ast.FuncLit,
			*ast.FuncType, *ast.ArrayType, *ast.MapType, *ast.ChanType,
			*ast.StructType, *ast.InterfaceType:
			return false
		case *ast.TypeAssertExpr:
			recordDirectPtrDerefsInExpr(x.X, ptrVars, derefPos)
			return false
		case *ast.CompositeLit:
			for _, elt := range x.Elts {
				recordDirectPtrDerefsInExpr(elt, ptrVars, derefPos)
			}
			return false
		case *ast.StarExpr:
			if id, ok := x.X.(*ast.Ident); ok && ptrVars[id.Name] {
				if _, exists := derefPos[id.Name]; !exists {
					derefPos[id.Name] = x.Pos()
				}
			}
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && ptrVars[id.Name] {
				if _, exists := derefPos[id.Name]; !exists {
					derefPos[id.Name] = x.Pos()
				}
			}
		}
		return true
	})
}

func extractDirectNilCheckVar(cond ast.Expr) (string, bool) {
	be, ok := cond.(*ast.BinaryExpr)
	if !ok || (be.Op != token.EQL && be.Op != token.NEQ) {
		return "", false
	}
	l, lok := be.X.(*ast.Ident)
	r, rok := be.Y.(*ast.Ident)
	if lok && rok {
		if r.Name == "nil" {
			return l.Name, true
		}
		if l.Name == "nil" {
			return r.Name, true
		}
	}
	return "", false
}

func isErrVarName(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasSuffix(name, "Error")
}

func rhsHasCall(rhs []ast.Expr) bool {
	for _, e := range rhs {
		if _, ok := e.(*ast.CallExpr); ok {
			return true
		}
	}
	return false
}

func clearMentionedVars(e ast.Expr, m map[string]token.Pos) {
	if len(m) == 0 {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			delete(m, id.Name)
		}
		return true
	})
}

func clearMentionedVarsInStmt(stmt ast.Stmt, m map[string]token.Pos) {
	if len(m) == 0 {
		return
	}
	ast.Inspect(stmt, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			delete(m, id.Name)
		}
		return true
	})
}

func exprMentionsIdent(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func makeFinding(fset *token.FileSet, pkg, fn string, pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string) report.Finding {
	f := report.Finding{
		RuleID:     RuleStateflow,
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
