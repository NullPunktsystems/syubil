package infer

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func analyzeASTFile(fset *token.FileSet, file *ast.File, path string) singleFileResult {
	pkgName := ""
	if file.Name != nil {
		pkgName = file.Name.Name
	}
	fileConsts := collectFileConsts(file)
	res := singleFileResult{pkg: pkgName}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || fn.Name == nil {
			continue
		}
		res.funcs++
		summary := analyzeFunc(fset, pkgName, path, fn, fileConsts)
		if len(summary.Candidates) > 0 || len(summary.Hazards) > 0 || len(summary.ExistingContracts) > 0 {
			res.summaries = append(res.summaries, summary)
		}
		res.hazards = append(res.hazards, summary.Hazards...)
	}
	return res
}

func collectFileConsts(file *ast.File) map[string]float64 {
	consts := make(map[string]float64)
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if v, ok := floatLitValue(vs.Values[i]); ok && !math.IsNaN(v) {
						consts[name.Name] = v
					}
				}
			}
		}
	}
	return consts
}

func analyzeFunc(fset *token.FileSet, pkgName, path string, fn *ast.FuncDecl, fileConsts map[string]float64) FuncSummary {
	pos := fset.Position(fn.Pos())
	recv := funcRecvType(fn)
	fullName := fn.Name.Name
	if recv != "" {
		fullName = "(" + recv + ")." + fn.Name.Name
	}

	summary := FuncSummary{
		Package:  pkgName,
		Function: fullName,
		RecvType: recv,
		File:     path,
		Line:     pos.Line,
	}

	existingSet := make(map[string]bool)
	if fc, _ := contract.Extract(fset, fn); fc != nil {
		for _, d := range fc.Directives {
			summary.ExistingContracts = append(summary.ExistingContracts, d.Raw)
			existingSet[strings.TrimSpace(d.Raw)] = true
		}
	}

	env := buildFuncEnv(fn)
	env.collectTopLevelGuards(fn.Body)

	w := &funcWalker{
		fset:         fset,
		pkgName:      pkgName,
		fnName:       fullName,
		file:         path,
		env:          env,
		consts:       fileConsts,
		localConsts:  make(map[string]float64),
		reportedNil:  make(map[string]bool),
	}
	w.walkBlock(fn.Body, newLocalScope())
	summary.Hazards = append(summary.Hazards, w.hazards...)

	// Clamp pattern detection: infers //syubil:ensures and catches NaN clamp bypasses.
	if clampX, clampLo, clampHi, ok := detectClampPattern(fn, env); ok {
		nanSafe := env.nanGuarded[clampX]
		if nanSafe {
			addCandidate(&summary, existingSet, CandidateContract{
				Directive:  fmt.Sprintf("//syubil:ensures finite(result) && result >= %s && result <= %s", clampLo, clampHi),
				Kind:       contract.KindEnsures,
				Confidence: ConfidenceHigh,
				Reason:     "NaN-guarded clamp return bounds on " + clampX,
			})
		} else {
			addCandidate(&summary, existingSet, CandidateContract{
				Directive:  fmt.Sprintf("//syubil:ensures result >= %s && result <= %s", clampLo, clampHi),
				Kind:       contract.KindEnsures,
				Confidence: ConfidenceMedium,
				Reason:     "clamp return bounds on " + clampX + " (requires finite(" + clampX + "))",
			})
			if env.params[clampX] == paramFloat {
				summary.Hazards = append(summary.Hazards, Hazard{
					RuleID:     HazardNaNClamp.RuleID(),
					Kind:       HazardNaNClamp,
					Severity:   report.SeverityWarning,
					Package:    pkgName,
					Function:   fullName,
					File:       path,
					Line:       pos.Line,
					Col:        pos.Column,
					Message:    fmt.Sprintf("clamp on float %s has no math.IsNaN(%s) guard; NaN bypasses < and > comparisons", clampX, clampX),
					Suggestion: fmt.Sprintf("add guard: if math.IsNaN(%s) { return %s } or //syubil:requires !nan(%s)", clampX, clampLo, clampX),
				})
			}
		}
	}

	// Infer //syubil:requires from early-exit error/panic guards.
	for _, gc := range env.requiresClauses {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:requires " + gc.expr,
			Kind:       contract.KindRequires,
			Confidence: ConfidenceHigh,
			Reason:     gc.reason,
		})
	}

	// Infer //syubil:ensures from return expressions (non-negative or constant bounds).
	if ens, reason, ok := inferReturnBounds(fn, env); ok {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:ensures " + ens,
			Kind:       contract.KindEnsures,
			Confidence: ConfidenceHigh,
			Reason:     reason,
		})
	}

	// Infer safety invariants when the function exercises the operation with zero hazards.
	if w.sawDiv && w.divHazards == 0 {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:no_div_zero",
			Kind:       contract.KindNoDivZero,
			Confidence: ConfidenceHigh,
			Reason:     "all divisions/modulos have guarded or non-zero denominators",
		})
	}
	if w.sawIndex && w.oobHazards == 0 {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:no_oob",
			Kind:       contract.KindNoOOB,
			Confidence: ConfidenceHigh,
			Reason:     "all slice indexing operations are loop- or length-guarded",
		})
	}
	if w.sawPtrDeref && w.nilHazards == 0 {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:no_nil",
			Kind:       contract.KindNoNil,
			Confidence: ConfidenceHigh,
			Reason:     "all pointer parameter dereferences are nil-guarded",
		})
	}
	if env.isFloatRet && (w.sawMathCall || len(env.nanGuarded) > 0) && w.mathHazards == 0 && w.divHazards == 0 {
		addCandidate(&summary, existingSet, CandidateContract{
			Directive:  "//syubil:no_nan",
			Kind:       contract.KindNoNaN,
			Confidence: ConfidenceMedium,
			Reason:     "float function guards math domain and denominators",
		})
	}

	return summary
}

func addCandidate(s *FuncSummary, existing map[string]bool, c CandidateContract) {
	if existing[c.Directive] {
		return
	}
	for _, cur := range s.Candidates {
		if cur.Directive == c.Directive {
			return
		}
	}
	s.Candidates = append(s.Candidates, c)
}

type funcWalker struct {
	fset        *token.FileSet
	pkgName     string
	fnName      string
	file        string
	env         *funcEnv
	consts      map[string]float64
	localConsts map[string]float64
	reportedNil map[string]bool
	hazards     []Hazard
	sawDiv      bool
	divHazards  int
	sawMathCall bool
	mathHazards int
	sawIndex    bool
	oobHazards  int
	sawPtrDeref bool
	nilHazards  int
}

func (w *funcWalker) walkBlock(b *ast.BlockStmt, sc *localScope) {
	if b == nil {
		return
	}
	for _, stmt := range b.List {
		w.walkStmt(stmt, sc)
	}
}

func (w *funcWalker) walkStmt(stmt ast.Stmt, sc *localScope) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		w.walkBlock(s, sc.clone())
	case *ast.IfStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, sc)
		}
		w.walkExpr(s.Cond, sc)
		thenScope := sc.clone()
		thenScope.applyPositiveCond(s.Cond)
		w.walkBlock(s.Body, thenScope)
		if s.Else != nil {
			elseScope := sc.clone()
			w.walkStmt(s.Else, elseScope)
		}
	case *ast.ForStmt:
		loopScope := sc.clone()
		if s.Init != nil {
			w.walkStmt(s.Init, loopScope)
		}
		if s.Cond != nil {
			w.walkExpr(s.Cond, loopScope)
			// Detect `for i := 0; i < len(sl); i++`
			if bin, ok := unwrapParen(s.Cond).(*ast.BinaryExpr); ok && bin.Op == token.LSS {
				if sliceName, ok := lenCallArg(bin.Y); ok {
					if idx := exprKey(bin.X); idx != "" {
						loopScope.loopBounds[idx] = sliceName
					}
				}
			}
			// Detect backward loop `for i := len(sl) - 1; i >= 0; i--`
			if bin, ok := unwrapParen(s.Cond).(*ast.BinaryExpr); ok && bin.Op == token.GEQ {
				if v, ok := intLitValue(bin.Y); ok && v == 0 {
					if idx := exprKey(bin.X); idx != "" {
						if sl := backwardLoopSlice(s.Init, idx); sl != "" {
							loopScope.loopBounds[idx] = sl
						}
					}
				}
			}
		}
		if s.Post != nil {
			w.walkStmt(s.Post, loopScope)
		}
		w.walkBlock(s.Body, loopScope)
	case *ast.RangeStmt:
		w.walkExpr(s.X, sc)
		rangeScope := sc.clone()
		if keyIdent, ok := s.Key.(*ast.Ident); ok && keyIdent.Name != "_" {
			if sl := exprKey(s.X); sl != "" {
				rangeScope.rangeVars[keyIdent.Name] = sl
			}
		}
		w.walkBlock(s.Body, rangeScope)
	case *ast.SwitchStmt:
		if s.Init != nil {
			w.walkStmt(s.Init, sc)
		}
		if s.Tag != nil {
			w.walkExpr(s.Tag, sc)
		}
		w.walkBlock(s.Body, sc.clone())
	case *ast.CaseClause:
		for _, e := range s.List {
			w.walkExpr(e, sc)
		}
		for _, st := range s.Body {
			w.walkStmt(st, sc)
		}
	case *ast.AssignStmt:
		for _, rhs := range s.Rhs {
			w.walkExpr(rhs, sc)
		}
		for _, lhs := range s.Lhs {
			w.walkExpr(lhs, sc)
		}
		if s.Tok == token.DEFINE && len(s.Lhs) == len(s.Rhs) {
			for i, lhs := range s.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					if v, ok := floatLitValue(s.Rhs[i]); ok && !math.IsNaN(v) {
						w.localConsts[id.Name] = v
					}
				}
			}
		}
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			w.walkExpr(r, sc)
		}
	case *ast.ExprStmt:
		w.walkExpr(s.X, sc)
	case *ast.DeferStmt:
		w.walkExpr(s.Call, sc)
	case *ast.GoStmt:
		w.walkExpr(s.Call, sc)
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for i, val := range vs.Values {
						w.walkExpr(val, sc)
						if i < len(vs.Names) {
							if v, ok := floatLitValue(val); ok && !math.IsNaN(v) {
								w.localConsts[vs.Names[i].Name] = v
							}
						}
					}
				}
			}
		}
	case *ast.IncDecStmt:
		w.walkExpr(s.X, sc)
	case *ast.SendStmt:
		w.walkExpr(s.Chan, sc)
		w.walkExpr(s.Value, sc)
	}
}

func (w *funcWalker) walkExpr(expr ast.Expr, sc *localScope) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		w.walkExpr(e.X, sc)
	case *ast.BinaryExpr:
		w.walkExpr(e.X, sc)
		w.walkExpr(e.Y, sc)
		if e.Op == token.QUO || e.Op == token.REM {
			w.sawDiv = true
			if !w.isProvablyNonZero(e.Y, sc) {
				w.divHazards++
				pos := w.fset.Position(e.OpPos)
				denom := exprKey(e.Y)
				if denom == "" {
					denom = "denominator"
				}
				w.hazards = append(w.hazards, Hazard{
					RuleID:     HazardDivZero.RuleID(),
					Kind:       HazardDivZero,
					Severity:   report.SeverityWarning,
					Package:    w.pkgName,
					Function:   w.fnName,
					File:       w.file,
					Line:       pos.Line,
					Col:        pos.Column,
					Message:    fmt.Sprintf("unguarded division/modulo by %s", denom),
					Suggestion: fmt.Sprintf("add guard: if %s == 0 { ... } or //syubil:requires %s != 0", denom, denom),
				})
			}
		}
	case *ast.CallExpr:
		w.walkExpr(e.Fun, sc)
		for _, a := range e.Args {
			w.walkExpr(a, sc)
		}
		w.checkMathCall(e, sc)
	case *ast.IndexExpr:
		w.walkExpr(e.X, sc)
		w.walkExpr(e.Index, sc)
		sl := exprKey(e.X)
		if sl != "" && w.env.params[sl] == paramSlice {
			w.sawIndex = true
			if !w.isIndexGuarded(sl, e.Index, sc) {
				w.oobHazards++
				pos := w.fset.Position(e.Lbrack)
				idxStr := exprKey(e.Index)
				if idxStr == "" {
					idxStr = "index"
				}
				w.hazards = append(w.hazards, Hazard{
					RuleID:     HazardOOB.RuleID(),
					Kind:       HazardOOB,
					Severity:   report.SeverityWarning,
					Package:    w.pkgName,
					Function:   w.fnName,
					File:       w.file,
					Line:       pos.Line,
					Col:        pos.Column,
					Message:    fmt.Sprintf("unguarded slice index %s[%s]", sl, idxStr),
					Suggestion: fmt.Sprintf("guard with len(%s) check or //syubil:requires len(%s) > 0", sl, sl),
				})
			}
		}
	case *ast.SliceExpr:
		w.walkExpr(e.X, sc)
		w.walkExpr(e.Low, sc)
		w.walkExpr(e.High, sc)
		w.walkExpr(e.Max, sc)
	case *ast.StarExpr:
		w.walkExpr(e.X, sc)
		if p := exprKey(e.X); p != "" && w.env.params[p] == paramPointer {
			w.sawPtrDeref = true
			if !w.env.nilGuarded[p] && !sc.nonNil[p] && !w.reportedNil[p] {
				w.reportedNil[p] = true
				w.nilHazards++
				pos := w.fset.Position(e.Star)
				w.hazards = append(w.hazards, Hazard{
					RuleID:     HazardNilDeref.RuleID(),
					Kind:       HazardNilDeref,
					Severity:   report.SeverityWarning,
					Package:    w.pkgName,
					Function:   w.fnName,
					File:       w.file,
					Line:       pos.Line,
					Col:        pos.Column,
					Message:    fmt.Sprintf("unguarded dereference of pointer parameter %s", p),
					Suggestion: fmt.Sprintf("add guard: if %s == nil { ... } or //syubil:requires nonnil(%s)", p, p),
				})
			}
		}
	case *ast.SelectorExpr:
		if id, ok := unwrapParen(e.X).(*ast.Ident); ok && w.env.params[id.Name] == paramPointer {
			w.sawPtrDeref = true
			if !w.env.nilGuarded[id.Name] && !sc.nonNil[id.Name] && !w.reportedNil[id.Name] {
				w.reportedNil[id.Name] = true
				w.nilHazards++
				pos := w.fset.Position(e.Sel.Pos())
				w.hazards = append(w.hazards, Hazard{
					RuleID:     HazardNilDeref.RuleID(),
					Kind:       HazardNilDeref,
					Severity:   report.SeverityWarning,
					Package:    w.pkgName,
					Function:   w.fnName,
					File:       w.file,
					Line:       pos.Line,
					Col:        pos.Column,
					Message:    fmt.Sprintf("unguarded field access %s.%s on pointer parameter", id.Name, e.Sel.Name),
					Suggestion: fmt.Sprintf("add guard: if %s == nil { ... } or //syubil:requires nonnil(%s)", id.Name, id.Name),
				})
			}
		}
		w.walkExpr(e.X, sc)
	case *ast.UnaryExpr:
		w.walkExpr(e.X, sc)
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			w.walkExpr(elt, sc)
		}
	case *ast.KeyValueExpr:
		w.walkExpr(e.Key, sc)
		w.walkExpr(e.Value, sc)
	case *ast.TypeAssertExpr:
		w.walkExpr(e.X, sc)
	}
}

func (w *funcWalker) checkMathCall(call *ast.CallExpr, sc *localScope) {
	if len(call.Args) != 1 {
		return
	}
	name := callFuncName(call)
	arg := call.Args[0]
	argStr := exprKey(arg)
	if argStr == "" {
		argStr = "arg"
	}
	pos := w.fset.Position(call.Pos())

	switch name {
	case "math.Sqrt":
		w.sawMathCall = true
		if !w.isProvablyNonNeg(arg, sc) {
			w.mathHazards++
			w.hazards = append(w.hazards, Hazard{
				RuleID:     HazardMathDomain.RuleID(),
				Kind:       HazardMathDomain,
				Severity:   report.SeverityWarning,
				Package:    w.pkgName,
				Function:   w.fnName,
				File:       w.file,
				Line:       pos.Line,
				Col:        pos.Column,
				Message:    fmt.Sprintf("math.Sqrt(%s) without non-negative guard (returns NaN if < 0)", argStr),
				Suggestion: fmt.Sprintf("clamp argument with math.Max(0, %s) or guard %s >= 0", argStr, argStr),
			})
		}
	case "math.Log", "math.Log2", "math.Log10":
		w.sawMathCall = true
		if !w.isProvablyPos(arg, sc) {
			w.mathHazards++
			w.hazards = append(w.hazards, Hazard{
				RuleID:     HazardMathDomain.RuleID(),
				Kind:       HazardMathDomain,
				Severity:   report.SeverityWarning,
				Package:    w.pkgName,
				Function:   w.fnName,
				File:       w.file,
				Line:       pos.Line,
				Col:        pos.Column,
				Message:    fmt.Sprintf("%s(%s) without positivity guard (returns NaN/-Inf if <= 0)", name, argStr),
				Suggestion: fmt.Sprintf("guard %s > 0 or //syubil:requires %s > 0", argStr, argStr),
			})
		}
	case "math.Acos", "math.Asin":
		w.sawMathCall = true
		if !isUnitClampedExpr(arg) {
			w.mathHazards++
			w.hazards = append(w.hazards, Hazard{
				RuleID:     HazardMathDomain.RuleID(),
				Kind:       HazardMathDomain,
				Severity:   report.SeverityWarning,
				Package:    w.pkgName,
				Function:   w.fnName,
				File:       w.file,
				Line:       pos.Line,
				Col:        pos.Column,
				Message:    fmt.Sprintf("%s(%s) without [-1, 1] clamp (returns NaN outside [-1, 1])", name, argStr),
				Suggestion: fmt.Sprintf("clamp %s to [-1, 1] before calling %s", argStr, name),
			})
		}
	}
}

func (w *funcWalker) isProvablyNonZero(e ast.Expr, sc *localScope) bool {
	e = unwrapParen(e)
	if v, ok := floatLitValue(e); ok {
		return v != 0 && !math.IsNaN(v)
	}
	if sl, ok := lenCallArg(e); ok {
		return w.env.nonEmptySlice[sl] || w.env.minSliceLen[sl] > 0 || sc.minSliceLen[sl] > 0
	}
	if key := exprKey(e); key != "" {
		if w.env.nonZeroGuarded[key] || w.env.posGuarded[key] || sc.nonZero[key] || sc.pos[key] {
			return true
		}
		if v, ok := w.localConsts[key]; ok && v != 0 {
			return true
		}
		if v, ok := w.consts[key]; ok && v != 0 {
			return true
		}
	}
	switch x := e.(type) {
	case *ast.CallExpr:
		name := callFuncName(x)
		if name == "math.Max" && len(x.Args) == 2 {
			if v, ok := floatLitValue(x.Args[0]); ok && v > 0 {
				return true
			}
			if v, ok := floatLitValue(x.Args[1]); ok && v > 0 {
				return true
			}
		}
		// float64(len(s))
		if (name == "float64" || name == "float32" || name == "int64") && len(x.Args) == 1 {
			return w.isProvablyNonZero(x.Args[0], sc)
		}
	case *ast.BinaryExpr:
		// a*a + posConst or posConst + a*a
		if x.Op == token.ADD {
			if (w.isProvablyNonNeg(x.X, sc) && w.isProvablyPos(x.Y, sc)) ||
				(w.isProvablyPos(x.X, sc) && w.isProvablyNonNeg(x.Y, sc)) {
				return true
			}
		}
		if x.Op == token.MUL {
			return w.isProvablyNonZero(x.X, sc) && w.isProvablyNonZero(x.Y, sc)
		}
	}
	return false
}

func (w *funcWalker) isProvablyPos(e ast.Expr, sc *localScope) bool {
	e = unwrapParen(e)
	if v, ok := floatLitValue(e); ok {
		return v > 0 && !math.IsNaN(v)
	}
	if key := exprKey(e); key != "" {
		if w.env.posGuarded[key] || sc.pos[key] {
			return true
		}
	}
	if call, ok := e.(*ast.CallExpr); ok {
		name := callFuncName(call)
		if name == "math.Max" && len(call.Args) == 2 {
			if v, ok := floatLitValue(call.Args[0]); ok && v > 0 {
				return true
			}
			if v, ok := floatLitValue(call.Args[1]); ok && v > 0 {
				return true
			}
		}
		if name == "math.Exp" {
			return true
		}
	}
	if bin, ok := e.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		if (w.isProvablyNonNeg(bin.X, sc) && w.isProvablyPos(bin.Y, sc)) ||
			(w.isProvablyPos(bin.X, sc) && w.isProvablyNonNeg(bin.Y, sc)) {
			return true
		}
	}
	return false
}

func (w *funcWalker) isProvablyNonNeg(e ast.Expr, sc *localScope) bool {
	e = unwrapParen(e)
	if v, ok := floatLitValue(e); ok {
		return v >= 0 && !math.IsNaN(v)
	}
	if key := exprKey(e); key != "" {
		if w.env.nonNegGuarded[key] || w.env.posGuarded[key] || sc.nonNeg[key] || sc.pos[key] {
			return true
		}
	}
	switch x := e.(type) {
	case *ast.CallExpr:
		name := callFuncName(x)
		switch name {
		case "math.Abs", "math.Sqrt", "math.Hypot", "math.Exp", "len":
			return true
		case "math.Max":
			if len(x.Args) == 2 {
				if v, ok := floatLitValue(x.Args[0]); ok && v >= 0 {
					return true
				}
				if v, ok := floatLitValue(x.Args[1]); ok && v >= 0 {
					return true
				}
			}
		}
	case *ast.BinaryExpr:
		// x * x is always >= 0
		if x.Op == token.MUL {
			kx, ky := exprKey(x.X), exprKey(x.Y)
			if kx != "" && kx == ky {
				return true
			}
			if w.isProvablyNonNeg(x.X, sc) && w.isProvablyNonNeg(x.Y, sc) {
				return true
			}
		}
		if x.Op == token.ADD {
			return w.isProvablyNonNeg(x.X, sc) && w.isProvablyNonNeg(x.Y, sc)
		}
	}
	return false
}

func (w *funcWalker) isIndexGuarded(sliceName string, idx ast.Expr, sc *localScope) bool {
	idx = unwrapParen(idx)
	if k, ok := intLitValue(idx); ok && k >= 0 {
		minLen := w.env.minSliceLen[sliceName]
		if sc.minSliceLen[sliceName] > minLen {
			minLen = sc.minSliceLen[sliceName]
		}
		if minLen > int(k) {
			return true
		}
		if k == 0 && w.env.nonEmptySlice[sliceName] {
			return true
		}
		return false
	}
	if id, ok := idx.(*ast.Ident); ok {
		if sc.rangeVars[id.Name] == sliceName || sc.loopBounds[id.Name] == sliceName {
			return true
		}
		if w.env.idxGuarded[sliceName] != nil && w.env.idxGuarded[sliceName][id.Name] {
			return true
		}
		if sc.idxInBounds[sliceName] != nil && sc.idxInBounds[sliceName][id.Name] {
			return true
		}
	}
	// len(s)-1 when s is non-empty
	if bin, ok := idx.(*ast.BinaryExpr); ok && bin.Op == token.SUB {
		if sl, ok := lenCallArg(bin.X); ok && sl == sliceName {
			if k, ok := intLitValue(bin.Y); ok && k >= 1 {
				minLen := w.env.minSliceLen[sliceName]
				if sc.minSliceLen[sliceName] > minLen {
					minLen = sc.minSliceLen[sliceName]
				}
				return minLen >= int(k) || (k == 1 && w.env.nonEmptySlice[sliceName])
			}
		}
	}
	return false
}

func isUnitClampedExpr(e ast.Expr) bool {
	e = unwrapParen(e)
	if v, ok := floatLitValue(e); ok {
		return v >= -1 && v <= 1
	}
	if call, ok := e.(*ast.CallExpr); ok {
		name := strings.ToLower(callFuncName(call))
		if strings.Contains(name, "clamp") || name == "math.min" || name == "math.max" {
			return true
		}
	}
	return false
}

// detectClampPattern recognizes standard 3-argument clamp bodies:
//   if x < lo { return lo }
//   if x > hi { return hi }
//   return x
// as well as reassignment clamps (`if x < lo { x = lo }`).
func detectClampPattern(fn *ast.FuncDecl, env *funcEnv) (xVar, loVar, hiVar string, ok bool) {
	if fn.Body == nil || len(env.retTypes) != 1 {
		return "", "", "", false
	}
	var loFound, hiFound string
	var targetX string

	for _, stmt := range fn.Body.List {
		ifStmt, isIf := stmt.(*ast.IfStmt)
		if !isIf {
			continue
		}
		bin, isBin := unwrapParen(ifStmt.Cond).(*ast.BinaryExpr)
		if !isBin {
			continue
		}
		lx, rx := exprKey(bin.X), exprKey(bin.Y)
		if lx == "" || rx == "" {
			continue
		}
		switch bin.Op {
		case token.LSS:
			if targetX == "" || targetX == lx {
				targetX = lx
				loFound = rx
			}
		case token.GTR:
			if targetX == "" || targetX == lx {
				targetX = lx
				hiFound = rx
			}
		}
	}
	if targetX != "" && loFound != "" && hiFound != "" && loFound != hiFound {
		return targetX, loFound, hiFound, true
	}
	return "", "", "", false
}

// inferReturnBounds checks all return statements of a single-value numeric
// function for constant ranges or provably non-negative expressions.
func inferReturnBounds(fn *ast.FuncDecl, env *funcEnv) (string, string, bool) {
	if fn.Body == nil || len(env.retTypes) != 1 {
		return "", "", false
	}
	if env.retTypes[0] != paramFloat && env.retTypes[0] != paramInt {
		return "", "", false
	}
	var rets []ast.Expr
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		if r, ok := n.(*ast.ReturnStmt); ok && len(r.Results) == 1 {
			rets = append(rets, r.Results[0])
		}
		return true
	})
	if len(rets) == 0 {
		return "", "", false
	}

	allLit := true
	minV, maxV := math.Inf(1), math.Inf(-1)
	allNonNeg := true
	w := &funcWalker{env: env}
	emptyScope := newLocalScope()

	for _, expr := range rets {
		if v, ok := floatLitValue(expr); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
			if v < minV {
				minV = v
			}
			if v > maxV {
				maxV = v
			}
		} else {
			allLit = false
		}
		if !w.isProvablyNonNeg(expr, emptyScope) {
			allNonNeg = false
		}
	}

	if allLit && minV <= maxV {
		if minV == maxV {
			return fmt.Sprintf("result == %s", formatNum(minV)), "all return paths return constant", true
		}
		return fmt.Sprintf("result >= %s && result <= %s", formatNum(minV), formatNum(maxV)), "all return paths bounded by numeric literals", true
	}
	if allNonNeg {
		return "result >= 0", "all return expressions are provably non-negative", true
	}
	return "", "", false
}

func formatNum(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func unwrapParen(e ast.Expr) ast.Expr {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			return e
		}
		e = p.X
	}
}

func exprKey(e ast.Expr) string {
	e = unwrapParen(e)
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		base := exprKey(x.X)
		if base != "" {
			return base + "." + x.Sel.Name
		}
	}
	return ""
}

func callFuncName(c *ast.CallExpr) string {
	switch f := unwrapParen(c.Fun).(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if id, ok := unwrapParen(f.X).(*ast.Ident); ok {
			return id.Name + "." + f.Sel.Name
		}
	}
	return ""
}

func lenCallArg(e ast.Expr) (string, bool) {
	c, ok := unwrapParen(e).(*ast.CallExpr)
	if !ok || len(c.Args) != 1 {
		return "", false
	}
	if id, ok := unwrapParen(c.Fun).(*ast.Ident); !ok || id.Name != "len" {
		return "", false
	}
	arg := exprKey(c.Args[0])
	return arg, arg != ""
}

func intLitValue(e ast.Expr) (int64, bool) {
	e = unwrapParen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		if v, ok := intLitValue(u.X); ok {
			return -v, true
		}
	}
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	v, err := strconv.ParseInt(lit.Value, 0, 64)
	return v, err == nil
}

func floatLitValue(e ast.Expr) (float64, bool) {
	e = unwrapParen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.SUB {
		if v, ok := floatLitValue(u.X); ok {
			return -v, true
		}
	}
	lit, ok := e.(*ast.BasicLit)
	if !ok || (lit.Kind != token.INT && lit.Kind != token.FLOAT) {
		return 0, false
	}
	v, err := strconv.ParseFloat(lit.Value, 64)
	return v, err == nil
}

func isNilIdent(e ast.Expr) bool {
	id, ok := unwrapParen(e).(*ast.Ident)
	return ok && id.Name == "nil"
}

func backwardLoopSlice(init ast.Stmt, idx string) string {
	assign, ok := init.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return ""
	}
	if exprKey(assign.Lhs[0]) != idx {
		return ""
	}
	bin, ok := unwrapParen(assign.Rhs[0]).(*ast.BinaryExpr)
	if !ok || bin.Op != token.SUB {
		return ""
	}
	sl, ok := lenCallArg(bin.X)
	if !ok {
		return ""
	}
	if k, ok := intLitValue(bin.Y); ok && k >= 1 {
		return sl
	}
	return ""
}

func funcRecvType(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	switch t := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return "*" + id.Name
		}
	case *ast.Ident:
		return t.Name
	}
	return ""
}
