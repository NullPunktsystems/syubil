package complexity

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type varKind uint8

const (
	varUnknown varKind = iota
	varString
	varNumeric
	varOther
)

type loopContext struct {
	collection string          // iterated slice/map ident name if known (e.g. "items")
	loopVars   map[string]bool // loop index/value vars + vars declared inside this loop
	smallConst bool            // true if loop is bounded by a small constant (<= 8)
}

type funcAnalyzer struct {
	fset     *token.FileSet
	pkgName  string
	fnName   string
	imports  importMap
	vars     map[string]varKind
	loops    []*loopContext
	inErrCtx bool
	findings []report.Finding
}

func checkFuncComplexity(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap) []report.Finding {
	a := &funcAnalyzer{
		fset:    fset,
		pkgName: pkgName,
		fnName:  fnName,
		imports: imports,
		vars:    make(map[string]varKind, 16),
	}
	a.collectParams(fd.Type)
	a.walkBlock(fd.Body)
	return a.findings
}

func (a *funcAnalyzer) collectParams(ft *ast.FuncType) {
	if ft == nil {
		return
	}
	if ft.Params != nil {
		for _, field := range ft.Params.List {
			k := classifyTypeExpr(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" {
					a.vars[name.Name] = k
				}
			}
		}
	}
	if ft.Results != nil {
		for _, field := range ft.Results.List {
			k := classifyTypeExpr(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" {
					a.vars[name.Name] = k
				}
			}
		}
	}
}

func classifyTypeExpr(e ast.Expr) varKind {
	id, ok := e.(*ast.Ident)
	if !ok {
		return varOther
	}
	switch id.Name {
	case "string":
		return varString
	case "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
		"float32", "float64", "complex64", "complex128", "byte", "rune":
		return varNumeric
	default:
		return varOther
	}
}

func (a *funcAnalyzer) currentLoop() *loopContext {
	if len(a.loops) == 0 {
		return nil
	}
	return a.loops[len(a.loops)-1]
}

func (a *funcAnalyzer) isDeclaredInAnyLoop(name string) bool {
	for _, lc := range a.loops {
		if lc.loopVars[name] {
			return true
		}
	}
	return false
}

func (a *funcAnalyzer) recordDecl(name string, kind varKind) {
	if name == "" || name == "_" {
		return
	}
	if kind != varUnknown {
		a.vars[name] = kind
	}
	if lc := a.currentLoop(); lc != nil {
		lc.loopVars[name] = true
	}
}

func (a *funcAnalyzer) walkBlock(b *ast.BlockStmt) {
	if b == nil {
		return
	}
	for i, stmt := range b.List {
		nextExits := i+1 < len(b.List) && isExitStmt(b.List[i+1])
		a.walkStmt(stmt, nextExits)
	}
}

func isExitStmt(s ast.Stmt) bool {
	switch x := s.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return x.Tok == token.BREAK
	}
	return false
}

func (a *funcAnalyzer) walkStmt(s ast.Stmt, nextExits bool) {
	if s == nil {
		return
	}
	switch st := s.(type) {
	case *ast.BlockStmt:
		a.walkBlock(st)

	case *ast.DeclStmt:
		if gd, ok := st.Decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				k := varUnknown
				if vs.Type != nil {
					k = classifyTypeExpr(vs.Type)
				}
				for i, name := range vs.Names {
					nk := k
					if nk == varUnknown && i < len(vs.Values) {
						nk = a.classifyExpr(vs.Values[i])
					}
					a.recordDecl(name.Name, nk)
				}
				for _, v := range vs.Values {
					a.walkExpr(v, nextExits)
				}
			}
		}

	case *ast.AssignStmt:
		if st.Tok == token.DEFINE {
			for i, lhs := range st.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					var k varKind
					if i < len(st.Rhs) {
						k = a.classifyExpr(st.Rhs[i])
					}
					a.recordDecl(id.Name, k)
				}
			}
		}
		if len(a.loops) > 0 && !nextExits {
			a.checkQuadraticStringAssign(st)
		}
		for _, rhs := range st.Rhs {
			a.walkExpr(rhs, nextExits)
		}

	case *ast.ExprStmt:
		a.walkExpr(st.X, nextExits)

	case *ast.ReturnStmt:
		prev := a.inErrCtx
		a.inErrCtx = true
		for _, r := range st.Results {
			a.walkExpr(r, true)
		}
		a.inErrCtx = prev

	case *ast.IfStmt:
		if st.Init != nil {
			a.walkStmt(st.Init, false)
		}
		a.walkExpr(st.Cond, false)
		prevErr := a.inErrCtx
		if isErrCheckCond(st.Cond) {
			a.inErrCtx = true
		}
		a.walkBlock(st.Body)
		a.inErrCtx = prevErr
		if st.Else != nil {
			a.walkStmt(st.Else, false)
		}

	case *ast.SwitchStmt:
		if st.Init != nil {
			a.walkStmt(st.Init, false)
		}
		a.walkExpr(st.Tag, false)
		if st.Body != nil {
			for _, cc := range st.Body.List {
				if c, ok := cc.(*ast.CaseClause); ok {
					for _, e := range c.List {
						a.walkExpr(e, false)
					}
					for i, cs := range c.Body {
						a.walkStmt(cs, i+1 < len(c.Body) && isExitStmt(c.Body[i+1]))
					}
				}
			}
		}

	case *ast.TypeSwitchStmt:
		if st.Init != nil {
			a.walkStmt(st.Init, false)
		}
		a.walkStmt(st.Assign, false)
		if st.Body != nil {
			for _, cc := range st.Body.List {
				if c, ok := cc.(*ast.CaseClause); ok {
					for i, cs := range c.Body {
						a.walkStmt(cs, i+1 < len(c.Body) && isExitStmt(c.Body[i+1]))
					}
				}
			}
		}

	case *ast.SelectStmt:
		if st.Body != nil {
			for _, cc := range st.Body.List {
				if c, ok := cc.(*ast.CommClause); ok {
					a.walkStmt(c.Comm, false)
					for i, cs := range c.Body {
						a.walkStmt(cs, i+1 < len(c.Body) && isExitStmt(c.Body[i+1]))
					}
				}
			}
		}

	case *ast.ForStmt:
		lc := a.enterForLoop(st)
		if len(a.loops) >= 2 {
			a.checkNestedLinearScan(st.Pos(), lc, st.Body)
		}
		a.walkBlock(st.Body)
		a.loops = a.loops[:len(a.loops)-1]

	case *ast.RangeStmt:
		lc := a.enterRangeLoop(st)
		if len(a.loops) >= 2 {
			a.checkNestedLinearScan(st.Pos(), lc, st.Body)
		}
		a.walkBlock(st.Body)
		a.loops = a.loops[:len(a.loops)-1]

	case *ast.LabeledStmt:
		a.walkStmt(st.Stmt, nextExits)

	case *ast.DeferStmt:
		a.walkExpr(st.Call, false)

	case *ast.GoStmt:
		a.walkExpr(st.Call, false)

	case *ast.SendStmt:
		a.walkExpr(st.Chan, false)
		a.walkExpr(st.Value, false)
	}
}

func (a *funcAnalyzer) enterForLoop(st *ast.ForStmt) *loopContext {
	lc := &loopContext{
		loopVars:   make(map[string]bool, 4),
		smallConst: isSmallConstForBound(st.Cond),
		collection: extractForLenCollection(st.Cond),
	}
	if st.Init != nil {
		if as, ok := st.Init.(*ast.AssignStmt); ok {
			for _, lhs := range as.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
					lc.loopVars[id.Name] = true
					a.vars[id.Name] = varNumeric
				}
			}
		}
	}
	a.loops = append(a.loops, lc)
	return lc
}

func (a *funcAnalyzer) enterRangeLoop(st *ast.RangeStmt) *loopContext {
	lc := &loopContext{
		loopVars:   make(map[string]bool, 4),
		collection: exprRootIdent(st.X),
		smallConst: isSmallConstSliceLit(st.X),
	}
	if id, ok := st.Key.(*ast.Ident); ok && id.Name != "_" {
		lc.loopVars[id.Name] = true
	}
	if id, ok := st.Value.(*ast.Ident); ok && id.Name != "_" {
		lc.loopVars[id.Name] = true
	}
	a.loops = append(a.loops, lc)
	return lc
}

// walkExpr inspects expressions inside loops for regexp, hot-loop format, and slices.Contains.
func (a *funcAnalyzer) walkExpr(e ast.Expr, exitsAfter bool) {
	if e == nil || len(a.loops) == 0 {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		// Only descend into a FuncLit if it is immediately invoked: func(){...}().
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// Immediately-invoked closure inside loop: check its body.
		if fl, ok := ce.Fun.(*ast.FuncLit); ok && fl.Body != nil {
			a.walkBlock(fl.Body)
			return false
		}
		// Skip sync.Once.Do(func(){...}) — executes at most once.
		if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Do" {
			return false
		}
		// Skip panic / log / fmt.Errorf calls.
		if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "panic" {
			return false
		}
		if a.imports.matchCall(ce, "fmt", "Errorf") {
			return false
		}
		if _, ok := a.imports.matchPkg(ce, "log"); ok {
			return false
		}

		a.checkRegexpInLoop(ce)
		a.checkHotLoopFormat(ce, exitsAfter)
		a.checkSlicesContainsInLoop(ce)
		return true
	})
}

// 1. Quadratic string concatenation inside loops: s += ... or s = s + ...
func (a *funcAnalyzer) checkQuadraticStringAssign(st *ast.AssignStmt) {
	if len(st.Lhs) != 1 || len(st.Rhs) != 1 {
		return
	}
	var targetName string
	var rhsExpr ast.Expr

	switch st.Tok {
	case token.ADD_ASSIGN:
		targetName = exprIdentOrSel(st.Lhs[0])
		rhsExpr = st.Rhs[0]
	case token.ASSIGN:
		bin, ok := st.Rhs[0].(*ast.BinaryExpr)
		if !ok || bin.Op != token.ADD {
			return
		}
		lhsName := exprIdentOrSel(st.Lhs[0])
		if lhsName == "" {
			return
		}
		if exprIdentOrSel(bin.X) == lhsName {
			targetName = lhsName
			rhsExpr = bin.Y
		} else if exprIdentOrSel(bin.Y) == lhsName {
			targetName = lhsName
			rhsExpr = bin.X
		} else {
			return
		}
	default:
		return
	}

	if targetName == "" {
		return
	}
	// If the variable was declared inside the innermost loop, it resets every iteration (O(1)).
	if lc := a.currentLoop(); lc != nil && lc.loopVars[targetName] {
		return
	}
	// Skip tiny constant-bounded loops (e.g. for i := 0; i < 4; i++).
	if lc := a.currentLoop(); lc != nil && lc.smallConst && len(a.loops) == 1 {
		return
	}

	// Prove this is string concatenation (0-FP: never flag numeric +=).
	lhsKind := a.vars[targetName]
	if lhsKind == varNumeric {
		return
	}
	rhsKind := a.classifyExpr(rhsExpr)
	if rhsKind == varNumeric {
		return
	}
	if lhsKind != varString && rhsKind != varString {
		return
	}

	a.findings = append(a.findings, makeFinding(
		a.fset,
		"quadratic_string_concat",
		a.pkgName,
		a.fnName,
		st.Pos(),
		report.SeverityWarning,
		fmt.Sprintf("quadratic O(N^2) string concatenation on %q inside loop", targetName),
		"Use strings.Builder (calling Grow when the output size is known) instead of += string concatenation in a loop.",
	))
}

// 2. regexp.Compile / MustCompile / MatchString inside loops.
func (a *funcAnalyzer) checkRegexpInLoop(ce *ast.CallExpr) {
	fn, ok := a.imports.matchPkg(ce, "regexp")
	if !ok {
		return
	}
	switch fn {
	case "Compile", "MustCompile", "CompilePOSIX", "MustCompilePOSIX",
		"MatchString", "Match", "MatchReader":
	default:
		return
	}
	if len(ce.Args) == 0 {
		return
	}
	// If compiling a dynamic pattern from a loop-local variable (e.g. compiling
	// a slice of user patterns), skip Compile/MustCompile to guarantee 0-FP.
	if (fn == "Compile" || fn == "MustCompile" || fn == "CompilePOSIX" || fn == "MustCompilePOSIX") &&
		!isConstStringExpr(ce.Args[0]) && a.referencesLoopVar(ce.Args[0]) {
		return
	}
	a.findings = append(a.findings, makeFinding(
		a.fset,
		"regexp_in_loop",
		a.pkgName,
		a.fnName,
		ce.Pos(),
		report.SeverityWarning,
		fmt.Sprintf("regexp.%s called inside loop recompiles regular expression on every iteration", fn),
		"Hoist regexp.MustCompile / regexp.Compile to a package-level var or outside the loop and reuse the compiled *regexp.Regexp.",
	))
}

// 3. fmt.Sprintf / json.Marshal inside tight loops with obvious strconv.Append* alternative.
func (a *funcAnalyzer) checkHotLoopFormat(ce *ast.CallExpr, exitsAfter bool) {
	if a.inErrCtx || exitsAfter {
		return
	}
	if a.imports.matchCall(ce, "fmt", "Sprintf") && len(ce.Args) >= 2 {
		fmtStr, ok := stringLitValue(ce.Args[0])
		if !ok {
			return
		}
		if hasSimpleStrconvAlternative(fmtStr) {
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"hot_loop_format",
				a.pkgName,
				a.fnName,
				ce.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("fmt.Sprintf(%q, ...) inside loop allocates via reflection on every iteration", fmtStr),
				"Use strconv.AppendInt / strconv.AppendFloat / strconv.AppendBool or strconv.Itoa / strings.Builder in hot loops.",
			))
		}
		return
	}
	if a.imports.matchCall(ce, "encoding/json", "Marshal") && len(ce.Args) == 1 {
		a.findings = append(a.findings, makeFinding(
			a.fset,
			"hot_loop_format",
			a.pkgName,
			a.fnName,
			ce.Pos(),
			report.SeverityWarning,
			"json.Marshal called inside loop allocates a fresh buffer on every iteration",
			"Reuse a bytes.Buffer with json.NewEncoder (or strconv.Append* for flat primitives) outside the loop.",
		))
	}
}

// 4a. slices.Contains / slices.Index inside a loop.
func (a *funcAnalyzer) checkSlicesContainsInLoop(ce *ast.CallExpr) {
	fn, ok := a.imports.matchPkg(ce, "slices")
	if !ok {
		return
	}
	switch fn {
	case "Contains", "ContainsFunc", "Index", "IndexFunc":
	default:
		return
	}
	if len(ce.Args) < 2 {
		return
	}
	// Scanning a small constant slice literal like []string{"a", "b"} is O(1).
	if isSmallConstSliceLit(ce.Args[0]) {
		return
	}
	a.findings = append(a.findings, makeFinding(
		a.fset,
		"nested_linear_scan",
		a.pkgName,
		a.fnName,
		ce.Pos(),
		report.SeverityWarning,
		fmt.Sprintf("slices.%s inside loop causes accidental O(N*M) / O(N^2) linear scans", fn),
		"Pre-index the searched slice into a map[T]struct{} (or map[T]int) before the loop for O(1) lookups.",
	))
}

// 4b. Explicit nested linear scan over the same or sibling slice.
func (a *funcAnalyzer) checkNestedLinearScan(pos token.Pos, inner *loopContext, body *ast.BlockStmt) {
	if inner.smallConst || inner.collection == "" || body == nil {
		return
	}
	outer := a.loops[len(a.loops)-2]
	if outer.smallConst || outer.collection == "" {
		return
	}
	// If inner iterates over a variable produced by the outer loop (e.g. 2D grid
	// `for _, row := range grid { for _, cell := range row }`), it is O(total elements), not O(N^2).
	if outer.loopVars[inner.collection] {
		return
	}
	// Look for an equality comparison referencing an outer loop var and an inner loop var
	// inside the inner loop body (classic linear membership / join / dedup scan).
	if hasCrossLoopEqualityScan(body, outer.loopVars, inner.loopVars, outer.collection, inner.collection) {
		rel := "sibling slice"
		if inner.collection == outer.collection {
			rel = "same slice"
		}
		a.findings = append(a.findings, makeFinding(
			a.fset,
			"nested_linear_scan",
			a.pkgName,
			a.fnName,
			pos,
			report.SeverityWarning,
			fmt.Sprintf("nested linear scan over %s %q inside loop over %q is O(N^2) / O(N*M)", rel, inner.collection, outer.collection),
			"Pre-index the inner slice into a map[K]struct{} or map[K]V outside the outer loop to reduce complexity to O(N + M).",
		))
	}
}

func hasCrossLoopEqualityScan(body *ast.BlockStmt, outerVars, innerVars map[string]bool, outerCol, innerCol string) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found || n == nil {
			return false
		}
		// Don't cross into a deeper loop or closure.
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
			return false
		}
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.EQL {
			return true
		}
		xOuter := exprUsesAny(bin.X, outerVars, outerCol)
		yOuter := exprUsesAny(bin.Y, outerVars, outerCol)
		xInner := exprUsesAny(bin.X, innerVars, innerCol)
		yInner := exprUsesAny(bin.Y, innerVars, innerCol)
		if (xOuter && yInner) || (yOuter && xInner) {
			found = true
			return false
		}
		return true
	})
	return found
}

func exprUsesAny(e ast.Expr, vars map[string]bool, col string) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		if hit || n == nil {
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			if vars[id.Name] || (col != "" && id.Name == col) {
				hit = true
				return false
			}
		}
		return true
	})
	return hit
}

func (a *funcAnalyzer) classifyExpr(e ast.Expr) varKind {
	if e == nil {
		return varUnknown
	}
	switch x := e.(type) {
	case *ast.BasicLit:
		switch x.Kind {
		case token.STRING:
			return varString
		case token.INT, token.FLOAT, token.IMAG, token.CHAR:
			return varNumeric
		}
	case *ast.Ident:
		if k, ok := a.vars[x.Name]; ok {
			return k
		}
	case *ast.ParenExpr:
		return a.classifyExpr(x.X)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			lk := a.classifyExpr(x.X)
			rk := a.classifyExpr(x.Y)
			if lk == varString || rk == varString {
				return varString
			}
			if lk == varNumeric || rk == varNumeric {
				return varNumeric
			}
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "string" {
			return varString
		}
		if a.imports.matchCall(x, "fmt", "Sprintf") || a.imports.matchCall(x, "fmt", "Sprint") {
			return varString
		}
		if fn, ok := a.imports.matchPkg(x, "strconv"); ok {
			if fn == "Itoa" || strings.HasPrefix(fn, "Format") || fn == "Quote" {
				return varString
			}
		}
		if fn, ok := a.imports.matchPkg(x, "strings"); ok {
			switch fn {
			case "Join", "Repeat", "Replace", "ReplaceAll", "ToLower", "ToUpper", "TrimSpace", "Trim", "TrimPrefix", "TrimSuffix":
				return varString
			}
		}
	}
	return varUnknown
}

func (a *funcAnalyzer) referencesLoopVar(e ast.Expr) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		if hit || n == nil {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && a.isDeclaredInAnyLoop(id.Name) {
			hit = true
			return false
		}
		return true
	})
	return hit
}

func hasSimpleStrconvAlternative(format string) bool {
	// Match pure single-verb or simple prefix/suffix formatting with primitive verbs
	// where strconv.Append* / strconv.Itoa / strconv.Format* is a direct replacement.
	verbs := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		if i+1 >= len(format) {
			return false
		}
		if format[i+1] == '%' {
			i++
			continue
		}
		// Skip optional simple width/precision/flags only for %f/%g/%d/%x/%X.
		j := i + 1
		for j < len(format) && (format[j] == '.' || format[j] == '-' || format[j] == '+' || format[j] == '0' || (format[j] >= '1' && format[j] <= '9')) {
			j++
		}
		if j >= len(format) {
			return false
		}
		verb := format[j]
		switch verb {
		case 'd', 'x', 'X', 'f', 'g', 't', 'q':
			verbs++
		case 's':
			// Only flag %s when combined with another primitive verb or pure "%s"
			// (e.g. "%s:%d" or "%s").
			verbs++
		default:
			// Complex verbs (%v, %+v, %#v, %T, %p, %w, %e, etc.) -> skip for 0-FP.
			return false
		}
		i = j
	}
	return verbs >= 1 && verbs <= 3
}

func isErrCheckCond(cond ast.Expr) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	xid, xok := bin.X.(*ast.Ident)
	yid, yok := bin.Y.(*ast.Ident)
	if xok && yok {
		if (xid.Name == "err" && yid.Name == "nil") || (yid.Name == "err" && xid.Name == "nil") {
			return true
		}
	}
	return false
}

func isSmallConstForBound(cond ast.Expr) bool {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || (bin.Op != token.LSS && bin.Op != token.LEQ) {
		return false
	}
	bl, ok := bin.Y.(*ast.BasicLit)
	if !ok || bl.Kind != token.INT {
		return false
	}
	n, err := strconv.Atoi(bl.Value)
	return err == nil && n <= 8
}

func extractForLenCollection(cond ast.Expr) string {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || (bin.Op != token.LSS && bin.Op != token.LEQ) {
		return ""
	}
	ce, ok := bin.Y.(*ast.CallExpr)
	if !ok || len(ce.Args) != 1 {
		return ""
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "len" {
		return ""
	}
	return exprRootIdent(ce.Args[0])
}

func isSmallConstSliceLit(e ast.Expr) bool {
	cl, ok := e.(*ast.CompositeLit)
	if !ok {
		return false
	}
	return len(cl.Elts) <= 8
}

func exprIdentOrSel(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		base := exprIdentOrSel(x.X)
		if base != "" {
			return base + "." + x.Sel.Name
		}
	}
	return ""
}

func exprRootIdent(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprIdentOrSel(x)
	case *ast.SliceExpr:
		return exprRootIdent(x.X)
	}
	return ""
}

func stringLitValue(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return s, true
}

func isConstStringExpr(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.ParenExpr:
		return isConstStringExpr(x.X)
	case *ast.BinaryExpr:
		return x.Op == token.ADD && isConstStringExpr(x.X) && isConstStringExpr(x.Y)
	}
	return false
}
