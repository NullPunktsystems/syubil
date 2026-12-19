package hygiene

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type errKind uint8

const (
	errUnknown errKind = iota
	errIsError
	errNotError
)

type hygieneAnalyzer struct {
	fset     *token.FileSet
	pkgName  string
	fnName   string
	imports  importMap
	errVars  map[string]errKind
	ctxParam string // non-empty if enclosing function accepts a context.Context param
	loopDep  int
	findings []report.Finding
}

func checkFuncHygiene(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap) []report.Finding {
	a := &hygieneAnalyzer{
		fset:    fset,
		pkgName: pkgName,
		fnName:  fnName,
		imports: imports,
		errVars: make(map[string]errKind, 8),
	}
	a.ctxParam = a.collectFuncSignature(fd.Type)
	a.walkBlock(fd.Body)
	return a.findings
}

func (a *hygieneAnalyzer) collectFuncSignature(ft *ast.FuncType) string {
	if ft == nil {
		return ""
	}
	ctxParam := ""
	if ft.Params != nil {
		for _, field := range ft.Params.List {
			isErr := isErrorTypeExpr(field.Type)
			isCtx := a.imports.isContextType(field.Type)
			for _, name := range field.Names {
				if name.Name == "_" {
					continue
				}
				if isCtx && ctxParam == "" {
					ctxParam = name.Name
				}
				if isErr {
					a.errVars[name.Name] = errIsError
				} else {
					a.errVars[name.Name] = errNotError
				}
			}
		}
	}
	if ft.Results != nil {
		for _, field := range ft.Results.List {
			isErr := isErrorTypeExpr(field.Type)
			for _, name := range field.Names {
				if name.Name == "_" {
					continue
				}
				if isErr {
					a.errVars[name.Name] = errIsError
				} else {
					a.errVars[name.Name] = errNotError
				}
			}
		}
	}
	return ctxParam
}

func isErrorTypeExpr(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "error"
}

func (a *hygieneAnalyzer) walkBlock(b *ast.BlockStmt) {
	if b == nil {
		return
	}
	for i, stmt := range b.List {
		endsInReturn := blockReturnsAfter(b.List[i+1:])
		a.walkStmt(stmt, endsInReturn)
	}
}

func blockReturnsAfter(rest []ast.Stmt) bool {
	if len(rest) == 0 {
		return false
	}
	_, ok := rest[0].(*ast.ReturnStmt)
	return ok
}

func (a *hygieneAnalyzer) walkStmt(s ast.Stmt, nextReturns bool) {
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
				for i, name := range vs.Names {
					if name.Name == "_" {
						continue
					}
					if vs.Type != nil {
						if isErrorTypeExpr(vs.Type) {
							a.errVars[name.Name] = errIsError
						} else {
							a.errVars[name.Name] = errNotError
						}
					} else if i < len(vs.Values) {
						a.errVars[name.Name] = a.classifyErrExpr(vs.Values[i])
					}
				}
				for _, v := range vs.Values {
					a.walkExpr(v, false)
				}
			}
		}

	case *ast.AssignStmt:
		a.trackAssignErrors(st)
		for _, rhs := range st.Rhs {
			a.walkExpr(rhs, false)
		}

	case *ast.ExprStmt:
		a.walkExpr(st.X, false)

	case *ast.ReturnStmt:
		for _, r := range st.Results {
			a.walkExpr(r, false)
		}

	case *ast.IfStmt:
		if st.Init != nil {
			a.walkStmt(st.Init, false)
		}
		a.trackErrNilCond(st.Cond)
		a.walkExpr(st.Cond, false)
		a.walkBlock(st.Body)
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
						a.walkStmt(cs, blockReturnsAfter(c.Body[i+1:]))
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
						a.walkStmt(cs, blockReturnsAfter(c.Body[i+1:]))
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
						a.walkStmt(cs, blockReturnsAfter(c.Body[i+1:]))
					}
				}
			}
		}

	case *ast.ForStmt:
		if st.Init != nil {
			a.walkStmt(st.Init, false)
		}
		a.walkExpr(st.Cond, false)
		if st.Post != nil {
			a.walkStmt(st.Post, false)
		}
		a.loopDep++
		a.walkBlock(st.Body)
		a.loopDep--

	case *ast.RangeStmt:
		a.walkExpr(st.X, false)
		a.loopDep++
		a.walkBlock(st.Body)
		a.loopDep--

	case *ast.DeferStmt:
		if a.loopDep > 0 && !nextReturns {
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"defer_in_loop",
				a.pkgName,
				a.fnName,
				st.Pos(),
				report.SeverityError,
				"defer inside loop accumulates until enclosing function returns, leaking resources",
				"Close the resource explicitly at the end of the iteration or extract the loop body into a helper function or immediately-invoked closure.",
			))
		}
		a.walkExpr(st.Call, false)

	case *ast.GoStmt:
		// A `go func(){...}()` goroutine detaches from the caller's lifecycle.
		a.walkExpr(st.Call, true)

	case *ast.LabeledStmt:
		a.walkStmt(st.Stmt, nextReturns)

	case *ast.SendStmt:
		a.walkExpr(st.Chan, false)
		a.walkExpr(st.Value, false)
	}
}

func (a *hygieneAnalyzer) walkExpr(e ast.Expr, isGoLaunch bool) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if fl, ok := n.(*ast.FuncLit); ok {
			a.analyzeFuncLit(fl, isGoLaunch)
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		a.checkBrokenErrorWrap(ce)
		a.checkDroppedContext(ce)
		return true
	})
}

func (a *hygieneAnalyzer) analyzeFuncLit(fl *ast.FuncLit, detached bool) {
	if fl == nil || fl.Body == nil {
		return
	}
	sub := &hygieneAnalyzer{
		fset:    a.fset,
		pkgName: a.pkgName,
		fnName:  a.fnName,
		imports: a.imports,
		errVars: make(map[string]errKind, len(a.errVars)+4),
		loopDep: 0, // A closure has its own defer scope; defer inside it runs when closure exits.
	}
	for k, v := range a.errVars {
		sub.errVars[k] = v
	}
	ownCtx := sub.collectFuncSignature(fl.Type)
	if ownCtx != "" {
		sub.ctxParam = ownCtx
	} else if !detached && a.ctxParam != "" && !paramShadows(fl.Type, a.ctxParam) {
		sub.ctxParam = a.ctxParam
	}
	sub.walkBlock(fl.Body)
	a.findings = append(a.findings, sub.findings...)
}

func paramShadows(ft *ast.FuncType, name string) bool {
	if ft == nil || ft.Params == nil {
		return false
	}
	for _, field := range ft.Params.List {
		for _, n := range field.Names {
			if n.Name == name {
				return true
			}
		}
	}
	return false
}

// 1. Broken error wrapping: fmt.Errorf("... %v", err) instead of %w.
func (a *hygieneAnalyzer) checkBrokenErrorWrap(ce *ast.CallExpr) {
	if !a.imports.matchCall(ce, "fmt", "Errorf") || len(ce.Args) < 2 {
		return
	}
	fmtStr, ok := stringLitValue(ce.Args[0])
	if !ok {
		return
	}
	verbs := parseFormatVerbs(fmtStr)
	if len(verbs) == 0 {
		return
	}
	args := ce.Args[1:]

	// Collect argument indices already wrapped with %w so we never double-flag.
	wrappedIdx := make(map[int]bool)
	for _, v := range verbs {
		if v.verb == 'w' && v.argIdx >= 0 && v.argIdx < len(args) {
			wrappedIdx[v.argIdx] = true
		}
	}

	for _, v := range verbs {
		if v.verb != 'v' && v.verb != 's' {
			continue
		}
		if v.argIdx < 0 || v.argIdx >= len(args) || wrappedIdx[v.argIdx] {
			continue
		}
		arg := args[v.argIdx]
		if a.isErrorExpr(arg) {
			a.findings = append(a.findings, makeFinding(
				a.fset,
				"broken_error_wrap",
				a.pkgName,
				a.fnName,
				ce.Pos(),
				report.SeverityWarning,
				fmt.Sprintf("fmt.Errorf formats error argument with %s instead of %%w, breaking errors.Is/errors.As", v.raw),
				"Replace "+v.raw+" with %w in fmt.Errorf so callers can inspect the underlying error with errors.Is/errors.As.",
			))
			return // One finding per fmt.Errorf call is sufficient and clean.
		}
	}
}

// 2. Dropped context.Context: context.Background() / context.TODO() inside a function
// that already accepts a context.Context parameter.
func (a *hygieneAnalyzer) checkDroppedContext(ce *ast.CallExpr) {
	if a.ctxParam == "" {
		return
	}
	var dropped string
	if a.imports.matchCall(ce, "context", "Background") {
		dropped = "Background"
	} else if a.imports.matchCall(ce, "context", "TODO") {
		dropped = "TODO"
	} else {
		return
	}
	a.findings = append(a.findings, makeFinding(
		a.fset,
		"dropped_context",
		a.pkgName,
		a.fnName,
		ce.Pos(),
		report.SeverityWarning,
		fmt.Sprintf("context.%s() drops existing context.Context parameter %q", dropped, a.ctxParam),
		fmt.Sprintf("Propagate %q (or use context.WithoutCancel(%s) if intentionally detaching cancellation) instead of context.%s().", a.ctxParam, a.ctxParam, dropped),
	))
}

func (a *hygieneAnalyzer) trackAssignErrors(st *ast.AssignStmt) {
	// Single-value assignments: classify each LHS from its RHS.
	if len(st.Lhs) == len(st.Rhs) {
		for i, lhs := range st.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name == "_" {
				continue
			}
			k := a.classifyErrExpr(st.Rhs[i])
			if k != errUnknown {
				a.errVars[id.Name] = k
			} else if isLikelyErrName(id.Name) {
				if _, exists := a.errVars[id.Name]; !exists {
					a.errVars[id.Name] = errIsError
				}
			}
		}
		return
	}
	// Multi-return call: `v, err := foo()` -> last LHS named err/*Err is error.
	if len(st.Rhs) == 1 && len(st.Lhs) >= 2 {
		if id, ok := st.Lhs[len(st.Lhs)-1].(*ast.Ident); ok && id.Name != "_" && isLikelyErrName(id.Name) {
			a.errVars[id.Name] = errIsError
		}
	}
}

func (a *hygieneAnalyzer) trackErrNilCond(cond ast.Expr) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || (bin.Op != token.NEQ && bin.Op != token.EQL) {
		return
	}
	var id *ast.Ident
	if xid, ok := bin.X.(*ast.Ident); ok && isNilIdent(bin.Y) {
		id = xid
	} else if yid, ok := bin.Y.(*ast.Ident); ok && isNilIdent(bin.X) {
		id = yid
	}
	if id != nil && isLikelyErrName(id.Name) && a.errVars[id.Name] != errNotError {
		a.errVars[id.Name] = errIsError
	}
}

func (a *hygieneAnalyzer) classifyErrExpr(e ast.Expr) errKind {
	switch x := e.(type) {
	case *ast.BasicLit:
		return errNotError
	case *ast.CompositeLit:
		return errNotError
	case *ast.Ident:
		if k, ok := a.errVars[x.Name]; ok {
			return k
		}
	case *ast.CallExpr:
		if a.imports.matchCall(x, "errors", "New") ||
			a.imports.matchCall(x, "fmt", "Errorf") ||
			a.imports.matchCall(x, "errors", "Join") {
			return errIsError
		}
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" && len(x.Args) == 0 {
			return errNotError // err.Error() returns string
		}
	case *ast.SelectorExpr:
		if x.Sel != nil && (strings.HasPrefix(x.Sel.Name, "Err") || x.Sel.Name == "EOF") {
			return errIsError
		}
	}
	return errUnknown
}

func (a *hygieneAnalyzer) isErrorExpr(e ast.Expr) bool {
	if e == nil {
		return false
	}
	switch x := e.(type) {
	case *ast.Ident:
		if k, ok := a.errVars[x.Name]; ok {
			return k == errIsError
		}
		return isLikelyErrName(x.Name)
	case *ast.CallExpr:
		return a.classifyErrExpr(x) == errIsError
	case *ast.SelectorExpr:
		return a.classifyErrExpr(x) == errIsError
	}
	return false
}

func isLikelyErrName(name string) bool {
	if name == "err" || name == "Err" {
		return true
	}
	if len(name) > 3 && strings.HasSuffix(name, "Err") {
		return true
	}
	if len(name) > 4 && strings.HasPrefix(name, "err") && name[3] >= 'A' && name[3] <= 'Z' {
		return true
	}
	return false
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

type formatVerb struct {
	verb   byte
	raw    string
	argIdx int // 0-based index into fmt.Errorf's variadic args
}

// parseFormatVerbs parses Go fmt verbs with support for flags, width/precision
// including '*', and explicit '[n]' argument indices.
func parseFormatVerbs(format string) []formatVerb {
	var out []formatVerb
	nextArg := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			continue
		}
		start := i
		if i+1 >= len(format) {
			break
		}
		if format[i+1] == '%' {
			i++
			continue
		}
		j := i + 1
		// Flags.
		for j < len(format) && strings.ContainsRune("+-# 0", rune(format[j])) {
			j++
		}
		// Optional explicit arg index before width.
		explicitIdx := -1
		if idx, next, ok := parseArgIndex(format, j); ok {
			explicitIdx = idx
			j = next
		}
		// Width: digits or '*'.
		if j < len(format) && format[j] == '*' {
			if explicitIdx >= 0 {
				nextArg = explicitIdx + 1
				explicitIdx = -1
			} else {
				nextArg++
			}
			j++
		} else {
			for j < len(format) && format[j] >= '0' && format[j] <= '9' {
				j++
			}
		}
		// Precision.
		if j < len(format) && format[j] == '.' {
			j++
			if idx, next, ok := parseArgIndex(format, j); ok {
				if next < len(format) && format[next] == '*' {
					nextArg = idx + 1
					j = next + 1
				}
			} else if j < len(format) && format[j] == '*' {
				nextArg++
				j++
			} else {
				for j < len(format) && format[j] >= '0' && format[j] <= '9' {
					j++
				}
			}
		}
		// Optional explicit arg index right before verb.
		if idx, next, ok := parseArgIndex(format, j); ok {
			explicitIdx = idx
			j = next
		}
		if j >= len(format) {
			break
		}
		verb := format[j]
		argIdx := nextArg
		if explicitIdx >= 0 {
			argIdx = explicitIdx
		}
		nextArg = argIdx + 1
		out = append(out, formatVerb{
			verb:   verb,
			raw:    format[start : j+1],
			argIdx: argIdx,
		})
		i = j
	}
	return out
}

func parseArgIndex(s string, pos int) (int, int, bool) {
	if pos >= len(s) || s[pos] != '[' {
		return -1, pos, false
	}
	end := strings.IndexByte(s[pos+1:], ']')
	if end <= 0 {
		return -1, pos, false
	}
	numStr := s[pos+1 : pos+1+end]
	n, err := strconv.Atoi(numStr)
	if err != nil || n <= 0 {
		return -1, pos, false
	}
	return n - 1, pos + 1 + end + 1, true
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
