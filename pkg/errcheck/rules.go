// SPDX-License-Identifier: Apache-2.0

package errcheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	kindIgnoredError   = "errcheck_ignored_error"
	kindEmptyBranch    = "errcheck_empty_branch"
	kindSilentOkBranch = "errcheck_silent_ok_branch"
)

type funcErrSig struct {
	errIndex int // 0-based index of the error return value (-1 if none)
	numRets  int
}

type pkgFuncTable struct {
	funcs   map[string]funcErrSig // package-level func name -> sig
	methods map[string]funcErrSig // method name -> sig (only when unambiguous)
	ambig   map[string]bool
}

func collectPkgErrorFuncs(files []*ast.File) pkgFuncTable {
	tbl := pkgFuncTable{
		funcs:   make(map[string]funcErrSig),
		methods: make(map[string]funcErrSig),
		ambig:   make(map[string]bool),
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil || fd.Type == nil {
				continue
			}
			sig := extractErrSig(fd.Type)
			if fd.Recv == nil {
				if sig.errIndex >= 0 {
					tbl.funcs[fd.Name.Name] = sig
				}
				continue
			}
			name := fd.Name.Name
			if prev, exists := tbl.methods[name]; exists {
				if prev != sig {
					tbl.ambig[name] = true
				}
			} else {
				tbl.methods[name] = sig
			}
		}
	}
	return tbl
}

func extractErrSig(ft *ast.FuncType) funcErrSig {
	if ft == nil || ft.Results == nil {
		return funcErrSig{errIndex: -1}
	}
	idx := 0
	errIdx := -1
	for _, field := range ft.Results.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		if isErrorType(field.Type) {
			errIdx = idx + count - 1
		}
		idx += count
	}
	return funcErrSig{errIndex: errIdx, numRets: idx}
}

func isErrorType(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "error"
}

// stdlibErrFuncs maps "import/path.Func" -> error return index (0-based).
var stdlibErrFuncs = map[string]int{
	"os.WriteFile":              0,
	"os.ReadFile":               1,
	"os.Remove":                 0,
	"os.RemoveAll":              0,
	"os.Mkdir":                  0,
	"os.MkdirAll":               0,
	"os.Rename":                 0,
	"os.Chmod":                  0,
	"os.Chown":                  0,
	"os.Chdir":                  0,
	"os.Setenv":                 0,
	"os.Unsetenv":               0,
	"os.Truncate":               0,
	"os.Symlink":                0,
	"os.Link":                   0,
	"os.Open":                   1,
	"os.OpenFile":               1,
	"os.Create":                 1,
	"os.Stat":                   1,
	"io.Copy":                   1,
	"io.CopyN":                  1,
	"io.CopyBuffer":             1,
	"io.WriteString":            1,
	"io.ReadFull":               1,
	"io.ReadAtLeast":            1,
	"io.ReadAll":                1,
	"encoding/json.Unmarshal":   0,
	"encoding/json.Marshal":     1,
	"encoding/xml.Unmarshal":    0,
	"encoding/xml.Marshal":      1,
	"path/filepath.Walk":        0,
	"path/filepath.WalkDir":     0,
	"strconv.Atoi":              1,
	"strconv.ParseInt":          1,
	"strconv.ParseUint":         1,
	"strconv.ParseFloat":        1,
	"strconv.ParseBool":         1,
	"net/http.ListenAndServe":   0,
	"net/http.ListenAndServeTLS": 0,
	"database/sql.Open":         1,
	"fmt.Fprintf":               1,
	"fmt.Fprintln":              1,
	"fmt.Fprint":                1,
	"fmt.Sscanf":                1,
	"fmt.Fscanf":                1,
}

// knownErrMethods maps method name -> error return index for common stdlib/IO methods.
var knownErrMethods = map[string]int{
	"Close":            0,
	"Flush":            0,
	"Sync":             0,
	"Write":            1,
	"WriteString":      1,
	"WriteByte":        0,
	"Encode":           0,
	"Decode":           0,
	"Commit":           0,
	"Rollback":         0,
	"Exec":             1,
	"ExecContext":      1,
	"Scan":             0,
	"Run":              0,
	"Start":            0,
	"Wait":             0,
	"Shutdown":         0,
	"SetDeadline":      0,
	"SetReadDeadline":  0,
	"SetWriteDeadline": 0,
	"ListenAndServe":   0,
}

func checkFileErrors(fset *token.FileSet, pkgName string, f *ast.File, im importMap, pkgFuncs pkgFuncTable, opts Options) []report.Finding {
	var out []report.Finding
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fnName := formatFuncName(fd)
		out = append(out, checkFuncBody(fset, pkgName, fnName, fd.Type, fd.Body, im, pkgFuncs, opts)...)
	}
	return out
}

func checkFuncBody(fset *token.FileSet, pkgName, fnName string, ftype *ast.FuncType, body *ast.BlockStmt, im importMap, pkgFuncs pkgFuncTable, opts Options) []report.Finding {
	var out []report.Finding

	// Track local variables that are safe non-failing writers (bytes.Buffer, strings.Builder, hash.Hash)
	// and read-only handles (os.Open, http.Get, io.NopCloser, sql.Rows) plus local error-returning funcs.
	safeWriterVars := make(map[string]bool)
	readOnlyVars := make(map[string]bool)
	localErrFuncs := make(map[string]funcErrSig)

	if ftype != nil && ftype.Params != nil {
		for _, field := range ftype.Params.List {
			isSafeW := isSafeWriterType(field.Type, im)
			isRO := isReadOnlyHandleType(field.Type, im)
			fnSig := funcErrSig{errIndex: -1}
			if ft, ok := field.Type.(*ast.FuncType); ok {
				fnSig = extractErrSig(ft)
			}
			for _, name := range field.Names {
				if isSafeW {
					safeWriterVars[name.Name] = true
				}
				if isRO {
					readOnlyVars[name.Name] = true
				}
				if fnSig.errIndex >= 0 {
					localErrFuncs[name.Name] = fnSig
				}
			}
		}
	}

	var walkBlock func(stmts []ast.Stmt)
	var walkStmt func(s ast.Stmt, nextStmts []ast.Stmt)

	walkBlock = func(stmts []ast.Stmt) {
		for i, s := range stmts {
			walkStmt(s, stmts[i+1:])
		}
	}

	checkCallErr := func(ce *ast.CallExpr, discardedAll bool, lhs []ast.Expr) {
		errIdx, label, ok := resolveErrorCall(ce, im, pkgFuncs, localErrFuncs, safeWriterVars, readOnlyVars, opts)
		if !ok {
			return
		}
		if discardedAll {
			out = append(out, makeFinding(
				fset, kindIgnoredError, pkgName, fnName, ce.Pos(), report.SeverityError,
				fmt.Sprintf("error return value of %s is ignored", label),
				fmt.Sprintf("check and handle the error returned by %s", label),
			))
			return
		}
		// Assignment like `_ = fn()` or `x, _ := fn()`.
		if len(lhs) == 1 && isBlankIdent(lhs[0]) {
			out = append(out, makeFinding(
				fset, kindIgnoredError, pkgName, fnName, ce.Pos(), report.SeverityError,
				fmt.Sprintf("error return value of %s is explicitly discarded with _", label),
				fmt.Sprintf("handle or propagate the error returned by %s instead of discarding it", label),
			))
			return
		}
		if errIdx >= 0 && errIdx < len(lhs) && isBlankIdent(lhs[errIdx]) {
			out = append(out, makeFinding(
				fset, kindIgnoredError, pkgName, fnName, ce.Pos(), report.SeverityError,
				fmt.Sprintf("error return value of %s is explicitly discarded with _", label),
				fmt.Sprintf("assign and check the error returned by %s", label),
			))
		}
	}

	inspectNestedFuncLits := func(n ast.Node) {
		ast.Inspect(n, func(sub ast.Node) bool {
			if fl, ok := sub.(*ast.FuncLit); ok {
				if fl.Body != nil {
					out = append(out, checkFuncBody(fset, pkgName, fnName+"$func", fl.Type, fl.Body, im, pkgFuncs, opts)...)
				}
				return false
			}
			return true
		})
	}

	walkStmt = func(s ast.Stmt, nextStmts []ast.Stmt) {
		if s == nil {
			return
		}
		switch st := s.(type) {
		case *ast.BlockStmt:
			walkBlock(st.List)

		case *ast.DeclStmt:
			gd, ok := st.Decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				return
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				isSafeW := isSafeWriterType(vs.Type, im)
				isRO := isReadOnlyHandleType(vs.Type, im)
				for i, name := range vs.Names {
					if isSafeW {
						safeWriterVars[name.Name] = true
					}
					if isRO {
						readOnlyVars[name.Name] = true
					}
					if i < len(vs.Values) {
						classifyLocalVar(name.Name, vs.Values[i], im, safeWriterVars, readOnlyVars, localErrFuncs)
						inspectNestedFuncLits(vs.Values[i])
					}
				}
			}

		case *ast.ExprStmt:
			if ce, ok := st.X.(*ast.CallExpr); ok {
				checkCallErr(ce, true, nil)
			}
			inspectNestedFuncLits(st.X)

		case *ast.AssignStmt:
			if len(st.Rhs) == 1 {
				if ce, ok := st.Rhs[0].(*ast.CallExpr); ok {
					checkCallErr(ce, false, st.Lhs)
				}
				if len(st.Lhs) >= 1 {
					if id, ok := st.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						classifyLocalVar(id.Name, st.Rhs[0], im, safeWriterVars, readOnlyVars, localErrFuncs)
					}
				}
			} else {
				for i, rhs := range st.Rhs {
					if i < len(st.Lhs) {
						if ce, ok := rhs.(*ast.CallExpr); ok {
							checkCallErr(ce, false, []ast.Expr{st.Lhs[i]})
						}
						if id, ok := st.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
							classifyLocalVar(id.Name, rhs, im, safeWriterVars, readOnlyVars, localErrFuncs)
						}
					}
				}
			}
			for _, rhs := range st.Rhs {
				inspectNestedFuncLits(rhs)
			}

		case *ast.DeferStmt:
			if st.Call != nil {
				checkCallErr(st.Call, true, nil)
				inspectNestedFuncLits(st.Call)
			}

		case *ast.GoStmt:
			if st.Call != nil {
				inspectNestedFuncLits(st.Call)
			}

		case *ast.IfStmt:
			// Check init statement (e.g. discarded error inside init).
			if st.Init != nil {
				walkStmt(st.Init, nil)
			}

			// Rule 2: Empty `if err != nil {}` block.
			if errVar, ok := isErrNotNilCond(st.Cond); ok && isEmptyBlock(st.Body) {
				out = append(out, makeFinding(
					fset, kindEmptyBranch, pkgName, fnName, st.Pos(), report.SeverityError,
					fmt.Sprintf("empty if %s != nil {} block swallows error", errVar),
					fmt.Sprintf("log, wrap, or return %s inside the error branch", errVar),
				))
			}

			// Rule 3: Silent failure swallowing in `if ..., err := ...; err == nil { ... }` without else.
			if errVar, ok := isErrNilCond(st.Cond); ok && st.Else == nil {
				if st.Init != nil && assignsVar(st.Init, errVar) {
					// Scoped to the if-statement: without an else branch, err != nil is unreachable and silently lost.
					// Allow intentional fallback pattern: `if v, err := parse(s); err == nil { return v }` when followed by a fallback statement.
					if !(endsWithReturn(st.Body) && len(nextStmts) > 0) {
						out = append(out, makeFinding(
							fset, kindSilentOkBranch, pkgName, fnName, st.Pos(), report.SeverityWarning,
							fmt.Sprintf("if %s == nil branch has no else clause; non-nil %s is silently swallowed", errVar, errVar),
							fmt.Sprintf("add an else branch to handle or log %s, or invert to `if %s != nil`", errVar, errVar),
						))
					}
				} else if !blockReferencesIdent(nextStmts, errVar) && !(endsWithReturn(st.Body) && len(nextStmts) > 0) {
					out = append(out, makeFinding(
						fset, kindSilentOkBranch, pkgName, fnName, st.Pos(), report.SeverityWarning,
						fmt.Sprintf("if %s == nil branch has no else clause and %s is never handled afterwards", errVar, errVar),
						fmt.Sprintf("handle %s in an else branch or return it", errVar),
					))
				}
			}

			walkBlock(st.Body.List)
			if st.Else != nil {
				walkStmt(st.Else, nextStmts)
			}

		case *ast.ForStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil)
			}
			walkBlock(st.Body.List)
		case *ast.RangeStmt:
			walkBlock(st.Body.List)
		case *ast.SwitchStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil)
			}
			walkBlock(st.Body.List)
		case *ast.TypeSwitchStmt:
			if st.Init != nil {
				walkStmt(st.Init, nil)
			}
			walkBlock(st.Body.List)
		case *ast.CaseClause:
			walkBlock(st.Body)
		case *ast.SelectStmt:
			walkBlock(st.Body.List)
		case *ast.CommClause:
			walkBlock(st.Body)
		case *ast.LabeledStmt:
			walkStmt(st.Stmt, nextStmts)
		}
	}

	walkBlock(body.List)
	return out
}

func resolveErrorCall(
	ce *ast.CallExpr,
	im importMap,
	pkgFuncs pkgFuncTable,
	localErrFuncs map[string]funcErrSig,
	safeWriterVars map[string]bool,
	readOnlyVars map[string]bool,
	opts Options,
) (int, string, bool) {
	switch fun := ce.Fun.(type) {
	case *ast.Ident:
		if opts.isAllowlisted(fun.Name) {
			return -1, "", false
		}
		if sig, ok := localErrFuncs[fun.Name]; ok && sig.errIndex >= 0 {
			return sig.errIndex, fun.Name + "()", true
		}
		if sig, ok := pkgFuncs.funcs[fun.Name]; ok && sig.errIndex >= 0 {
			return sig.errIndex, fun.Name + "()", true
		}
		return -1, "", false

	case *ast.SelectorExpr:
		method := fun.Sel.Name
		if pkgPath := im.pkgPathOf(fun.X); pkgPath != "" {
			fullKey := pkgPath + "." + method
			shortKey := pathBase(pkgPath) + "." + method
			if opts.isAllowlisted(fullKey) || opts.isAllowlisted(shortKey) {
				return -1, "", false
			}
			// fmt.Print / Println / Printf allowlist.
			if pkgPath == "fmt" && (method == "Print" || method == "Println" || method == "Printf") {
				if !opts.CheckFmtPrint {
					return -1, "", false
				}
				return 1, "fmt." + method + "()", true
			}
			if errIdx, ok := stdlibErrFuncs[fullKey]; ok {
				return errIdx, shortKey + "()", true
			}
			return -1, "", false
		}

		// Method call on a receiver.
		if opts.isAllowlisted(method) {
			return -1, "", false
		}

		// Exclude safe non-failing writers (bytes.Buffer, strings.Builder, hash.Hash).
		if recvName := rootIdentName(fun.X); recvName != "" && safeWriterVars[recvName] {
			if method == "Write" || method == "WriteString" || method == "WriteByte" || method == "WriteRune" {
				return -1, "", false
			}
		}

		// Allowlist Close() on read-only handles when configured.
		if method == "Close" && opts.AllowReadOnlyClose {
			if isReadOnlyReceiver(fun.X, readOnlyVars) {
				return -1, "", false
			}
		}

		// Check same-package methods first if unambiguous.
		if !pkgFuncs.ambig[method] {
			if sig, ok := pkgFuncs.methods[method]; ok {
				if sig.errIndex >= 0 {
					return sig.errIndex, method + "()", true
				}
				// Known same-package method that does NOT return error -> do not fall through to knownErrMethods.
				return -1, "", false
			}
		}

		// Well-known stdlib/IO error-returning method names.
		if errIdx, ok := knownErrMethods[method]; ok {
			return errIdx, method + "()", true
		}
	}
	return -1, "", false
}

func pathBase(p string) string {
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

func isBlankIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "_"
}

func isEmptyBlock(b *ast.BlockStmt) bool {
	if b == nil {
		return true
	}
	for _, s := range b.List {
		if _, ok := s.(*ast.EmptyStmt); !ok {
			return false
		}
	}
	return true
}

func isErrNotNilCond(cond ast.Expr) (string, bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return "", false
	}
	return matchErrNilPair(bin.X, bin.Y)
}

func isErrNilCond(cond ast.Expr) (string, bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.EQL {
		return "", false
	}
	return matchErrNilPair(bin.X, bin.Y)
}

func matchErrNilPair(x, y ast.Expr) (string, bool) {
	if id, ok := x.(*ast.Ident); ok && isNilIdent(y) && looksLikeErrName(id.Name) {
		return id.Name, true
	}
	if id, ok := y.(*ast.Ident); ok && isNilIdent(x) && looksLikeErrName(id.Name) {
		return id.Name, true
	}
	return "", false
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

func looksLikeErrName(name string) bool {
	return name == "err" || strings.HasSuffix(name, "Err") || strings.HasPrefix(name, "err")
}

func assignsVar(s ast.Stmt, name string) bool {
	as, ok := s.(*ast.AssignStmt)
	if !ok {
		return false
	}
	for _, lhs := range as.Lhs {
		if id, ok := lhs.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

func endsWithReturn(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	switch b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt, *ast.BranchStmt:
		return true
	}
	return false
}

func blockReferencesIdent(stmts []ast.Stmt, name string) bool {
	found := false
	for _, s := range stmts {
		ast.Inspect(s, func(n ast.Node) bool {
			if found {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == name {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func isSafeWriterType(expr ast.Expr, im importMap) bool {
	if expr == nil {
		return false
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	p := im.pkgPathOf(sel.X)
	return (p == "bytes" && sel.Sel.Name == "Buffer") ||
		(p == "strings" && sel.Sel.Name == "Builder") ||
		(p == "hash" && sel.Sel.Name == "Hash")
}

func isReadOnlyHandleType(expr ast.Expr, im importMap) bool {
	if expr == nil {
		return false
	}
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return false
	}
	p := im.pkgPathOf(sel.X)
	return (p == "io" && sel.Sel.Name == "ReadCloser") ||
		(p == "database/sql" && sel.Sel.Name == "Rows")
}

func classifyLocalVar(
	name string,
	rhs ast.Expr,
	im importMap,
	safeWriterVars map[string]bool,
	readOnlyVars map[string]bool,
	localErrFuncs map[string]funcErrSig,
) {
	switch v := rhs.(type) {
	case *ast.FuncLit:
		sig := extractErrSig(v.Type)
		if sig.errIndex >= 0 {
			localErrFuncs[name] = sig
		}
	case *ast.CompositeLit:
		if isSafeWriterType(v.Type, im) {
			safeWriterVars[name] = true
		}
	case *ast.UnaryExpr:
		if v.Op == token.AND {
			if cl, ok := v.X.(*ast.CompositeLit); ok && isSafeWriterType(cl.Type, im) {
				safeWriterVars[name] = true
			}
		}
	case *ast.CallExpr:
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel != nil {
			p := im.pkgPathOf(sel.X)
			if (p == "bytes" && sel.Sel.Name == "NewBuffer") ||
				(p == "bytes" && sel.Sel.Name == "NewBufferString") ||
				(p == "crypto/sha256" && sel.Sel.Name == "New") ||
				(p == "crypto/sha512" && sel.Sel.Name == "New") ||
				(p == "crypto/md5" && sel.Sel.Name == "New") {
				safeWriterVars[name] = true
			}
			if (p == "os" && sel.Sel.Name == "Open") ||
				(p == "io" && sel.Sel.Name == "NopCloser") ||
				(p == "net/http" && (sel.Sel.Name == "Get" || sel.Sel.Name == "Head")) {
				readOnlyVars[name] = true
			}
			if sel.Sel.Name == "Query" || sel.Sel.Name == "QueryContext" {
				readOnlyVars[name] = true
			}
		}
	}
}

func rootIdentName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return rootIdentName(x.X)
	}
	return ""
}

func isReadOnlyReceiver(e ast.Expr, readOnlyVars map[string]bool) bool {
	if sel, ok := e.(*ast.SelectorExpr); ok && sel.Sel != nil && sel.Sel.Name == "Body" {
		return true
	}
	if name := rootIdentName(e); name != "" && readOnlyVars[name] {
		return true
	}
	return false
}
