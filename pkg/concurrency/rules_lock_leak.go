package concurrency

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL019 (Part 1): Copy-of-Lock by Value Prover.
// Builds the transitive closure of types in the package that contain or embed
// a non-copyable sync lock (`sync.Mutex`, `sync.RWMutex`, `sync.WaitGroup`,
// `sync.Cond`, `sync.Once`, `sync.Pool`, `sync.Map`), and flags:
//   - Methods with value receivers on lock-containing structs
//   - Function parameters taking lock types or lock-containing structs by value
//   - Functions returning lock-containing structs by value
//   - Value assignments `b := a` / `b = a` copying a lock variable by value
func checkLockCopyByValue(fset *token.FileSet, pkgName string, files []*ast.File, fileImports map[*ast.File]importMap) []report.Finding {
	// Step 1: discover all struct definitions in the package.
	structDefs := make(map[string]*ast.StructType)
	structImport := make(map[string]importMap)
	for _, f := range files {
		im := fileImports[f]
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if st, ok := ts.Type.(*ast.StructType); ok {
					structDefs[ts.Name.Name] = st
					structImport[ts.Name.Name] = im
				}
			}
		}
	}

	// Step 2: fixed-point closure of structs containing a lock by value (NOT pointer).
	lockStructs := make(map[string]bool)
	changed := true
	for changed {
		changed = false
		for name, st := range structDefs {
			if lockStructs[name] || st.Fields == nil {
				continue
			}
			im := structImport[name]
			for _, field := range st.Fields.List {
				if isNoCopyLockType(field.Type, im, lockStructs) {
					lockStructs[name] = true
					changed = true
					break
				}
			}
		}
	}

	var findings []report.Finding

	// Step 3: inspect all functions and methods in the package.
	for _, f := range files {
		im := fileImports[f]
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fnName := formatFuncName(fd)

			// 3a. Value receiver on lock-containing struct.
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				recvType := fd.Recv.List[0].Type
				if id, ok := recvType.(*ast.Ident); ok && lockStructs[id.Name] {
					findings = append(findings, makeFinding(
						fset, RuleLockMisuse, "lock_copy_value_receiver", pkgName, fnName, fd.Recv.Pos(),
						report.SeverityError,
						fmt.Sprintf("lock copy by value: method %s has a value receiver %q which embeds/contains a sync lock", fnName, id.Name),
						fmt.Sprintf("change receiver to pointer `(*%s)` so the lock is never copied", id.Name),
					))
				}
			}

			// 3b. Parameters passed by value.
			if fd.Type.Params != nil {
				for _, p := range fd.Type.Params.List {
					if typeName, isLock := describeNoCopyLockType(p.Type, im, lockStructs); isLock {
						findings = append(findings, makeFinding(
							fset, RuleLockMisuse, "lock_copy_param", pkgName, fnName, p.Pos(),
							report.SeverityError,
							fmt.Sprintf("lock copy by value: parameter of type %s is passed by value", typeName),
							fmt.Sprintf("pass `*%s` by pointer instead of copying the lock by value", typeName),
						))
					}
				}
			}

			// 3c. Return value of lock-containing struct by value.
			if fd.Type.Results != nil {
				for _, r := range fd.Type.Results.List {
					if typeName, isLock := describeNoCopyLockType(r.Type, im, lockStructs); isLock {
						findings = append(findings, makeFinding(
							fset, RuleLockMisuse, "lock_copy_return", pkgName, fnName, r.Pos(),
							report.SeverityError,
							fmt.Sprintf("lock copy by value: function %s returns %s by value", fnName, typeName),
							fmt.Sprintf("return `*%s` by pointer instead", typeName),
						))
					}
				}
			}

			// 3d. Local lock variable copied by value assignment (`b := mu` / `b = mu`).
			if fd.Body != nil {
				findings = append(findings, checkLocalLockValueCopies(fset, pkgName, fnName, fd.Body, im, lockStructs)...)
			}
		}
	}

	return findings
}

func checkLocalLockValueCopies(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt, im importMap, lockStructs map[string]bool) []report.Finding {
	lockVars := make(map[string]string) // varName -> typeName
	var findings []report.Finding

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ValueSpec:
			if typeName, ok := describeNoCopyLockType(node.Type, im, lockStructs); ok {
				for _, name := range node.Names {
					lockVars[name.Name] = typeName
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range node.Rhs {
				if i >= len(node.Lhs) {
					break
				}
				lhsName := exprIdentName(node.Lhs[i])
				// Track `x := MyLockStruct{}` (not `&MyLockStruct{}`).
				if cl, ok := rhs.(*ast.CompositeLit); ok {
					if typeName, isLock := describeNoCopyLockType(cl.Type, im, lockStructs); isLock && lhsName != "" && lhsName != "_" {
						lockVars[lhsName] = typeName
					}
					continue
				}
				// Flag `y := x` or `y = x` where x is a known lock value.
				if srcName := exprIdentName(rhs); srcName != "" {
					if typeName, isLock := lockVars[srcName]; isLock {
						findings = append(findings, makeFinding(
							fset, RuleLockMisuse, "lock_copy_assign", pkgName, fnName, node.Pos(),
							report.SeverityError,
							fmt.Sprintf("lock copy by value: assignment copies %s variable %q by value", typeName, srcName),
							fmt.Sprintf("take a pointer `&%s` instead of copying the lock value", srcName),
						))
					}
				}
			}
		}
		return true
	})

	return findings
}

// SYUBIL019 (Part 2): `defer mu.Unlock()` / `defer mu.RUnlock()` inside a loop.
// Ignores defers inside an immediately-invoked closure `func() { defer mu.Unlock() }()`
// because wrapping a loop iteration in a closure is the idiomatic Go fix.
func checkDeferUnlockInLoop(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	var walk func(n ast.Node, loopDepth int)
	walk = func(n ast.Node, loopDepth int) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.FuncLit:
			// A closure creates a fresh defer frame, so loopDepth resets to 0 inside it.
			if node.Body != nil {
				for _, st := range node.Body.List {
					walk(st, 0)
				}
			}
		case *ast.ForStmt:
			if node.Body != nil {
				for _, st := range node.Body.List {
					walk(st, loopDepth+1)
				}
			}
		case *ast.RangeStmt:
			if node.Body != nil {
				for _, st := range node.Body.List {
					walk(st, loopDepth+1)
				}
			}
		case *ast.DeferStmt:
			if loopDepth > 0 && isUnlockCall(node.Call) {
				findings = append(findings, makeFinding(
					fset, RuleLockMisuse, "defer_unlock_in_loop", pkgName, fnName, node.Pos(),
					report.SeverityError,
					"defer Unlock()/RUnlock() inside a loop holds the lock until the entire function returns, causing deadlocks and contention",
					"call `Unlock()` explicitly at the end of each iteration or wrap the loop body in a helper function / closure",
				))
			}
		case *ast.BlockStmt:
			for _, st := range node.List {
				walk(st, loopDepth)
			}
		case *ast.IfStmt:
			if node.Body != nil {
				walk(node.Body, loopDepth)
			}
			if node.Else != nil {
				walk(node.Else, loopDepth)
			}
		case *ast.SwitchStmt:
			if node.Body != nil {
				walk(node.Body, loopDepth)
			}
		case *ast.TypeSwitchStmt:
			if node.Body != nil {
				walk(node.Body, loopDepth)
			}
		case *ast.SelectStmt:
			if node.Body != nil {
				walk(node.Body, loopDepth)
			}
		case *ast.CaseClause:
			for _, st := range node.Body {
				walk(st, loopDepth)
			}
		case *ast.CommClause:
			for _, st := range node.Body {
				walk(st, loopDepth)
			}
		}
	}

	walk(fd.Body, 0)
	return findings
}

// SYUBIL020: Resource & Timer Leaks Prover.
// Detects:
//   - `time.After(...)` inside `for { select { ... } }` (timer allocation & GC pressure per iteration)
//   - `sql.Rows`, `http.Response.Body`, and `os.File` missing `Close()` (with escape analysis)
func checkTimerAndResourceLeaks(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	var findings []report.Finding
	findings = append(findings, checkTimeAfterInSelectLoop(fset, pkgName, fnName, fd, im)...)
	findings = append(findings, checkUnclosedResources(fset, pkgName, fnName, fd, im)...)
	return findings
}

func checkTimeAfterInSelectLoop(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	if !im.hasPath["time"] {
		return nil
	}
	var findings []report.Finding

	var walk func(n ast.Node, inLoop, inSelect bool)
	walk = func(n ast.Node, inLoop, inSelect bool) {
		if n == nil {
			return
		}
		switch node := n.(type) {
		case *ast.ForStmt:
			if node.Body != nil {
				walk(node.Body, true, inSelect)
			}
		case *ast.RangeStmt:
			if node.Body != nil {
				walk(node.Body, true, inSelect)
			}
		case *ast.SelectStmt:
			if node.Body != nil {
				walk(node.Body, inLoop, true)
			}
		case *ast.CallExpr:
			if inLoop && inSelect && im.matchCall(node, "time", "After") {
				findings = append(findings, makeFinding(
					fset, RuleResourceTimer, "time_after_in_select_loop", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"time.After() inside a `for { select { ... } }` loop allocates a new timer every iteration",
					"allocate a single `t := time.NewTimer(d)` before the loop, `defer t.Stop()`, and `t.Reset(d)` per iteration",
				))
				return
			}
			for _, arg := range node.Args {
				walk(arg, inLoop, inSelect)
			}
		case *ast.BlockStmt:
			for _, st := range node.List {
				walk(st, inLoop, inSelect)
			}
		case *ast.CommClause:
			if node.Comm != nil {
				walk(node.Comm, inLoop, inSelect)
			}
			for _, st := range node.Body {
				walk(st, inLoop, inSelect)
			}
		case *ast.ExprStmt:
			walk(node.X, inLoop, inSelect)
		case *ast.AssignStmt:
			for _, rhs := range node.Rhs {
				walk(rhs, inLoop, inSelect)
			}
		case *ast.UnaryExpr:
			walk(node.X, inLoop, inSelect)
		case *ast.IfStmt:
			if node.Body != nil {
				walk(node.Body, inLoop, inSelect)
			}
			if node.Else != nil {
				walk(node.Else, inLoop, inSelect)
			}
		}
	}

	walk(fd.Body, false, false)
	return findings
}

type trackedResource struct {
	name   string
	kind   string // "http_body", "sql_rows", "os_file"
	pos    token.Pos
	closed bool
}

func checkUnclosedResources(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	resources := make(map[string]*trackedResource)
	var findings []report.Finding

	// Pass 1: locate opened resources (os.File, http.Response, sql.Rows).
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 1 {
			return true
		}
		ce, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		resKind := classifyResourceOpen(ce, len(as.Lhs), im)
		if resKind == "" {
			return true
		}
		name := exprIdentName(as.Lhs[0])
		if name == "_" {
			findings = append(findings, makeFinding(
				fset, RuleResourceTimer, "unclosed_"+resKind, pkgName, fnName, as.Pos(),
				report.SeverityError,
				fmt.Sprintf("opened %s resource is discarded with '_' and never closed", resourceLabel(resKind)),
				fmt.Sprintf("bind the %s and close it with `defer ...Close()`", resourceLabel(resKind)),
			))
			return true
		}
		if name != "" {
			resources[name] = &trackedResource{
				name: name,
				kind: resKind,
				pos:  as.Pos(),
			}
		}
		return true
	})

	if len(resources) == 0 {
		return findings
	}

	// Pass 2: verify each tracked resource is Closed or escapes (returned, stored, passed).
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				// Direct: f.Close() or rows.Close()
				if id, ok := sel.X.(*ast.Ident); ok {
					if tr, exists := resources[id.Name]; exists {
						tr.closed = true
					}
				}
				// Body: resp.Body.Close()
				if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "Body" {
					if id, ok := inner.X.(*ast.Ident); ok {
						if tr, exists := resources[id.Name]; exists {
							tr.closed = true
						}
					}
				}
			}
			// Passed as argument to another function (ownership may transfer or helper closes it).
			for _, arg := range node.Args {
				if id, ok := arg.(*ast.Ident); ok {
					if tr, exists := resources[id.Name]; exists {
						tr.closed = true
					}
				}
				if sel, ok := arg.(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
					if id, ok := sel.X.(*ast.Ident); ok {
						if tr, exists := resources[id.Name]; exists && tr.kind == "http_body" {
							// Only consider escaped if passed to something other than io.ReadAll/io.Copy/json.NewDecoder
							if !isBodyReaderCall(node, im) {
								tr.closed = true
							}
						}
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				markResourceEscaped(res, resources)
			}
		case *ast.AssignStmt:
			for i, lhs := range node.Lhs {
				if _, isSel := lhs.(*ast.SelectorExpr); isSel && i < len(node.Rhs) {
					markResourceEscaped(node.Rhs[i], resources)
				}
				if _, isIdx := lhs.(*ast.IndexExpr); isIdx && i < len(node.Rhs) {
					markResourceEscaped(node.Rhs[i], resources)
				}
			}
		case *ast.KeyValueExpr:
			markResourceEscaped(node.Value, resources)
		}
		return true
	})

	for _, tr := range resources {
		if !tr.closed {
			closeHint := fmt.Sprintf("defer %s.Close()", tr.name)
			if tr.kind == "http_body" {
				closeHint = fmt.Sprintf("defer %s.Body.Close()", tr.name)
			}
			findings = append(findings, makeFinding(
				fset, RuleResourceTimer, "unclosed_"+tr.kind, pkgName, fnName, tr.pos,
				report.SeverityError,
				fmt.Sprintf("resource leak: %s %q is never closed", resourceLabel(tr.kind), tr.name),
				fmt.Sprintf("add `%s` immediately after checking the error", closeHint),
			))
		}
	}
	return findings
}

func isNoCopyLockType(t ast.Expr, im importMap, lockStructs map[string]bool) bool {
	_, ok := describeNoCopyLockType(t, im, lockStructs)
	return ok
}

func describeNoCopyLockType(t ast.Expr, im importMap, lockStructs map[string]bool) (string, bool) {
	// Pointer to lock (*sync.Mutex, *MyStruct) is NOT a copy by value!
	if _, isPtr := t.(*ast.StarExpr); isPtr {
		return "", false
	}
	switch x := t.(type) {
	case *ast.SelectorExpr:
		if im.pkgPathOf(x.X) == "sync" {
			switch x.Sel.Name {
			case "Mutex", "RWMutex", "WaitGroup", "Cond", "Once", "Pool", "Map":
				return "sync." + x.Sel.Name, true
			}
		}
	case *ast.Ident:
		if lockStructs[x.Name] {
			return x.Name, true
		}
	}
	return "", false
}

func isUnlockCall(ce *ast.CallExpr) bool {
	if ce == nil {
		return false
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return sel.Sel.Name == "Unlock" || sel.Sel.Name == "RUnlock"
}

func classifyResourceOpen(ce *ast.CallExpr, lhsCount int, im importMap) string {
	// 1. os.File openers.
	if im.matchCall(ce, "os", "Open") ||
		im.matchCall(ce, "os", "Create") ||
		im.matchCall(ce, "os", "OpenFile") ||
		im.matchCall(ce, "os", "CreateTemp") {
		return "os_file"
	}

	// 2. http.Response openers.
	if im.hasPath["net/http"] {
		if im.matchCall(ce, "net/http", "Get") ||
			im.matchCall(ce, "net/http", "Post") ||
			im.matchCall(ce, "net/http", "PostForm") ||
			im.matchCall(ce, "net/http", "Head") {
			return "http_body"
		}
		if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && lhsCount == 2 {
			switch sel.Sel.Name {
			case "Do", "Get", "Post", "PostForm", "Head":
				if isHTTPClientReceiver(sel.X) {
					return "http_body"
				}
			}
		}
	}

	// 3. sql.Rows openers (require 2 LHS values `rows, err := db.Query(...)` and >=1 arg to exclude url.Query()).
	if sel, ok := ce.Fun.(*ast.SelectorExpr); ok && lhsCount == 2 && len(ce.Args) >= 1 {
		if sel.Sel.Name == "Query" || sel.Sel.Name == "QueryContext" {
			if im.hasPath["database/sql"] || isSQLReceiver(sel.X) {
				return "sql_rows"
			}
		}
	}

	return ""
}

func isHTTPClientReceiver(x ast.Expr) bool {
	name := ""
	switch v := x.(type) {
	case *ast.Ident:
		name = v.Name
	case *ast.SelectorExpr:
		name = v.Sel.Name
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "client") || lower == "hc" || lower == "httpc" || lower == "defaultclient"
}

func isSQLReceiver(x ast.Expr) bool {
	name := ""
	switch v := x.(type) {
	case *ast.Ident:
		name = v.Name
	case *ast.SelectorExpr:
		name = v.Sel.Name
	}
	lower := strings.ToLower(name)
	for _, kw := range []string{"db", "tx", "conn", "sql", "pool", "stmt"} {
		if lower == kw || strings.HasSuffix(lower, kw) {
			return true
		}
	}
	return false
}

func isBodyReaderCall(ce *ast.CallExpr, im importMap) bool {
	return im.matchCall(ce, "io", "ReadAll") ||
		im.matchCall(ce, "io", "Copy") ||
		im.matchCall(ce, "io/ioutil", "ReadAll") ||
		im.matchCall(ce, "encoding/json", "NewDecoder") ||
		im.matchCall(ce, "bufio", "NewScanner") ||
		im.matchCall(ce, "bufio", "NewReader")
}

func markResourceEscaped(e ast.Expr, resources map[string]*trackedResource) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if tr, exists := resources[id.Name]; exists {
				tr.closed = true
			}
		}
		return true
	})
}

func resourceLabel(kind string) string {
	switch kind {
	case "http_body":
		return "http.Response.Body"
	case "sql_rows":
		return "sql.Rows"
	case "os_file":
		return "os.File"
	default:
		return kind
	}
}
