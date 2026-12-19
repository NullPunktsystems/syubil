package security

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL012: Path Traversal & Symlink TOCTOU Prover.
// Detects:
//   - filepath.Join(..., tainted) flowing into filesystem I/O without containment
//     (filepath.Rel, strings.HasPrefix, filepath.Base, filepath.IsLocal, ".." check)
//   - os.Lstat(p) followed by os.Open/ReadFile/WriteFile/Create/OpenFile(p) without O_NOFOLLOW
func checkPathTraversalAndTOCTOU(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	var findings []report.Finding
	findings = append(findings, checkPathTraversal(fset, pkgName, fnName, fd, im)...)
	findings = append(findings, checkSymlinkTOCTOU(fset, pkgName, fnName, fd, im)...)
	return findings
}

type joinRecord struct {
	varName    string
	taintedArg string
	pos        token.Pos
	fromHTTP   bool
	usedInSink bool
	sanitized  bool
}

func checkPathTraversal(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	if !im.hasPath["path/filepath"] && !im.hasPath["path"] {
		return nil
	}

	// Collect string parameters as potential taint sources.
	tainted := make(map[string]bool)
	httpTainted := make(map[string]bool)
	sanitizedVars := make(map[string]bool)

	if fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			if isStringTypeExpr(field.Type) {
				for _, name := range field.Names {
					tainted[name.Name] = true
				}
			}
		}
	}

	var joins []*joinRecord
	joinByVar := make(map[string]*joinRecord)

	// Pass 1: track taint propagation, explicit sanitization, and filepath.Join calls.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) != 1 || len(node.Lhs) < 1 {
				return true
			}
			lhsName := exprIdentName(node.Lhs[0])
			if lhsName == "" || lhsName == "_" {
				return true
			}
			rhs := node.Rhs[0]

			// Explicit sanitization: x = filepath.Base(y)
			if ce, ok := rhs.(*ast.CallExpr); ok && (im.matchCall(ce, "path/filepath", "Base") || im.matchCall(ce, "path", "Base")) {
				sanitizedVars[lhsName] = true
				delete(tainted, lhsName)
				return true
			}

			// Explicit HTTP/external untrusted sources.
			if isUntrustedInputExpr(rhs, im) {
				tainted[lhsName] = true
				httpTainted[lhsName] = true
				return true
			}

			// filepath.Join(...) assignment.
			if ce, ok := rhs.(*ast.CallExpr); ok && isFilepathJoin(ce, im) {
				if argName, isHTTP := findTaintedJoinArg(ce, tainted, httpTainted, sanitizedVars, im); argName != "" {
					rec := &joinRecord{
						varName:    lhsName,
						taintedArg: argName,
						pos:        ce.Pos(),
						fromHTTP:   isHTTP,
					}
					joins = append(joins, rec)
					joinByVar[lhsName] = rec
				}
				return true
			}

			// Simple propagation: clean := filepath.Clean(p) or abs, err := filepath.Abs(p)
			if ce, ok := rhs.(*ast.CallExpr); ok && (im.matchCall(ce, "path/filepath", "Clean") || im.matchCall(ce, "path/filepath", "Abs")) && len(ce.Args) == 1 {
				if srcName := exprIdentName(ce.Args[0]); srcName != "" {
					if rec, ok := joinByVar[srcName]; ok {
						joinByVar[lhsName] = rec
					}
					if tainted[srcName] {
						tainted[lhsName] = true
						if httpTainted[srcName] {
							httpTainted[lhsName] = true
						}
					}
				}
				return true
			}

			// Direct variable copy: x := taintedVar
			if srcName := exprIdentName(rhs); srcName != "" {
				if tainted[srcName] {
					tainted[lhsName] = true
					if httpTainted[srcName] {
						httpTainted[lhsName] = true
					}
				}
				if rec, ok := joinByVar[srcName]; ok {
					joinByVar[lhsName] = rec
				}
			}

		case *ast.CallExpr:
			// Direct inline sink: os.ReadFile(filepath.Join(base, name))
			if isFileIOSink(node, im) {
				for _, arg := range node.Args {
					if ce, ok := arg.(*ast.CallExpr); ok && isFilepathJoin(ce, im) {
						if argName, isHTTP := findTaintedJoinArg(ce, tainted, httpTainted, sanitizedVars, im); argName != "" {
							rec := &joinRecord{
								taintedArg: argName,
								pos:        ce.Pos(),
								fromHTTP:   isHTTP,
								usedInSink: true,
							}
							joins = append(joins, rec)
						}
					}
				}
			}
		}
		return true
	})

	if len(joins) == 0 {
		return nil
	}

	// Pass 2: check for containment guards and filesystem I/O sinks.
	hasGlobalContainment := false
	checkedVars := make(map[string]bool)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}

		// Containment / sanitization checks.
		if im.matchCall(ce, "path/filepath", "Rel") || im.matchCall(ce, "path/filepath", "IsLocal") || im.matchCall(ce, "os", "OpenRoot") {
			hasGlobalContainment = true
			for _, a := range ce.Args {
				markCheckedExpr(a, checkedVars)
			}
		}
		if im.matchCall(ce, "strings", "HasPrefix") && len(ce.Args) >= 2 {
			markCheckedExpr(ce.Args[0], checkedVars)
			markCheckedExpr(ce.Args[1], checkedVars)
		}
		if (im.matchCall(ce, "strings", "Contains") || im.matchCall(ce, "strings", "ContainsAny")) && len(ce.Args) >= 2 {
			if lit, ok := isStringLit(ce.Args[1]); ok && (strings.Contains(lit, "..") || strings.Contains(lit, "/")) {
				markCheckedExpr(ce.Args[0], checkedVars)
			}
		}

		// Filesystem I/O sinks referencing a joined path variable.
		if isFileIOSink(ce, im) {
			for _, arg := range ce.Args {
				ast.Inspect(arg, func(sub ast.Node) bool {
					if id, ok := sub.(*ast.Ident); ok {
						if rec, exists := joinByVar[id.Name]; exists {
							rec.usedInSink = true
						}
					}
					return true
				})
			}
		}
		return true
	})

	var findings []report.Finding
	for _, rec := range joins {
		if hasGlobalContainment || rec.sanitized {
			continue
		}
		if rec.varName != "" && checkedVars[rec.varName] {
			continue
		}
		if checkedVars[rec.taintedArg] {
			continue
		}
		// Require either a filesystem sink or an explicit HTTP/untrusted source to avoid
		// false positives on pure path-construction helpers.
		if !rec.usedInSink && !rec.fromHTTP {
			continue
		}
		findings = append(findings, makeFinding(
			fset, RulePathTraversal, "path_traversal", pkgName, fnName, rec.pos,
			report.SeverityError,
			fmt.Sprintf("filepath.Join uses untrusted path component %q without containment verification", rec.taintedArg),
			"verify containment with `filepath.Rel(base, target)` (rejecting `..` prefix), `filepath.IsLocal`, or `os.OpenRoot`",
		))
	}
	return findings
}

func checkSymlinkTOCTOU(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	if !im.hasPath["os"] {
		return nil
	}

	lstatTargets := make(map[string]token.Pos)
	var findings []report.Finding

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if im.matchCall(ce, "os", "Lstat") && len(ce.Args) >= 1 {
			if key := pathExprKey(ce.Args[0]); key != "" {
				lstatTargets[key] = ce.Pos()
			}
			return true
		}
		if len(lstatTargets) == 0 {
			return true
		}

		isOpen := im.matchCall(ce, "os", "Open") ||
			im.matchCall(ce, "os", "ReadFile") ||
			im.matchCall(ce, "os", "WriteFile") ||
			im.matchCall(ce, "os", "Create")
		isOpenFile := im.matchCall(ce, "os", "OpenFile")

		if !isOpen && !isOpenFile {
			return true
		}
		if len(ce.Args) < 1 {
			return true
		}
		key := pathExprKey(ce.Args[0])
		if key == "" {
			return true
		}
		if _, seen := lstatTargets[key]; !seen {
			return true
		}
		if isOpenFile && len(ce.Args) >= 2 && exprMentionsIdent(ce.Args[1], "O_NOFOLLOW") {
			return true
		}
		findings = append(findings, makeFinding(
			fset, RulePathTraversal, "symlink_toctou", pkgName, fnName, ce.Pos(),
			report.SeverityError,
			fmt.Sprintf("TOCTOU symlink race: os.Lstat(%s) followed by file open without O_NOFOLLOW", key),
			"use `os.OpenFile(path, flags|syscall.O_NOFOLLOW, perm)` or `os.OpenRoot` and inspect the opened file descriptor with `f.Stat()`",
		))
		return true
	})
	return findings
}

// SYUBIL013: Command, SQL, and HTML/XSS Injection Prover.
func checkInjections(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	var findings []report.Finding

	// Track local variables assigned from fmt.Sprintf or string concatenation with non-literals.
	dynamicFormatted := make(map[string]string) // var -> hint ("sql" or "dyn")

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if name := exprIdentName(node.Lhs[0]); name != "" && name != "_" {
					if isDynamicStringBuild(node.Rhs[0], im) {
						hint := "dyn"
						if containsSQLKeyword(node.Rhs[0]) {
							hint = "sql"
						}
						dynamicFormatted[name] = hint
					}
				}
			}
		case *ast.CallExpr:
			if f, ok := checkCommandInjection(fset, pkgName, fnName, node, im); ok {
				findings = append(findings, f)
			}
			if f, ok := checkSQLInjection(fset, pkgName, fnName, node, im, dynamicFormatted); ok {
				findings = append(findings, f)
			}
			if f, ok := checkHTMLInjection(fset, pkgName, fnName, node, im); ok {
				findings = append(findings, f)
			}
		}
		return true
	})
	return findings
}

func checkCommandInjection(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr, im importMap) (report.Finding, bool) {
	isCmd := im.matchCall(ce, "os/exec", "Command")
	isCmdCtx := im.matchCall(ce, "os/exec", "CommandContext")
	if !isCmd && !isCmdCtx {
		return report.Finding{}, false
	}
	offset := 0
	if isCmdCtx {
		offset = 1
	}
	if len(ce.Args) <= offset {
		return report.Finding{}, false
	}

	// Case 1: exec.Command("sh", "-c", dynamicArg) / bash / zsh / cmd /C / powershell -Command
	if binLit, ok := isStringLit(ce.Args[offset]); ok {
		if isShellBinary(binLit) && len(ce.Args) >= offset+3 {
			if flagLit, ok := isStringLit(ce.Args[offset+1]); ok && isShellExecFlag(flagLit) {
				cmdArg := ce.Args[offset+2]
				if !isConstStringExpr(cmdArg) {
					return makeFinding(
						fset, RuleInjection, "command_injection", pkgName, fnName, ce.Pos(),
						report.SeverityError,
						fmt.Sprintf("shell command injection: exec.Command(%q, %q, <dynamic>) executes a non-constant command string in a shell", binLit, flagLit),
						"pass the executable and arguments directly to `exec.Command(bin, arg1, arg2)` without invoking a shell",
					), true
				}
			}
		}
		return report.Finding{}, false
	}

	// Case 2: dynamic formatted/concatenated binary name.
	if isDynamicStringBuild(ce.Args[offset], im) {
		return makeFinding(
			fset, RuleInjection, "command_injection", pkgName, fnName, ce.Pos(),
			report.SeverityError,
			"command injection: exec.Command executable is dynamically formatted/concatenated",
			"use a fixed allowlisted executable path and pass user input as separate argv elements",
		), true
	}
	return report.Finding{}, false
}

func checkSQLInjection(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr, im importMap, dynVars map[string]string) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return report.Finding{}, false
	}
	queryIdx := -1
	switch sel.Sel.Name {
	case "Query", "QueryRow", "Exec", "Prepare":
		queryIdx = 0
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
		queryIdx = 1
	default:
		return report.Finding{}, false
	}
	if len(ce.Args) <= queryIdx {
		return report.Finding{}, false
	}
	qArg := ce.Args[queryIdx]
	if isConstStringExpr(qArg) {
		return report.Finding{}, false
	}

	hasSQLImport := im.hasPath["database/sql"] || hasSQLDriverImport(im)
	isDynExpr := isDynamicStringBuild(qArg, im)
	hasSQLKw := containsSQLKeyword(qArg)

	varHint := ""
	if id, ok := qArg.(*ast.Ident); ok {
		varHint = dynVars[id.Name]
	}

	// Require strong evidence: dynamic string construction (fmt.Sprintf or +) AND
	// either SQL keywords in the template or database/sql imported with a DB-like receiver.
	isSQL := false
	if isDynExpr && (hasSQLKw || (hasSQLImport && isDBLikeReceiver(sel.X))) {
		isSQL = true
	} else if varHint == "sql" || (varHint == "dyn" && hasSQLImport && isDBLikeReceiver(sel.X)) {
		isSQL = true
	}
	if !isSQL {
		return report.Finding{}, false
	}

	return makeFinding(
		fset, RuleInjection, "sql_injection", pkgName, fnName, ce.Pos(),
		report.SeverityError,
		fmt.Sprintf("SQL injection: %s receives a dynamically formatted/concatenated query string", sel.Sel.Name),
		"use parameterized queries with placeholders (`?` or `$1`) instead of string formatting",
	), true
}

func checkHTMLInjection(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr, im importMap) (report.Finding, bool) {
	if !im.hasPath["html/template"] || len(ce.Args) != 1 {
		return report.Finding{}, false
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return report.Finding{}, false
	}
	if im.pkgPathOf(sel.X) != "html/template" {
		return report.Finding{}, false
	}
	switch sel.Sel.Name {
	case "HTML", "JS", "URL", "CSS", "HTMLAttr":
	default:
		return report.Finding{}, false
	}
	if isConstStringExpr(ce.Args[0]) {
		return report.Finding{}, false
	}
	return makeFinding(
		fset, RuleInjection, "html_injection", pkgName, fnName, ce.Pos(),
		report.SeverityError,
		fmt.Sprintf("XSS risk: html/template.%s wraps a non-constant expression, bypassing auto-escaping", sel.Sel.Name),
		"pass plain `string` values to html/template so contextual auto-escaping applies, or sanitize with a strict HTML sanitizer first",
	), true
}

func isStringTypeExpr(t ast.Expr) bool {
	id, ok := t.(*ast.Ident)
	return ok && id.Name == "string"
}

func isFilepathJoin(ce *ast.CallExpr, im importMap) bool {
	return im.matchCall(ce, "path/filepath", "Join") || im.matchCall(ce, "path", "Join")
}

func findTaintedJoinArg(ce *ast.CallExpr, tainted, httpTainted, sanitized map[string]bool, im importMap) (string, bool) {
	// Skip arg[0] if it's the base dir when there are >= 2 args and arg[1..] has tainted values,
	// or check all args after index 0 (and index 0 if explicitly HTTP-tainted).
	for i, arg := range ce.Args {
		if isConstStringExpr(arg) {
			continue
		}
		if subCall, ok := arg.(*ast.CallExpr); ok {
			if im.matchCall(subCall, "path/filepath", "Base") || im.matchCall(subCall, "path", "Base") {
				continue
			}
			if isUntrustedInputExpr(subCall, im) {
				return "untrusted_input", true
			}
		}
		if id, ok := arg.(*ast.Ident); ok {
			if sanitized[id.Name] {
				continue
			}
			if httpTainted[id.Name] {
				return id.Name, true
			}
			if i > 0 && tainted[id.Name] {
				return id.Name, false
			}
		}
	}
	return "", false
}

func isUntrustedInputExpr(e ast.Expr, im importMap) bool {
	switch x := e.(type) {
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "FormValue", "PostFormValue", "PathValue", "Header":
				return true
			case "Get":
				// r.URL.Query().Get(...) or r.Header.Get(...)
				if inner, ok := sel.X.(*ast.CallExpr); ok {
					if innerSel, ok := inner.Fun.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Query" {
						return true
					}
				}
				if innerSel, ok := sel.X.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Header" {
					return true
				}
			}
		}
		if im.matchCall(x, "os", "Getenv") {
			return true
		}
	case *ast.SelectorExpr:
		if x.Sel.Name == "Path" || x.Sel.Name == "RawQuery" {
			if inner, ok := x.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "URL" {
				return true
			}
		}
	case *ast.IndexExpr:
		if sel, ok := x.X.(*ast.SelectorExpr); ok && im.matchSelector(sel, "os", "Args") {
			return true
		}
	}
	return false
}

func isFileIOSink(ce *ast.CallExpr, im importMap) bool {
	return im.matchCall(ce, "os", "Open") ||
		im.matchCall(ce, "os", "OpenFile") ||
		im.matchCall(ce, "os", "ReadFile") ||
		im.matchCall(ce, "os", "WriteFile") ||
		im.matchCall(ce, "os", "Create") ||
		im.matchCall(ce, "os", "Remove") ||
		im.matchCall(ce, "os", "RemoveAll") ||
		im.matchCall(ce, "net/http", "ServeFile") ||
		im.matchCall(ce, "io/ioutil", "ReadFile") ||
		im.matchCall(ce, "io/ioutil", "WriteFile")
}

func markCheckedExpr(e ast.Expr, checked map[string]bool) {
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			checked[id.Name] = true
		}
		return true
	})
}

func pathExprKey(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if base := pathExprKey(x.X); base != "" {
			return base + "." + x.Sel.Name
		}
	}
	return ""
}

func exprMentionsIdent(e ast.Expr, want string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == want {
			found = true
			return false
		}
		return true
	})
	return found
}

func isShellBinary(bin string) bool {
	base := bin
	if idx := strings.LastIndexAny(bin, "/\\"); idx >= 0 {
		base = bin[idx+1:]
	}
	switch strings.ToLower(base) {
	case "sh", "bash", "zsh", "dash", "ksh", "ash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh":
		return true
	}
	return false
}

func isShellExecFlag(flag string) bool {
	switch strings.ToLower(flag) {
	case "-c", "/c", "-command", "-lc":
		return true
	}
	return false
}

func isDynamicStringBuild(e ast.Expr, im importMap) bool {
	switch x := e.(type) {
	case *ast.CallExpr:
		if im.matchCall(x, "fmt", "Sprintf") && len(x.Args) >= 2 {
			return true
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD && (!isConstStringExpr(x.X) || !isConstStringExpr(x.Y)) {
			// Must contain at least one string literal to distinguish string concat from integer addition.
			return exprHasStringLit(x)
		}
	case *ast.ParenExpr:
		return isDynamicStringBuild(x.X, im)
	}
	return false
}

func exprHasStringLit(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			found = true
			return false
		}
		return true
	})
	return found
}

func containsSQLKeyword(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		if s, ok := isStringLit(expr); ok {
			upper := strings.ToUpper(s)
			for _, kw := range []string{"SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP ", "CREATE TABLE", "ALTER TABLE", " WHERE "} {
				if strings.Contains(upper, kw) {
					found = true
					return false
				}
			}
		}
		return true
	})
	return found
}

func hasSQLDriverImport(im importMap) bool {
	for p := range im.hasPath {
		if strings.Contains(p, "sqlx") || strings.Contains(p, "pgx") || strings.Contains(p, "gorm") {
			return true
		}
	}
	return false
}

func isDBLikeReceiver(x ast.Expr) bool {
	name := ""
	switch v := x.(type) {
	case *ast.Ident:
		name = v.Name
	case *ast.SelectorExpr:
		name = v.Sel.Name
	}
	lower := strings.ToLower(name)
	for _, kw := range []string{"db", "tx", "conn", "sql", "pool", "stmt", "store", "repo"} {
		if lower == kw || strings.HasSuffix(lower, kw) {
			return true
		}
	}
	return false
}
