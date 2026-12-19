package taint

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"
)

type importMap struct {
	aliasToPath map[string]string
	hasPath     map[string]bool
}

func buildImportMap(f *ast.File) importMap {
	im := importMap{
		aliasToPath: make(map[string]string, len(f.Imports)),
		hasPath:     make(map[string]bool, len(f.Imports)),
	}
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		im.hasPath[impPath] = true
		var alias string
		if spec.Name != nil {
			alias = spec.Name.Name
			if alias == "_" || alias == "." {
				continue
			}
		} else {
			alias = defaultPkgName(impPath)
		}
		im.aliasToPath[alias] = impPath
	}
	return im
}

func defaultPkgName(impPath string) string {
	base := path.Base(impPath)
	if len(base) >= 2 && base[0] == 'v' && base[1] >= '0' && base[1] <= '9' {
		parent := path.Dir(impPath)
		if parent != "." && parent != "/" {
			return path.Base(parent)
		}
	}
	return base
}

func (im importMap) matchSelector(sel *ast.SelectorExpr, wantPath, wantName string) bool {
	if sel == nil || sel.Sel == nil || sel.Sel.Name != wantName {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return im.aliasToPath[id.Name] == wantPath
}

func (im importMap) matchCall(ce *ast.CallExpr, wantPath, wantFn string) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	return im.matchSelector(sel, wantPath, wantFn)
}

func (im importMap) pkgPathOf(x ast.Expr) string {
	id, ok := x.(*ast.Ident)
	if !ok {
		return ""
	}
	return im.aliasToPath[id.Name]
}

func formatFuncKey(fd *ast.FuncDecl) (key, display string) {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := fd.Recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if idx, ok := t.(*ast.IndexExpr); ok {
			t = idx.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return id.Name + "." + fd.Name.Name, fmt.Sprintf("(%s).%s", id.Name, fd.Name.Name)
		}
	}
	return fd.Name.Name, fd.Name.Name
}

func collectParamNames(fd *ast.FuncDecl) []string {
	var names []string
	if fd.Type.Params == nil {
		return names
	}
	for _, field := range fd.Type.Params.List {
		if len(field.Names) == 0 {
			names = append(names, "")
			continue
		}
		for _, n := range field.Names {
			names = append(names, n.Name)
		}
	}
	return names
}

func exprIdentName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func isStringLit(e ast.Expr) (string, bool) {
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

// isUntrustedSourceExpr detects direct untrusted inputs from HTTP requests,
// environment variables, CLI args, or request bodies.
func isUntrustedSourceExpr(e ast.Expr, im importMap) (string, bool) {
	switch x := e.(type) {
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "FormValue", "PostFormValue", "PathValue":
				return "r." + sel.Sel.Name + "(...)", true
			case "Get":
				if inner, ok := sel.X.(*ast.CallExpr); ok {
					if innerSel, ok := inner.Fun.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Query" {
						return "r.URL.Query().Get(...)", true
					}
				}
				if innerSel, ok := sel.X.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Header" {
					return "r.Header.Get(...)", true
				}
			}
		}
		if im.matchCall(x, "os", "Getenv") {
			return "os.Getenv(...)", true
		}
		if im.matchCall(x, "io", "ReadAll") && len(x.Args) == 1 {
			if sel, ok := x.Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Body" {
				return "io.ReadAll(r.Body)", true
			}
		}
	case *ast.SelectorExpr:
		if x.Sel.Name == "Path" || x.Sel.Name == "RawQuery" || x.Sel.Name == "Host" {
			if inner, ok := x.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "URL" {
				return "r.URL." + x.Sel.Name, true
			}
		}
	case *ast.IndexExpr:
		if sel, ok := x.X.(*ast.SelectorExpr); ok && im.matchSelector(sel, "os", "Args") {
			return "os.Args[...]", true
		}
	}
	return "", false
}

// callSanitizerMask returns the sanitizer mask produced by calling ce directly.
func callSanitizerMask(ce *ast.CallExpr, im importMap) SanitizerMask {
	// Numeric parsing clears all string-injection & path-traversal risks.
	if im.matchCall(ce, "strconv", "Atoi") ||
		im.matchCall(ce, "strconv", "ParseInt") ||
		im.matchCall(ce, "strconv", "ParseUint") ||
		im.matchCall(ce, "strconv", "ParseFloat") ||
		im.matchCall(ce, "strconv", "ParseBool") {
		return SanitizeAll
	}
	// Path basename / OpenRoot sanitizes path traversal.
	if im.matchCall(ce, "path/filepath", "Base") ||
		im.matchCall(ce, "path", "Base") ||
		im.matchCall(ce, "os", "OpenRoot") {
		return SanitizePath
	}
	// HTML / URL escaping sanitizes HTML injection.
	if im.matchCall(ce, "html", "EscapeString") ||
		im.matchCall(ce, "html/template", "HTMLEscapeString") ||
		im.matchCall(ce, "html/template", "JSEscapeString") ||
		im.matchCall(ce, "net/url", "QueryEscape") ||
		im.matchCall(ce, "net/url", "PathEscape") {
		return SanitizeHTML
	}
	return SanitizeNone
}

func isFilepathJoin(ce *ast.CallExpr, im importMap) bool {
	return im.matchCall(ce, "path/filepath", "Join") || im.matchCall(ce, "path", "Join")
}

func isFileIOSink(ce *ast.CallExpr, im importMap) (string, bool) {
	switch {
	case im.matchCall(ce, "os", "Open"):
		return "os.Open", true
	case im.matchCall(ce, "os", "OpenFile"):
		// If O_NOFOLLOW is passed, symlink TOCTOU is mitigated, but path traversal still matters
		// unless sanitized by filepath.Rel / filepath.IsLocal.
		return "os.OpenFile", true
	case im.matchCall(ce, "os", "ReadFile"):
		return "os.ReadFile", true
	case im.matchCall(ce, "os", "WriteFile"):
		return "os.WriteFile", true
	case im.matchCall(ce, "os", "Create"):
		return "os.Create", true
	case im.matchCall(ce, "os", "Remove"):
		return "os.Remove", true
	case im.matchCall(ce, "os", "RemoveAll"):
		return "os.RemoveAll", true
	case im.matchCall(ce, "net/http", "ServeFile"):
		return "http.ServeFile", true
	case im.matchCall(ce, "io/ioutil", "ReadFile"):
		return "ioutil.ReadFile", true
	case im.matchCall(ce, "io/ioutil", "WriteFile"):
		return "ioutil.WriteFile", true
	}
	return "", false
}

func isCommandSink(ce *ast.CallExpr, im importMap) (name string, argIdx int, isShell bool, ok bool) {
	isCmd := im.matchCall(ce, "os/exec", "Command")
	isCmdCtx := im.matchCall(ce, "os/exec", "CommandContext")
	if !isCmd && !isCmdCtx {
		return "", -1, false, false
	}
	offset := 0
	name = "exec.Command"
	if isCmdCtx {
		offset = 1
		name = "exec.CommandContext"
	}
	if len(ce.Args) <= offset {
		return "", -1, false, false
	}
	// Shell invocation: exec.Command("sh", "-c", dynamic)
	if binLit, okLit := isStringLit(ce.Args[offset]); okLit {
		if isShellBinary(binLit) && len(ce.Args) >= offset+3 {
			if flagLit, okFlag := isStringLit(ce.Args[offset+1]); okFlag && isShellExecFlag(flagLit) {
				if !isConstStringExpr(ce.Args[offset+2]) {
					return name + "(" + binLit + " " + flagLit + ")", offset + 2, true, true
				}
			}
		}
		return "", -1, false, false
	}
	// Dynamic binary executable name: exec.Command(taintedBin, ...)
	if !isConstStringExpr(ce.Args[offset]) {
		return name, offset, false, true
	}
	return "", -1, false, false
}

func isSQLSink(ce *ast.CallExpr, im importMap) (name string, queryIdx int, ok bool) {
	sel, isSel := ce.Fun.(*ast.SelectorExpr)
	if !isSel {
		return "", -1, false
	}
	switch sel.Sel.Name {
	case "Query", "QueryRow", "Exec", "Prepare":
		queryIdx = 0
	case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
		queryIdx = 1
	default:
		return "", -1, false
	}
	if len(ce.Args) <= queryIdx || isConstStringExpr(ce.Args[queryIdx]) {
		return "", -1, false
	}
	if im.hasPath["database/sql"] || hasSQLDriverImport(im) || isDBLikeReceiver(sel.X) || containsSQLKeyword(ce.Args[queryIdx]) {
		return sel.Sel.Name, queryIdx, true
	}
	return "", -1, false
}

func isHTMLSink(ce *ast.CallExpr, im importMap) (name string, ok bool) {
	if !im.hasPath["html/template"] || len(ce.Args) != 1 {
		return "", false
	}
	sel, isSel := ce.Fun.(*ast.SelectorExpr)
	if !isSel || im.pkgPathOf(sel.X) != "html/template" {
		return "", false
	}
	switch sel.Sel.Name {
	case "HTML", "JS", "URL", "CSS", "HTMLAttr":
		if !isConstStringExpr(ce.Args[0]) {
			return "template." + sel.Sel.Name, true
		}
	}
	return "", false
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

func collectExprIdents(e ast.Expr) []string {
	var out []string
	seen := make(map[string]bool)
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && !seen[id.Name] {
			seen[id.Name] = true
			out = append(out, id.Name)
		}
		return true
	})
	return out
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

func sinkSuggestion(kind SinkKind) string {
	switch kind {
	case SinkPathTraversal:
		return "verify path containment with `filepath.Rel(base, target)` (rejecting `..` prefix), `filepath.IsLocal`, or `os.OpenRoot`"
	case SinkCommand:
		return "pass a fixed allowlisted executable and separate argv elements to `exec.Command(bin, arg1, ...)` instead of shell strings or untrusted binaries"
	case SinkSQL:
		return "use parameterized SQL queries with placeholders (`?` or `$1`) instead of formatting untrusted inputs into SQL strings"
	case SinkHTML:
		return "escape untrusted inputs with `html.EscapeString` or pass plain `string` to `html/template` instead of `template.HTML`"
	default:
		return "sanitize untrusted input before passing it to a security-sensitive sink"
	}
}
