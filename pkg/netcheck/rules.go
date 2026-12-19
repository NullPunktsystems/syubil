package netcheck

import (
	"fmt"
	"go/ast"
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type trackedResp struct {
	name    string
	pos     token.Pos
	closed  bool
	escaped bool
}

func checkFileNet(fset *token.FileSet, pkgName string, f *ast.File, imports importMap) []report.Finding {
	var out []report.Finding
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			ast.Inspect(d, func(n ast.Node) bool {
				if cl, ok := n.(*ast.CompositeLit); ok {
					out = append(out, checkHTTPCompositeLit(fset, pkgName, "", cl, imports)...)
				}
				return true
			})
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			fnName := formatFuncName(d)
			out = append(out, checkFuncNet(fset, pkgName, fnName, d, imports)...)
		}
	}
	return out
}

func checkFuncNet(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, imports importMap) []report.Finding {
	var out []report.Finding
	resps := make(map[string]*trackedResp)
	boundedBodies := make(map[string]bool)

	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.CompositeLit:
			out = append(out, checkHTTPCompositeLit(fset, pkgName, fnName, x, imports)...)

		case *ast.AssignStmt:
			// Track `r.Body = http.MaxBytesReader(w, r.Body, limit)` or `limited := io.LimitReader(...)`.
			if len(x.Rhs) == 1 && len(x.Lhs) >= 1 {
				if ce, ok := x.Rhs[0].(*ast.CallExpr); ok {
					if imports.matchCall(ce, "net/http", "MaxBytesReader") && len(ce.Args) >= 2 {
						if k := bodyOwnerKey(ce.Args[1]); k != "" {
							boundedBodies[k] = true
						}
					}
					if id, ok := x.Lhs[0].(*ast.Ident); ok && id.Name != "_" {
						if isHTTPResponseCall(ce, imports) {
							resps[id.Name] = &trackedResp{name: id.Name, pos: x.Pos()}
						}
					}
				}
			}

		case *ast.ReturnStmt:
			for _, r := range x.Results {
				if id, ok := r.(*ast.Ident); ok {
					if tr, ok := resps[id.Name]; ok {
						tr.escaped = true
					}
				}
			}

		case *ast.CallExpr:
			// Track resp escaped into helper call.
			for _, arg := range x.Args {
				if id, ok := arg.(*ast.Ident); ok {
					if tr, ok := resps[id.Name]; ok {
						tr.escaped = true
					}
				}
			}

			// Track resp.Body.Close().
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Close" {
				if bodyOwner := bodyOwnerKey(sel.X); bodyOwner != "" {
					if tr, ok := resps[bodyOwner]; ok {
						tr.closed = true
					}
				}
			}

			// 1. Default HTTP client calls (no timeout).
			for _, fn := range []string{"Get", "Post", "PostForm", "Head"} {
				if imports.matchCall(x, "net/http", fn) {
					out = append(out, makeFinding(
						fset, "http_no_timeout_client", pkgName, fnName, x.Pos(), report.SeverityError,
						fmt.Sprintf("http.%s uses http.DefaultClient which has no timeout and can hang indefinitely", fn),
						"Use an explicit *http.Client{Timeout: ...} and http.NewRequestWithContext.",
					))
				}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if dsel, ok := sel.X.(*ast.SelectorExpr); ok && dsel.Sel.Name == "DefaultClient" && imports.pkgPathOf(dsel.X) == "net/http" {
					out = append(out, makeFinding(
						fset, "http_no_timeout_client", pkgName, fnName, x.Pos(), report.SeverityError,
						fmt.Sprintf("http.DefaultClient.%s has no timeout and can hang indefinitely", sel.Sel.Name),
						"Create a dedicated *http.Client with an explicit Timeout.",
					))
				}
			}

			// 2. http.ListenAndServe / ListenAndServeTLS (zero server timeouts).
			if imports.matchCall(x, "net/http", "ListenAndServe") || imports.matchCall(x, "net/http", "ListenAndServeTLS") {
				out = append(out, makeFinding(
					fset, "http_server_no_timeout", pkgName, fnName, x.Pos(), report.SeverityError,
					"http.ListenAndServe uses a default http.Server with no ReadHeaderTimeout/ReadTimeout (Slowloris DoS risk)",
					"Construct an explicit &http.Server{Addr: ..., Handler: ..., ReadHeaderTimeout: ..., ReadTimeout: ...} and call ListenAndServe.",
				))
			}

			// 3. Unbounded io.ReadAll(req.Body) / io.ReadAll(resp.Body).
			if (imports.matchCall(x, "io", "ReadAll") || imports.matchCall(x, "io/ioutil", "ReadAll")) && len(x.Args) == 1 {
				if owner := bodyOwnerKey(x.Args[0]); owner != "" && !boundedBodies[owner] {
					out = append(out, makeFinding(
						fset, "unbounded_body_read", pkgName, fnName, x.Pos(), report.SeverityError,
						fmt.Sprintf("unbounded io.ReadAll(%s.Body) can exhaust memory on malicious or large payloads", owner),
						"Wrap the body with http.MaxBytesReader(w, r.Body, limit) or io.LimitReader(resp.Body, limit) before io.ReadAll.",
					))
				}
			}
		}
		return true
	})

	// 4. Unclosed HTTP response body.
	for _, tr := range resps {
		if tr.escaped || tr.closed {
			continue
		}
		out = append(out, makeFinding(
			fset, "unclosed_resp_body", pkgName, fnName, tr.pos, report.SeverityError,
			fmt.Sprintf("HTTP response %q body is never closed, leaking TCP connections and file descriptors", tr.name),
			fmt.Sprintf("Add `defer %s.Body.Close()` immediately after checking the request error.", tr.name),
		))
	}

	return out
}

func checkHTTPCompositeLit(fset *token.FileSet, pkgName, fnName string, cl *ast.CompositeLit, imports importMap) []report.Finding {
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok || imports.pkgPathOf(sel.X) != "net/http" {
		return nil
	}
	switch sel.Sel.Name {
	case "Server":
		hasTimeout := false
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				k := identName(kv.Key)
				if k == "ReadHeaderTimeout" || k == "ReadTimeout" {
					hasTimeout = true
					break
				}
			}
		}
		if !hasTimeout {
			return []report.Finding{makeFinding(
				fset, "http_server_no_timeout", pkgName, fnName, cl.Pos(), report.SeverityError,
				"http.Server literal sets neither ReadHeaderTimeout nor ReadTimeout (Slowloris DoS risk)",
				"Set ReadHeaderTimeout (and ReadTimeout/IdleTimeout) on http.Server.",
			)}
		}

	case "Client":
		hasTimeoutOrTransport := false
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				k := identName(kv.Key)
				if k == "Timeout" || k == "Transport" {
					hasTimeoutOrTransport = true
					break
				}
			}
		}
		if !hasTimeoutOrTransport {
			return []report.Finding{makeFinding(
				fset, "http_no_timeout_client", pkgName, fnName, cl.Pos(), report.SeverityWarning,
				"http.Client literal has no Timeout configured",
				"Set Timeout (e.g. 15*time.Second) on http.Client to prevent unbounded hangs.",
			)}
		}
	}
	return nil
}

func isHTTPResponseCall(ce *ast.CallExpr, imports importMap) bool {
	for _, fn := range []string{"Get", "Post", "PostForm", "Head"} {
		if imports.matchCall(ce, "net/http", fn) {
			return true
		}
	}
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Do":
		return len(ce.Args) == 1
	case "Get", "Post", "PostForm", "Head":
		recv := identName(sel.X)
		return recv == "client" || recv == "httpClient" || recv == "c"
	}
	return false
}

func bodyOwnerKey(e ast.Expr) string {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Body" {
		return ""
	}
	return identName(sel.X)
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
