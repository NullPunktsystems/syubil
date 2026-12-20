// SPDX-License-Identifier: Apache-2.0

package taint

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

// AnalyzeSourcesWithOptions parses in-memory Go files for pkgName and runs
// inter-procedural taint analysis with custom sources, sinks, and sanitizers.
func AnalyzeSourcesWithOptions(pkgName string, files map[string]string, opts Options) (*Result, error) {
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
			return nil, fmt.Errorf("taint: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return AnalyzeFilesWithOptions(fset, pkgName, parsed, opts), nil
}

func (e *engine) matchCustomSource(expr ast.Expr) (string, bool) {
	if len(e.opts.CustomSources) == 0 {
		return "", false
	}
	ce, ok := expr.(*ast.CallExpr)
	if !ok {
		return "", false
	}
	full, short := callNames(ce)
	for _, pat := range e.opts.CustomSources {
		if matchesCallPattern(pat, full, short) {
			return full + "(...)", true
		}
	}
	return "", false
}

func (e *engine) matchCustomSanitizer(ce *ast.CallExpr) bool {
	if len(e.opts.CustomSanitizers) == 0 {
		return false
	}
	full, short := callNames(ce)
	for _, pat := range e.opts.CustomSanitizers {
		if matchesCallPattern(pat, full, short) {
			return true
		}
	}
	return false
}

func (e *engine) matchCustomSink(ce *ast.CallExpr) (string, SinkKind, bool) {
	if len(e.opts.CustomSinks) == 0 {
		return "", SinkNone, false
	}
	full, short := callNames(ce)
	for _, cs := range e.opts.CustomSinks {
		if matchesCallPattern(cs.Pattern, full, short) {
			kind := cs.Kind
			if kind == SinkNone {
				kind = SinkCommand
			}
			return full, kind, true
		}
	}
	return "", SinkNone, false
}

func callNames(ce *ast.CallExpr) (full, short string) {
	switch fun := ce.Fun.(type) {
	case *ast.Ident:
		return fun.Name, fun.Name
	case *ast.SelectorExpr:
		short = fun.Sel.Name
		if id, ok := fun.X.(*ast.Ident); ok {
			return id.Name + "." + short, short
		}
		return short, short
	default:
		return "", ""
	}
}

func matchesCallPattern(pat, full, short string) bool {
	pat = strings.TrimSpace(pat)
	if pat == "" || full == "" {
		return false
	}
	if pat == full || pat == short {
		return true
	}
	if strings.HasSuffix(pat, ".*") {
		pref := strings.TrimSuffix(pat, "*")
		return strings.HasPrefix(full, pref)
	}
	return strings.HasSuffix(full, "."+pat)
}
