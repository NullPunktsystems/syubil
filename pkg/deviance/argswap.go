// SPDX-License-Identifier: Apache-2.0

package deviance

import (
	"fmt"
	"go/ast"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const kindArgSwap = "deviance_arg_swap"

var symmetricFuncNames = map[string]bool{
	"min": true, "max": true, "equal": true, "eq": true, "cmp": true,
	"compare": true, "swap": true, "add": true, "mul": true, "dist": true,
	"distance": true, "gcd": true, "lcm": true, "intersect": true, "union": true,
}

// CheckWorkspace is an alias for cross-package workspace outlier mining across
// all packages in a repository (locks, return checks, paired calls, guards,
// and argument-name swaps).
func CheckWorkspace(pkgs []PackageInput, opts Options) []report.Finding {
	return CheckPackages(pkgs, opts)
}

func mineArgumentSwaps(pkgs []PackageInput, opts Options) []report.Finding {
	// Index function parameter names across all packages.
	// Keyed by both "pkg.Func" and unqualified "Func" (when unambiguous).
	byQual := make(map[string][]string)
	byShort := make(map[string][]string)
	shortAmbig := make(map[string]bool)

	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil || fn.Type == nil || fn.Type.Params == nil {
					continue
				}
				params := extractParamNames(fn.Type.Params)
				if len(params) < 2 {
					continue
				}
				if p.PkgName != "" && fn.Recv == nil {
					byQual[p.PkgName+"."+fn.Name.Name] = params
				}
				if existing, exists := byShort[fn.Name.Name]; exists {
					if !sameStringSlice(existing, params) {
						shortAmbig[fn.Name.Name] = true
					}
				} else {
					byShort[fn.Name.Name] = params
				}
			}
		}
	}

	var out []report.Finding
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				callerName := funcDisplayName(fn)
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					ce, ok := n.(*ast.CallExpr)
					if !ok || len(ce.Args) < 2 {
						return true
					}
					calleeFull, calleeShort := callTargetNames(ce)
					if calleeShort == "" || opts.isIgnored(calleeFull) || opts.isIgnored(calleeShort) {
						return true
					}
					lowerShort := strings.ToLower(calleeShort)
					if symmetricFuncNames[lowerShort] || strings.Contains(lowerShort, "compar") || strings.Contains(lowerShort, "swap") {
						return true
					}
					var params []string
					if ps, ok := byQual[calleeFull]; ok {
						params = ps
					} else if !shortAmbig[calleeShort] {
						params = byShort[calleeShort]
					}
					if len(params) != len(ce.Args) {
						return true
					}

					argNames := make([]string, len(ce.Args))
					for i, arg := range ce.Args {
						argNames[i] = extractArgName(arg)
					}

					// Look for an exact swapped pair (i, j) where arg[i] matches param[j]
					// and arg[j] matches param[i], with distinct meaningful names (len >= 2).
					for i := 0; i < len(params); i++ {
						pi := strings.ToLower(params[i])
						ai := strings.ToLower(argNames[i])
						if len(pi) < 2 || len(ai) < 2 || pi == ai {
							continue
						}
						for j := i + 1; j < len(params); j++ {
							pj := strings.ToLower(params[j])
							aj := strings.ToLower(argNames[j])
							if len(pj) < 2 || len(aj) < 2 || pj == aj || pi == pj {
								continue
							}
							if ai == pj && aj == pi {
								loc := locFromPos(p.Fset, p.PkgName, callerName, ce.Pos())
								out = append(out, report.Finding{
									RuleID:   RuleDeviance,
									Kind:     kindArgSwap,
									Status:   report.StatusFailed,
									Severity: report.SeverityError,
									Package:  loc.pkg,
									Function: loc.fn,
									File:     loc.file,
									Line:     loc.line,
									Col:      loc.col,
									Message: fmt.Sprintf(
										"swapped arguments in call to %s: passed (%s, %s) for parameters (%s, %s)",
										calleeFull, argNames[i], argNames[j], params[i], params[j],
									),
									Suggestion: fmt.Sprintf("Swap arguments %s and %s to match %s(%s, %s).",
										argNames[i], argNames[j], calleeFull, params[i], params[j]),
								})
								return true
							}
						}
					}
					return true
				})
			}
		}
	}
	return out
}

func extractParamNames(fl *ast.FieldList) []string {
	var out []string
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			out = append(out, "")
			continue
		}
		for _, nm := range f.Names {
			out = append(out, nm.Name)
		}
	}
	return out
}

func extractArgName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	default:
		return ""
	}
}

func callTargetNames(ce *ast.CallExpr) (full, short string) {
	switch fn := ce.Fun.(type) {
	case *ast.Ident:
		return fn.Name, fn.Name
	case *ast.SelectorExpr:
		short = fn.Sel.Name
		if id, ok := fn.X.(*ast.Ident); ok {
			return id.Name + "." + short, short
		}
		return short, short
	default:
		return "", ""
	}
}

func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
