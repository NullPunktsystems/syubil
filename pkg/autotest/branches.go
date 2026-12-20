// SPDX-License-Identifier: Apache-2.0

package autotest

import (
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// branchTargets holds SMT/AST-derived branch-targeted edge inputs extracted
// from conditionals, switches, modulo checks, string prefix/suffix/contains
// checks, and length guards inside a function body.
type branchTargets struct {
	ints    []int64
	strings []string
	lens    []int
}

func extractBranchTargets(fn *ast.FuncDecl) branchTargets {
	if fn == nil || fn.Body == nil {
		return branchTargets{}
	}
	intSet := make(map[int64]bool)
	strSet := make(map[string]bool)
	lenSet := make(map[int]bool)

	addInt := func(v int64) {
		intSet[v] = true
		if v > -1<<62 {
			intSet[v-1] = true
		}
		if v < (1<<62)-1 {
			intSet[v+1] = true
		}
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BinaryExpr:
			switch x.Op {
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				// Check for len(p) <op> N
				if isLenCall(x.X) {
					if v, ok := constInt(x.Y); ok && v >= 0 && v <= 16 {
						lenSet[int(v)] = true
						if v > 0 {
							lenSet[int(v)-1] = true
						}
						if v < 16 {
							lenSet[int(v)+1] = true
						}
					}
				} else if isLenCall(x.Y) {
					if v, ok := constInt(x.X); ok && v >= 0 && v <= 16 {
						lenSet[int(v)] = true
						if v > 0 {
							lenSet[int(v)-1] = true
						}
						if v < 16 {
							lenSet[int(v)+1] = true
						}
					}
				}
				// Check for (x % K) == R
				if modBin, ok := x.X.(*ast.BinaryExpr); ok && modBin.Op == token.REM {
					if k, ok1 := constInt(modBin.Y); ok1 && k > 0 && k <= 1024 {
						if r, ok2 := constInt(x.Y); ok2 {
							intSet[r] = true
							intSet[k+r] = true
							intSet[r+1] = true
						}
					}
				}
				// Plain integer/string comparisons
				if v, ok := constInt(x.Y); ok {
					addInt(v)
				}
				if v, ok := constInt(x.X); ok {
					addInt(v)
				}
				if s, ok := constString(x.Y); ok && len(s) <= 32 {
					strSet[s] = true
				}
				if s, ok := constString(x.X); ok && len(s) <= 32 {
					strSet[s] = true
				}
			}

		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok || len(x.Args) < 2 {
				return true
			}
			if s, ok := constString(x.Args[1]); ok && len(s) <= 32 {
				switch sel.Sel.Name {
				case "HasPrefix":
					strSet[s] = true
					strSet[s+"x"] = true
				case "HasSuffix":
					strSet[s] = true
					strSet["x"+s] = true
				case "Contains", "Index", "Split", "TrimPrefix", "TrimSuffix":
					strSet[s] = true
					strSet["a"+s+"b"] = true
				}
			}
		}
		return true
	})

	var out branchTargets
	for v := range intSet {
		out.ints = append(out.ints, v)
	}
	sort.Slice(out.ints, func(i, j int) bool { return out.ints[i] < out.ints[j] })
	if len(out.ints) > 10 {
		out.ints = out.ints[:10]
	}

	for s := range strSet {
		out.strings = append(out.strings, s)
	}
	sort.Strings(out.strings)
	if len(out.strings) > 8 {
		out.strings = out.strings[:8]
	}

	for l := range lenSet {
		out.lens = append(out.lens, l)
	}
	sort.Ints(out.lens)
	if len(out.lens) > 4 {
		out.lens = out.lens[:4]
	}
	return out
}

func isLenCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == "len"
}

func constInt(e ast.Expr) (int64, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, err := strconv.ParseInt(x.Value, 0, 64)
			return v, err == nil
		}
	case *ast.UnaryExpr:
		if x.Op == token.SUB {
			if v, ok := constInt(x.X); ok {
				return -v, true
			}
		}
	}
	return 0, false
}

func constString(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

func repeatString(n int) string {
	if n <= 0 {
		return ""
	}
	if n > 16 {
		n = 16
	}
	return strings.Repeat("a", n)
}
