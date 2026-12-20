// SPDX-License-Identifier: Apache-2.0

package fixer

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// planFixSYUBIL037 safely removes redundant self-assignments (`x = x`, `a.b = a.b`).
func planFixSYUBIL037(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) (byteEdit, bool) {
	var target *ast.AssignStmt
	ast.Inspect(file, func(n ast.Node) bool {
		if target != nil {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || as.Tok != token.ASSIGN || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if fset.Position(as.Pos()).Line != f.Line {
			return true
		}
		if exprEqual(fset, as.Lhs[0], as.Rhs[0]) {
			target = as
			return false
		}
		return true
	})
	if target == nil {
		return byteEdit{}, false
	}
	start := lineStartOffset(src, tf.Offset(target.Pos()))
	end := lineEndOffset(src, tf.Offset(target.End()))
	if end < len(src) && src[end] == '\n' {
		end++
	}
	return byteEdit{
		start: start,
		end:   end,
		text:  "",
		fix: AppliedFix{
			RuleID:      "SYUBIL037",
			Line:        f.Line,
			Description: "remove redundant self-assignment",
		},
	}, true
}

// planFixSYUBIL039 handles safe v0.10 pitfall autofixes:
//   - strings.TrimLeft/Right(s, "multi") -> strings.TrimPrefix/Suffix(s, "multi")
//   - bytes.TrimLeft/Right(b, "multi")   -> bytes.TrimPrefix/Suffix(b, []byte("multi"))
//   - http.Error(w, ...) missing `return` in void HTTP handlers
func planFixSYUBIL039(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) (byteEdit, bool) {
	if ed, ok := planFixTrimCutset(fset, tf, file, src, f); ok {
		return ed, true
	}
	if ed, ok := planFixHTTPErrorReturn(fset, tf, file, src, f); ok {
		return ed, true
	}
	return byteEdit{}, false
}

func planFixTrimCutset(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) (byteEdit, bool) {
	var target *ast.CallExpr
	var pkgName, methodName string
	ast.Inspect(file, func(n ast.Node) bool {
		if target != nil {
			return false
		}
		ce, ok := n.(*ast.CallExpr)
		if !ok || len(ce.Args) != 2 {
			return true
		}
		if fset.Position(ce.Pos()).Line != f.Line {
			return true
		}
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if (id.Name == "strings" || id.Name == "bytes") && (sel.Sel.Name == "TrimLeft" || sel.Sel.Name == "TrimRight") {
			if lit, ok := ce.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if unq, err := strconv.Unquote(lit.Value); err == nil && len(unq) > 1 {
					target = ce
					pkgName = id.Name
					methodName = sel.Sel.Name
					return false
				}
			}
		}
		return true
	})
	if target == nil {
		return byteEdit{}, false
	}

	newMethod := "TrimPrefix"
	if methodName == "TrimRight" {
		newMethod = "TrimSuffix"
	}

	arg0Start, arg0End := tf.Offset(target.Args[0].Pos()), tf.Offset(target.Args[0].End())
	arg1Start, arg1End := tf.Offset(target.Args[1].Pos()), tf.Offset(target.Args[1].End())
	callStart, callEnd := tf.Offset(target.Pos()), tf.Offset(target.End())
	if arg0Start < 0 || arg1End > len(src) || callStart < 0 || callEnd > len(src) {
		return byteEdit{}, false
	}
	arg0Src := string(src[arg0Start:arg0End])
	arg1Src := string(src[arg1Start:arg1End])

	var replacement string
	if pkgName == "bytes" {
		replacement = fmt.Sprintf("bytes.%s(%s, []byte(%s))", newMethod, arg0Src, arg1Src)
	} else {
		replacement = fmt.Sprintf("strings.%s(%s, %s)", newMethod, arg0Src, arg1Src)
	}

	return byteEdit{
		start: callStart,
		end:   callEnd,
		text:  replacement,
		fix: AppliedFix{
			RuleID:      "SYUBIL039",
			Line:        f.Line,
			Description: fmt.Sprintf("replace %s.%s with %s.%s", pkgName, methodName, pkgName, newMethod),
		},
	}, true
}

func planFixHTTPErrorReturn(fset *token.FileSet, tf *token.File, file *ast.File, src []byte, f report.Finding) (byteEdit, bool) {
	fd := findEnclosingFunc(fset, file, f.Line)
	if fd == nil || fd.Body == nil {
		return byteEdit{}, false
	}
	// Only safely insert bare `return` in void functions (like http.HandlerFunc).
	if fd.Type.Results != nil && len(fd.Type.Results.List) > 0 {
		return byteEdit{}, false
	}

	var targetStmt *ast.ExprStmt
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if targetStmt != nil {
			return false
		}
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for idx, st := range block.List {
			es, ok := st.(*ast.ExprStmt)
			if !ok || fset.Position(es.Pos()).Line != f.Line {
				continue
			}
			ce, ok := es.X.(*ast.CallExpr)
			if !ok {
				continue
			}
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Error" && sel.Sel.Name != "Redirect") {
				continue
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Name != "http" {
				continue
			}
			// Skip if already followed by a return statement.
			if idx+1 < len(block.List) {
				if _, isRet := block.List[idx+1].(*ast.ReturnStmt); isRet {
					return false
				}
			}
			targetStmt = es
			return false
		}
		return true
	})
	if targetStmt == nil {
		return byteEdit{}, false
	}

	lineEnd := lineEndOffset(src, tf.Offset(targetStmt.End()))
	indent := lineIndent(src, tf.Offset(targetStmt.Pos()))
	return byteEdit{
		start: lineEnd,
		end:   lineEnd,
		text:  fmt.Sprintf("\n%sreturn", indent),
		fix: AppliedFix{
			RuleID:      "SYUBIL039",
			Line:        f.Line,
			Description: "insert missing `return` after http.Error/Redirect",
		},
	}, true
}

func exprEqual(fset *token.FileSet, a, b ast.Expr) bool {
	var ba, bb bytes.Buffer
	if err := printer.Fprint(&ba, fset, a); err != nil {
		return false
	}
	if err := printer.Fprint(&bb, fset, b); err != nil {
		return false
	}
	return strings.TrimSpace(ba.String()) == strings.TrimSpace(bb.String())
}

func lineStartOffset(src []byte, off int) int {
	if off < 0 {
		return 0
	}
	if off > len(src) {
		off = len(src)
	}
	for off > 0 && src[off-1] != '\n' {
		off--
	}
	return off
}
