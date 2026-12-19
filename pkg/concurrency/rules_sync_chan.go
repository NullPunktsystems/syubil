package concurrency

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SYUBIL018: WaitGroup & Channel Bugs Prover.
// Detects:
//   - wg.Add(...) called inside a `go func() { ... }()` closure
//   - Unbuffered channel send + receive in the same sequential function (guaranteed deadlock)
//   - Double `close(ch)` on the same channel without sync.Once
func checkSyncAndChannels(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl, im importMap) []report.Finding {
	_ = im
	var findings []report.Finding
	findings = append(findings, checkWGAddInGoroutine(fset, pkgName, fnName, fd)...)
	findings = append(findings, checkUnbufferedDeadlock(fset, pkgName, fnName, fd)...)
	findings = append(findings, checkDoubleClose(fset, pkgName, fnName, fd)...)
	return findings
}

func checkWGAddInGoroutine(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		gs, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}
		fl, ok := gs.Call.Fun.(*ast.FuncLit)
		if !ok || fl.Body == nil {
			return true
		}
		// Collect WaitGroups declared locally inside the goroutine (those are fine).
		localVars := make(map[string]bool)
		ast.Inspect(fl.Body, func(sub ast.Node) bool {
			if vs, ok := sub.(*ast.ValueSpec); ok {
				for _, name := range vs.Names {
					localVars[name.Name] = true
				}
			}
			if as, ok := sub.(*ast.AssignStmt); ok && as.Tok == token.DEFINE {
				for _, lhs := range as.Lhs {
					if name := exprIdentName(lhs); name != "" {
						localVars[name] = true
					}
				}
			}
			return true
		})

		ast.Inspect(fl.Body, func(sub ast.Node) bool {
			ce, ok := sub.(*ast.CallExpr)
			if !ok || len(ce.Args) != 1 {
				return true
			}
			sel, ok := ce.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Add" {
				return true
			}
			base := exprIdentName(sel.X)
			if base == "" {
				if inner, ok := sel.X.(*ast.SelectorExpr); ok {
					base = inner.Sel.Name
				}
			}
			if base == "" || localVars[base] {
				return true
			}
			lower := strings.ToLower(base)
			if lower == "wg" || strings.Contains(lower, "waitgroup") || strings.HasSuffix(lower, "wg") {
				findings = append(findings, makeFinding(
					fset, RuleSyncChannel, "wg_add_in_goroutine", pkgName, fnName, ce.Pos(),
					report.SeverityError,
					fmt.Sprintf("race condition: %s.Add(...) called inside goroutine instead of before `go` statement", base),
					fmt.Sprintf("move `%s.Add(1)` immediately before the `go func()` statement so `Wait()` cannot return prematurely", base),
				))
			}
			return true
		})
		return true
	})
	return findings
}

func checkUnbufferedDeadlock(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	unbuffered := make(map[string]token.Pos)
	usedInGo := make(map[string]bool)

	// Pass 1: find unbuffered channels `ch := make(chan T)` or `make(chan T, 0)` and channels used in goroutines.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if name := exprIdentName(node.Lhs[0]); name != "" && name != "_" {
					if isUnbufferedMakeChan(node.Rhs[0]) {
						unbuffered[name] = node.Pos()
					}
				}
			}
		case *ast.GoStmt:
			ast.Inspect(node, func(sub ast.Node) bool {
				if id, ok := sub.(*ast.Ident); ok {
					usedInGo[id.Name] = true
				}
				return true
			})
			return false
		}
		return true
	})

	if len(unbuffered) == 0 {
		return nil
	}

	// Pass 2: check direct sequential send + receive on the same unbuffered channel
	// outside `go` statements and outside non-blocking `select` blocks.
	sent := make(map[string]token.Pos)
	recvd := make(map[string]token.Pos)

	var scanSeq func(n ast.Node)
	scanSeq = func(n ast.Node) {
		if n == nil {
			return
		}
		ast.Inspect(n, func(sub ast.Node) bool {
			switch x := sub.(type) {
			case *ast.GoStmt, *ast.FuncLit, *ast.SelectStmt:
				return false
			case *ast.SendStmt:
				if name := exprIdentName(x.Chan); name != "" {
					if _, ok := unbuffered[name]; ok {
						sent[name] = x.Pos()
					}
				}
			case *ast.UnaryExpr:
				if x.Op == token.ARROW {
					if name := exprIdentName(x.X); name != "" {
						if _, ok := unbuffered[name]; ok {
							recvd[name] = x.Pos()
						}
					}
				}
			}
			return true
		})
	}
	scanSeq(fd.Body)

	var findings []report.Finding
	for chName, sendPos := range sent {
		if usedInGo[chName] {
			continue
		}
		if _, hasRecv := recvd[chName]; hasRecv {
			findings = append(findings, makeFinding(
				fset, RuleSyncChannel, "unbuffered_chan_deadlock", pkgName, fnName, sendPos,
				report.SeverityError,
				fmt.Sprintf("deadlock: unbuffered channel %q has both send and receive in the same goroutine without a concurrent peer", chName),
				"use a buffered channel `make(chan ..., 1)` or move send/receive into a separate goroutine",
			))
		}
	}
	return findings
}

func checkDoubleClose(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	var walkBlock func(stmts []ast.Stmt, closedInScope map[string]token.Pos, inLoop bool)
	walkBlock = func(stmts []ast.Stmt, closedInScope map[string]token.Pos, inLoop bool) {
		localClosed := make(map[string]token.Pos, len(closedInScope))
		for k, v := range closedInScope {
			localClosed[k] = v
		}

		for _, st := range stmts {
			switch s := st.(type) {
			case *ast.ExprStmt:
				if ce, ok := s.X.(*ast.CallExpr); ok {
					if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "close" && len(ce.Args) == 1 {
						if chName := exprIdentName(ce.Args[0]); chName != "" {
							if _, prev := localClosed[chName]; prev {
								findings = append(findings, makeFinding(
									fset, RuleSyncChannel, "double_close_channel", pkgName, fnName, ce.Pos(),
									report.SeverityError,
									fmt.Sprintf("panic: channel %q is closed more than once on the same execution path", chName),
									"ensure `close()` is called exactly once (e.g. via `sync.Once` or single owner goroutine)",
								))
							} else {
								localClosed[chName] = ce.Pos()
							}
						}
					}
				}
			case *ast.DeferStmt:
				if ce := s.Call; ce != nil {
					if id, ok := ce.Fun.(*ast.Ident); ok && id.Name == "close" && len(ce.Args) == 1 {
						if chName := exprIdentName(ce.Args[0]); chName != "" {
							if _, prev := localClosed[chName]; prev {
								findings = append(findings, makeFinding(
									fset, RuleSyncChannel, "double_close_channel", pkgName, fnName, ce.Pos(),
									report.SeverityError,
									fmt.Sprintf("panic: channel %q is closed both directly and via defer", chName),
									"remove the duplicate `close()` call so the channel is closed only once",
								))
							} else {
								localClosed[chName] = ce.Pos()
							}
						}
					}
				}
			case *ast.ForStmt:
				if s.Body != nil {
					checkCloseInLoop(fset, pkgName, fnName, s.Body, &findings)
				}
			case *ast.RangeStmt:
				if s.Body != nil {
					checkCloseInLoop(fset, pkgName, fnName, s.Body, &findings)
				}
			case *ast.BlockStmt:
				walkBlock(s.List, localClosed, inLoop)
			}
		}
	}

	walkBlock(fd.Body.List, nil, false)
	return findings
}

func checkCloseInLoop(fset *token.FileSet, pkgName, fnName string, body *ast.BlockStmt, findings *[]report.Finding) {
	for i, st := range body.List {
		es, ok := st.(*ast.ExprStmt)
		if !ok {
			continue
		}
		ce, ok := es.X.(*ast.CallExpr)
		if !ok {
			continue
		}
		id, ok := ce.Fun.(*ast.Ident)
		if !ok || id.Name != "close" || len(ce.Args) != 1 {
			continue
		}
		chName := exprIdentName(ce.Args[0])
		if chName == "" {
			continue
		}
		exitsLoop := false
		for j := i + 1; j < len(body.List); j++ {
			switch body.List[j].(type) {
			case *ast.ReturnStmt:
				exitsLoop = true
			case *ast.BranchStmt:
				if bs := body.List[j].(*ast.BranchStmt); bs.Tok == token.BREAK {
					exitsLoop = true
				}
			}
		}
		if !exitsLoop {
			*findings = append(*findings, makeFinding(
				fset, RuleSyncChannel, "double_close_channel", pkgName, fnName, ce.Pos(),
				report.SeverityError,
				fmt.Sprintf("panic: unconditional close(%s) inside loop without return/break will panic on the second iteration", chName),
				"move `close()` outside the loop or break/return immediately after closing",
			))
		}
	}
}

func isUnbufferedMakeChan(e ast.Expr) bool {
	ce, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := ce.Fun.(*ast.Ident)
	if !ok || id.Name != "make" || len(ce.Args) < 1 {
		return false
	}
	if _, isChan := ce.Args[0].(*ast.ChanType); !isChan {
		return false
	}
	if len(ce.Args) == 1 {
		return true
	}
	if len(ce.Args) == 2 {
		if bl, ok := ce.Args[1].(*ast.BasicLit); ok && bl.Kind == token.INT && bl.Value == "0" {
			return true
		}
	}
	return false
}
