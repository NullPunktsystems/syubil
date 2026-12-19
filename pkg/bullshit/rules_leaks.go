package bullshit

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type trackedCancel struct {
	name string
	pos  token.Pos
	used bool
}

type trackedTicker struct {
	name    string
	pos     token.Pos
	stopped bool
}

// SYUBIL006: Resource & Goroutine Leak Prover.
// Detects:
//   - context.WithCancel/WithTimeout/WithDeadline/With*Cause without cancel() invocation
//   - time.NewTicker without Stop() invocation
//   - unbounded `go func() { for { ... } }()` without cancellation channel or WaitGroup
func checkResourceLeaks(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	var findings []report.Finding

	cancels := make(map[string]*trackedCancel)
	tickers := make(map[string]*trackedTicker)

	// Pass 1: locate context.With* and time.NewTicker allocations, plus unbounded goroutines.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) != 1 {
				return true
			}
			ce, ok := node.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			if isContextWithCancelCall(ce) && len(node.Lhs) >= 2 {
				cName := exprIdentName(node.Lhs[1])
				if cName == "_" {
					findings = append(findings, makeFinding(
						fset, RuleResourceLeak, "context_cancel_leak", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"context cancel function is discarded with '_'; context resources will leak until parent expires",
						"bind cancel and call `defer cancel()`",
					))
				} else if cName != "" {
					cancels[cName] = &trackedCancel{name: cName, pos: node.Pos()}
				}
			}
			if isSelectorCall(ce, "time", "NewTicker") && len(node.Lhs) >= 1 {
				tName := exprIdentName(node.Lhs[0])
				if tName == "_" {
					findings = append(findings, makeFinding(
						fset, RuleResourceLeak, "ticker_leak", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"time.NewTicker result is discarded without Stop(); ticker goroutine/timer leaks permanently",
						"bind ticker and call `defer ticker.Stop()`",
					))
				} else if tName != "" {
					tickers[tName] = &trackedTicker{name: tName, pos: node.Pos()}
				}
			}

		case *ast.GoStmt:
			fl, ok := node.Call.Fun.(*ast.FuncLit)
			if !ok || fl.Body == nil {
				return true
			}
			if hasUnboundedInfiniteLoop(fl.Body) && !hasGoroutineExitMechanism(fl.Body) {
				findings = append(findings, makeFinding(
					fset, RuleResourceLeak, "goroutine_leak", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"unbounded `go func()` with infinite loop has no context/channel cancellation or WaitGroup exit",
					"select on `<-ctx.Done()` or a stop channel and track lifetime with `sync.WaitGroup`",
				))
			}
		}
		return true
	})

	if len(cancels) == 0 && len(tickers) == 0 {
		return findings
	}

	// Pass 2: verify every tracked cancel is called/returned/escaped and every ticker is Stopped/returned/escaped.
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			// Direct call cancel() or passed as argument foo(cancel).
			if id, ok := node.Fun.(*ast.Ident); ok {
				if tc, exists := cancels[id.Name]; exists {
					tc.used = true
				}
			}
			// Method call t.Stop().
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Stop" {
				if id, ok := sel.X.(*ast.Ident); ok {
					if tt, exists := tickers[id.Name]; exists {
						tt.stopped = true
					}
				}
			}
			for _, arg := range node.Args {
				if id, ok := arg.(*ast.Ident); ok {
					if tc, exists := cancels[id.Name]; exists {
						tc.used = true
					}
					if tt, exists := tickers[id.Name]; exists {
						tt.stopped = true
					}
				}
			}
		case *ast.ReturnStmt:
			for _, res := range node.Results {
				markIdentEscaped(res, cancels, tickers)
			}
		case *ast.AssignStmt:
			// Stored into struct field or slice/map element: s.cancel = cancel, s.ticker = t.
			for i, lhs := range node.Lhs {
				if _, isSel := lhs.(*ast.SelectorExpr); isSel && i < len(node.Rhs) {
					markIdentEscaped(node.Rhs[i], cancels, tickers)
				}
				if _, isIdx := lhs.(*ast.IndexExpr); isIdx && i < len(node.Rhs) {
					markIdentEscaped(node.Rhs[i], cancels, tickers)
				}
			}
		case *ast.KeyValueExpr:
			markIdentEscaped(node.Value, cancels, tickers)
		}
		return true
	})

	for _, tc := range cancels {
		if !tc.used {
			findings = append(findings, makeFinding(
				fset, RuleResourceLeak, "context_cancel_leak", pkgName, fnName, tc.pos,
				report.SeverityError,
				fmt.Sprintf("context cancel function %q is never called (missing `defer %s()`)", tc.name, tc.name),
				fmt.Sprintf("add `defer %s()` immediately after creating the context", tc.name),
			))
		}
	}
	for _, tt := range tickers {
		if !tt.stopped {
			findings = append(findings, makeFinding(
				fset, RuleResourceLeak, "ticker_leak", pkgName, fnName, tt.pos,
				report.SeverityError,
				fmt.Sprintf("time.Ticker %q is never stopped (missing `defer %s.Stop()`)", tt.name, tt.name),
				fmt.Sprintf("add `defer %s.Stop()` immediately after `time.NewTicker`", tt.name),
			))
		}
	}
	return findings
}

func isContextWithCancelCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != "context" {
		return false
	}
	switch sel.Sel.Name {
	case "WithCancel", "WithTimeout", "WithDeadline",
		"WithCancelCause", "WithTimeoutCause", "WithDeadlineCause":
		return true
	}
	return false
}

func markIdentEscaped(e ast.Expr, cancels map[string]*trackedCancel, tickers map[string]*trackedTicker) {
	if e == nil {
		return
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if tc, exists := cancels[id.Name]; exists {
				tc.used = true
			}
			if tt, exists := tickers[id.Name]; exists {
				tt.stopped = true
			}
		}
		return true
	})
}

func hasUnboundedInfiniteLoop(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		fs, ok := n.(*ast.ForStmt)
		if ok && fs.Init == nil && fs.Cond == nil && fs.Post == nil {
			found = true
			return false
		}
		return true
	})
	return found
}

func hasGoroutineExitMechanism(body *ast.BlockStmt) bool {
	hasExit := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			hasExit = true
			return false
		case *ast.BranchStmt:
			if x.Tok == token.BREAK {
				hasExit = true
				return false
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Done" {
					hasExit = true
					return false
				}
			}
		}
		return true
	})
	return hasExit
}

// SYUBIL008: Flaky Wall-Clock Test Prover.
// Runs on Test* functions in *_test.go files and flags:
//   - time.Sleep(...) calls
//   - absolute wall-clock duration comparisons (time.Since(...) < 20*time.Millisecond)
func checkFlakyWallClock(fset *token.FileSet, pkgName, fnName string, fd *ast.FuncDecl) []report.Finding {
	if !strings.HasPrefix(fd.Name.Name, "Test") {
		return nil
	}
	var findings []report.Finding

	elapsedVars := make(map[string]bool)
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			if len(node.Rhs) == 1 && len(node.Lhs) == 1 {
				if ce, ok := node.Rhs[0].(*ast.CallExpr); ok && isSelectorCall(ce, "time", "Since") {
					if name := exprIdentName(node.Lhs[0]); name != "" {
						elapsedVars[name] = true
					}
				}
			}
		case *ast.CallExpr:
			if isSelectorCall(node, "time", "Sleep") {
				findings = append(findings, makeFinding(
					fset, RuleFlakyClockTest, "flaky_time_sleep", pkgName, fnName, node.Pos(),
					report.SeverityWarning,
					"time.Sleep in unit test causes flaky CI timing and slow test suites",
					"synchronize using channels, sync.WaitGroup, or a deterministic condition poll",
				))
			}
		case *ast.BinaryExpr:
			if isComparisonOp(node.Op) {
				if (isTimeSinceExpr(node.X, elapsedVars) && isTimeDurationExpr(node.Y)) ||
					(isTimeSinceExpr(node.Y, elapsedVars) && isTimeDurationExpr(node.X)) {
					findings = append(findings, makeFinding(
						fset, RuleFlakyClockTest, "flaky_wall_clock_assertion", pkgName, fnName, node.Pos(),
						report.SeverityError,
						"wall-clock latency assertion in CI unit test is flaky under -race or busy runners",
						"move latency assertions to a Benchmark* function and assert functional equivalence in Test*",
					))
				}
			}
		}
		return true
	})
	return findings
}

func isComparisonOp(op token.Token) bool {
	return op == token.LSS || op == token.LEQ || op == token.GTR || op == token.GEQ
}

func isTimeSinceExpr(e ast.Expr, elapsedVars map[string]bool) bool {
	if id, ok := e.(*ast.Ident); ok && elapsedVars[id.Name] {
		return true
	}
	if ce, ok := e.(*ast.CallExpr); ok && isSelectorCall(ce, "time", "Since") {
		return true
	}
	return false
}

func isTimeDurationExpr(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != "time" {
			return true
		}
		switch sel.Sel.Name {
		case "Nanosecond", "Microsecond", "Millisecond", "Second", "Minute":
			found = true
			return false
		}
		return true
	})
	return found
}
