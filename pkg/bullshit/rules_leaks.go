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

	namedReturns := make(map[string]bool)
	if fd.Type != nil && fd.Type.Results != nil {
		for _, field := range fd.Type.Results.List {
			for _, name := range field.Names {
				if name.Name != "" && name.Name != "_" {
					namedReturns[name.Name] = true
				}
			}
		}
	}

	var cancels []*trackedCancel
	var tickers []*trackedTicker

	// Helper: resolve an identifier use at usePos to the most recent tracked
	// declaration of that name preceding usePos (handles shadowed variables).
	markCancelUsed := func(name string, usePos token.Pos) {
		var best *trackedCancel
		for _, tc := range cancels {
			if tc.name == name && tc.pos < usePos {
				if best == nil || tc.pos > best.pos {
					best = tc
				}
			}
		}
		if best != nil {
			best.used = true
		}
	}
	markTickerStopped := func(name string, usePos token.Pos) {
		var best *trackedTicker
		for _, tt := range tickers {
			if tt.name == name && tt.pos < usePos {
				if best == nil || tt.pos > best.pos {
					best = tt
				}
			}
		}
		if best != nil {
			best.stopped = true
		}
	}
	markExprEscaped := func(e ast.Expr) {
		if e == nil {
			return
		}
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				markCancelUsed(id.Name, id.Pos())
				markTickerStopped(id.Name, id.Pos())
			}
			return true
		})
	}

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
					cancels = append(cancels, &trackedCancel{name: cName, pos: node.Pos()})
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
					tickers = append(tickers, &trackedTicker{name: tName, pos: node.Pos()})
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
				markCancelUsed(id.Name, id.Pos())
			}
			// Method call t.Stop().
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Stop" {
				if id, ok := sel.X.(*ast.Ident); ok {
					markTickerStopped(id.Name, id.Pos())
				}
			}
			for _, arg := range node.Args {
				if id, ok := arg.(*ast.Ident); ok {
					markCancelUsed(id.Name, id.Pos())
					markTickerStopped(id.Name, id.Pos())
				}
			}
		case *ast.ReturnStmt:
			if len(node.Results) == 0 && len(namedReturns) > 0 {
				// Naked return: named return variables escape to caller.
				for name := range namedReturns {
					markCancelUsed(name, node.Pos())
					markTickerStopped(name, node.Pos())
				}
			}
			for _, res := range node.Results {
				markExprEscaped(res)
			}
		case *ast.AssignStmt:
			// Stored into struct field or slice/map element: s.cancel = cancel, s.ticker = t.
			for i, lhs := range node.Lhs {
				if _, isSel := lhs.(*ast.SelectorExpr); isSel && i < len(node.Rhs) {
					markExprEscaped(node.Rhs[i])
				}
				if _, isIdx := lhs.(*ast.IndexExpr); isIdx && i < len(node.Rhs) {
					markExprEscaped(node.Rhs[i])
				}
			}
		case *ast.KeyValueExpr:
			markExprEscaped(node.Value)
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
	if strings.HasPrefix(fd.Name.Name, "Benchmark") {
		return nil
	}
	if !strings.HasPrefix(fd.Name.Name, "Test") && !takesTestingT(fd) {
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

func takesTestingT(fd *ast.FuncDecl) bool {
	if fd.Type == nil || fd.Type.Params == nil {
		return false
	}
	for _, field := range fd.Type.Params.List {
		t := field.Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if sel, ok := t.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "testing" {
				if sel.Sel.Name == "T" || sel.Sel.Name == "TB" {
					return true
				}
			}
		}
	}
	return false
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
