// SPDX-License-Identifier: Apache-2.0

package testspec

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

// parseScenarioSpec parses:
//
//	<name>: s := NewX(); s.Add(1); assert s.Len() == 1
func parseScenarioSpec(body string) (*ScenarioSpec, error) {
	colonIdx := findTopLevelChar(body, ':')
	if colonIdx <= 0 {
		return nil, fmt.Errorf("expected '<name>: <stmt>; assert <cond>'")
	}
	name := strings.TrimSpace(body[:colonIdx])
	rest := strings.TrimSpace(body[colonIdx+1:])
	if name == "" || rest == "" {
		return nil, fmt.Errorf("scenario requires both name and body")
	}

	rawSteps := splitTopLevel(rest, ';')
	spec := &ScenarioSpec{Name: name}
	hasAssert := false
	for _, raw := range rawSteps {
		stepStr := strings.TrimSpace(raw)
		if stepStr == "" {
			continue
		}
		if strings.HasPrefix(stepStr, "assert ") || strings.HasPrefix(stepStr, "assert\t") {
			condRaw := strings.TrimSpace(stepStr[len("assert"):])
			if condRaw == "" {
				return nil, fmt.Errorf("empty assert in scenario %q", name)
			}
			expr, err := parser.ParseExpr(condRaw)
			if err != nil {
				return nil, fmt.Errorf("parse assert %q: %w", condRaw, err)
			}
			spec.Steps = append(spec.Steps, ScenarioStep{
				Raw:      condRaw,
				IsAssert: true,
				Expr:     expr,
			})
			hasAssert = true
			continue
		}

		stmt, err := parseSingleStmt(stepStr)
		if err != nil {
			return nil, fmt.Errorf("parse step %q: %w", stepStr, err)
		}
		spec.Steps = append(spec.Steps, ScenarioStep{
			Raw:  stepStr,
			Stmt: stmt,
		})
	}
	if len(spec.Steps) == 0 {
		return nil, fmt.Errorf("scenario %q has no steps", name)
	}
	if !hasAssert {
		// Allow scenarios that just verify no-panic execution as well.
		_ = hasAssert
	}
	return spec, nil
}

func parseSingleStmt(src string) (ast.Stmt, error) {
	wrapped := "package p\nfunc _() {\n" + src + "\n}\n"
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", wrapped, 0)
	if err != nil {
		return nil, err
	}
	if len(f.Decls) == 0 {
		return nil, fmt.Errorf("no statements parsed")
	}
	fd, ok := f.Decls[0].(*ast.FuncDecl)
	if !ok || fd.Body == nil || len(fd.Body.List) == 0 {
		return nil, fmt.Errorf("empty statement body")
	}
	return fd.Body.List[0], nil
}
