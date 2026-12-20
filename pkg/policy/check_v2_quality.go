// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"go/ast"
	"go/token"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func checkDocRules(files []string, rules []DocRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	// Track whether a package directory has any package doc comment across its files.
	pkgHasDoc := make(map[string]bool)
	pkgFirstFile := make(map[string]string)

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") || strings.HasSuffix(relPath, "_test.go") {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		if _, seen := pkgFirstFile[gf.pkgRelPath]; !seen {
			pkgFirstFile[gf.pkgRelPath] = relPath
		}
		if gf.astFile.Doc != nil && strings.TrimSpace(gf.astFile.Doc.Text()) != "" {
			pkgHasDoc[gf.pkgRelPath] = true
		}
	}

	pkgDocReported := make(map[string]bool)

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") || strings.HasSuffix(relPath, "_test.go") {
			continue
		}
		var active []DocRule
		for _, r := range rules {
			if len(r.ScopeGlobs) > 0 && !matchAnyFileGlob(r.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(r.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, r)
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		lines := splitLines(gf.data)

		for _, r := range active {
			sev, status := resolveSeverity(r.Severity)
			reqFuncs := r.RequireExportedFuncs
			reqTypes := r.RequireExportedTypes
			if !r.RequirePackageDoc && !r.RequireExportedFuncs && !r.RequireExportedTypes && !r.RequireExportedVars && !r.RequireExportedConsts {
				reqFuncs = true
				reqTypes = true
			}
			minWords := r.MinCommentWords
			if minWords <= 0 {
				minWords = 1
			}

			if r.RequirePackageDoc && !pkgHasDoc[gf.pkgRelPath] && pkgFirstFile[gf.pkgRelPath] == relPath {
				key := r.ID + "::" + gf.pkgRelPath
				if !pkgDocReported[key] {
					pkgDocReported[key] = true
					pos := gf.fset.Position(gf.astFile.Package)
					msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("package %q is missing a package doc comment", gf.astFile.Name.Name))
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "doc_rule:" + r.ID,
						Status:   status,
						Severity: sev,
						Package:  gf.pkgRelPath,
						File:     relPath,
						Line:     pos.Line,
						Col:      pos.Column,
						Message:  msg,
						Snippet:  lineAt(lines, pos.Line),
					})
				}
			}

			checkDoc := func(doc *ast.CommentGroup, kind, name string, pos token.Position) {
				words := 0
				if doc != nil {
					words = len(strings.Fields(doc.Text()))
				}
				if words >= minWords {
					return
				}
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("exported %s %q lacks required doc comment", kind, name))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "doc_rule:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  gf.pkgRelPath,
					File:     relPath,
					Line:     pos.Line,
					Col:      pos.Column,
					Function: name,
					Message:  msg,
					Snippet:  lineAt(lines, pos.Line),
				})
			}

			for _, decl := range gf.astFile.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if reqFuncs && ast.IsExported(d.Name.Name) && isExportedReceiver(d.Recv) {
						checkDoc(d.Doc, "func", funcDisplayName(d), gf.fset.Position(d.Pos()))
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if reqTypes && ast.IsExported(s.Name.Name) {
								doc := s.Doc
								if doc == nil {
									doc = d.Doc
								}
								checkDoc(doc, "type", s.Name.Name, gf.fset.Position(s.Pos()))
							}
						case *ast.ValueSpec:
							if (d.Tok == token.VAR && reqFuncs && r.RequireExportedVars) || (d.Tok == token.VAR && r.RequireExportedVars) {
								doc := s.Doc
								if doc == nil {
									doc = d.Doc
								}
								for _, n := range s.Names {
									if ast.IsExported(n.Name) {
										checkDoc(doc, "var", n.Name, gf.fset.Position(n.Pos()))
									}
								}
							}
							if d.Tok == token.CONST && r.RequireExportedConsts {
								doc := s.Doc
								if doc == nil {
									doc = d.Doc
								}
								for _, n := range s.Names {
									if ast.IsExported(n.Name) {
										checkDoc(doc, "const", n.Name, gf.fset.Position(n.Pos()))
									}
								}
							}
						}
					}
				}
			}
		}
	}

	return findings
}

func checkComplexityLimits(files []string, rules []ComplexityRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []ComplexityRule
		for _, r := range rules {
			if len(r.ScopeGlobs) > 0 && !matchAnyFileGlob(r.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(r.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, r)
		}
		if len(active) == 0 {
			continue
		}

		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		lines := splitLines(gf.data)
		fileLineCount := countLines(gf.data)

		for _, r := range active {
			sev, status := resolveSeverity(r.Severity)
			if r.MaxFileLines > 0 && fileLineCount > r.MaxFileLines {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("file has %d lines (max %d)", fileLineCount, r.MaxFileLines))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "complexity:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  gf.pkgRelPath,
					File:     relPath,
					Line:     1,
					Col:      1,
					Message:  msg,
				})
			}

			for _, decl := range gf.astFile.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				fnName := funcDisplayName(fn)
				startPos := gf.fset.Position(fn.Pos())
				endPos := gf.fset.Position(fn.End())
				fnLines := endPos.Line - startPos.Line + 1

				if r.MaxFuncLines > 0 && fnLines > r.MaxFuncLines {
					msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("func %s has %d lines (max %d)", fnName, fnLines, r.MaxFuncLines))
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "complexity:" + r.ID,
						Status:   status,
						Severity: sev,
						Package:  gf.pkgRelPath,
						File:     relPath,
						Line:     startPos.Line,
						Col:      startPos.Column,
						Function: fnName,
						Message:  msg,
						Snippet:  lineAt(lines, startPos.Line),
					})
				}
				if r.MaxParams > 0 {
					nParams := countFieldParams(fn.Type.Params)
					if nParams > r.MaxParams {
						msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("func %s has %d params (max %d)", fnName, nParams, r.MaxParams))
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "complexity:" + r.ID,
							Status:   status,
							Severity: sev,
							Package:  gf.pkgRelPath,
							File:     relPath,
							Line:     startPos.Line,
							Col:      startPos.Column,
							Function: fnName,
							Message:  msg,
							Snippet:  lineAt(lines, startPos.Line),
						})
					}
				}
				if r.MaxCyclomatic > 0 {
					cc := calcCyclomatic(fn.Body)
					if cc > r.MaxCyclomatic {
						msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("func %s has cyclomatic complexity %d (max %d)", fnName, cc, r.MaxCyclomatic))
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "complexity:" + r.ID,
							Status:   status,
							Severity: sev,
							Package:  gf.pkgRelPath,
							File:     relPath,
							Line:     startPos.Line,
							Col:      startPos.Column,
							Function: fnName,
							Message:  msg,
							Snippet:  lineAt(lines, startPos.Line),
						})
					}
				}
				if r.MaxNesting > 0 {
					depth := calcMaxNesting(fn.Body)
					if depth > r.MaxNesting {
						msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("func %s has nesting depth %d (max %d)", fnName, depth, r.MaxNesting))
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "complexity:" + r.ID,
							Status:   status,
							Severity: sev,
							Package:  gf.pkgRelPath,
							File:     relPath,
							Line:     startPos.Line,
							Col:      startPos.Column,
							Function: fnName,
							Message:  msg,
							Snippet:  lineAt(lines, startPos.Line),
						})
					}
				}
			}
		}
	}

	return findings
}

func countFieldParams(fl *ast.FieldList) int {
	if fl == nil {
		return 0
	}
	n := 0
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			n++
		} else {
			n += len(f.Names)
		}
	}
	return n
}

func calcCyclomatic(body *ast.BlockStmt) int {
	cc := 1
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			cc++
		case *ast.CaseClause:
			if x.List != nil {
				cc++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				cc++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				cc++
			}
		}
		return true
	})
	return cc
}

func calcMaxNesting(body *ast.BlockStmt) int {
	maxDepth := 0
	var walk func(stmts []ast.Stmt, depth int)
	walk = func(stmts []ast.Stmt, depth int) {
		if depth > maxDepth {
			maxDepth = depth
		}
		for _, s := range stmts {
			switch x := s.(type) {
			case *ast.IfStmt:
				walk(x.Body.List, depth+1)
				if x.Else != nil {
					if blk, ok := x.Else.(*ast.BlockStmt); ok {
						walk(blk.List, depth+1)
					} else {
						walk([]ast.Stmt{x.Else}, depth)
					}
				}
			case *ast.ForStmt:
				walk(x.Body.List, depth+1)
			case *ast.RangeStmt:
				walk(x.Body.List, depth+1)
			case *ast.SwitchStmt:
				for _, c := range x.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walk(cc.Body, depth+1)
					}
				}
			case *ast.TypeSwitchStmt:
				for _, c := range x.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok {
						walk(cc.Body, depth+1)
					}
				}
			case *ast.SelectStmt:
				for _, c := range x.Body.List {
					if cc, ok := c.(*ast.CommClause); ok {
						walk(cc.Body, depth+1)
					}
				}
			case *ast.BlockStmt:
				walk(x.List, depth+1)
			}
		}
	}
	walk(body.List, 0)
	return maxDepth
}

func checkStructTagRules(files []string, rules []StructTagRule, cache *fileCache) ([]report.Finding, error) {
	type compiledTag struct {
		rule     StructTagRule
		structRe *regexp.Regexp
		fieldRe  *regexp.Regexp
	}
	compiled := make([]compiledTag, 0, len(rules))
	for _, r := range rules {
		ct := compiledTag{rule: r}
		if r.StructRegex != "" {
			re, err := regexp.Compile(r.StructRegex)
			if err != nil {
				return nil, fmt.Errorf("policy: struct_tag_rules (%s): %w", r.ID, err)
			}
			ct.structRe = re
		}
		if r.FieldRegex != "" {
			re, err := regexp.Compile(r.FieldRegex)
			if err != nil {
				return nil, fmt.Errorf("policy: struct_tag_rules (%s): %w", r.ID, err)
			}
			ct.fieldRe = re
		}
		compiled = append(compiled, ct)
	}

	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []compiledTag
		for _, ct := range compiled {
			if len(ct.rule.ScopeGlobs) > 0 && !matchAnyFileGlob(ct.rule.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(ct.rule.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, ct)
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		lines := splitLines(gf.data)

		for _, decl := range gf.astFile.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				structName := ts.Name.Name
				for _, ct := range active {
					if ct.rule.ExportedOnly && !ast.IsExported(structName) {
						continue
					}
					if ct.structRe != nil && !ct.structRe.MatchString(structName) {
						continue
					}
					sev, status := resolveSeverity(ct.rule.Severity)
					for _, field := range st.Fields.List {
						if len(field.Names) == 0 {
							continue
						}
						var tag reflect.StructTag
						if field.Tag != nil {
							if unq, err := strconv.Unquote(field.Tag.Value); err == nil {
								tag = reflect.StructTag(unq)
							}
						}
						for _, fname := range field.Names {
							if ct.rule.ExportedOnly && !ast.IsExported(fname.Name) {
								continue
							}
							if ct.fieldRe != nil && !ct.fieldRe.MatchString(fname.Name) {
								continue
							}
							pos := gf.fset.Position(fname.Pos())
							for _, reqKey := range ct.rule.RequireTags {
								if _, ok := tag.Lookup(reqKey); !ok {
									msg := formatRuleMessage(ct.rule.ID, ct.rule.Message, fmt.Sprintf("%s.%s missing required %q struct tag", structName, fname.Name, reqKey))
									findings = append(findings, report.Finding{
										RuleID:   RulePolicy,
										Kind:     "struct_tag:" + ct.rule.ID,
										Status:   status,
										Severity: sev,
										Package:  gf.pkgRelPath,
										File:     relPath,
										Line:     pos.Line,
										Col:      pos.Column,
										Function: structName + "." + fname.Name,
										Message:  msg,
										Snippet:  lineAt(lines, pos.Line),
									})
								}
							}
							for reqKey, wantVal := range ct.rule.RequireTagValue {
								gotVal, ok := tag.Lookup(reqKey)
								if !ok || gotVal != wantVal {
									msg := formatRuleMessage(ct.rule.ID, ct.rule.Message, fmt.Sprintf("%s.%s requires %s:%q struct tag", structName, fname.Name, reqKey, wantVal))
									findings = append(findings, report.Finding{
										RuleID:   RulePolicy,
										Kind:     "struct_tag:" + ct.rule.ID,
										Status:   status,
										Severity: sev,
										Package:  gf.pkgRelPath,
										File:     relPath,
										Line:     pos.Line,
										Col:      pos.Column,
										Function: structName + "." + fname.Name,
										Message:  msg,
										Snippet:  lineAt(lines, pos.Line),
									})
								}
							}
							for forbidKey, badVal := range ct.rule.ForbidTagValue {
								if gotVal, ok := tag.Lookup(forbidKey); ok && gotVal == badVal {
									msg := formatRuleMessage(ct.rule.ID, ct.rule.Message, fmt.Sprintf("%s.%s uses forbidden %s:%q struct tag", structName, fname.Name, forbidKey, badVal))
									findings = append(findings, report.Finding{
										RuleID:   RulePolicy,
										Kind:     "struct_tag:" + ct.rule.ID,
										Status:   status,
										Severity: sev,
										Package:  gf.pkgRelPath,
										File:     relPath,
										Line:     pos.Line,
										Col:      pos.Column,
										Function: structName + "." + fname.Name,
										Message:  msg,
										Snippet:  lineAt(lines, pos.Line),
									})
								}
							}
						}
					}
				}
			}
		}
	}

	return findings, nil
}

func checkForbidDirectives(files []string, rules []DirectiveRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []DirectiveRule
		for _, r := range rules {
			if len(r.ScopeGlobs) > 0 && !matchAnyFileGlob(r.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(r.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, r)
		}
		if len(active) == 0 {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		lines := splitLines(gf.data)

		for _, cg := range gf.astFile.Comments {
			for _, c := range cg.List {
				text := strings.TrimSpace(c.Text)
				if !strings.HasPrefix(text, "//") {
					continue
				}
				body := strings.TrimPrefix(text, "//")
				for _, r := range active {
					sev, status := resolveSeverity(r.Severity)
					for _, dir := range r.Directives {
						dir = strings.TrimPrefix(strings.TrimSpace(dir), "//")
						if !matchesDirective(body, dir) {
							continue
						}
						if r.RequireReason && directiveHasReason(body, dir) {
							continue
						}
						pos := gf.fset.Position(c.Pos())
						detail := fmt.Sprintf("forbidden directive //%s", dir)
						if r.RequireReason {
							detail = fmt.Sprintf("directive //%s requires an explicit // reason comment", dir)
						}
						msg := formatRuleMessage(r.ID, r.Message, detail)
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "forbid_directive:" + r.ID,
							Status:   status,
							Severity: sev,
							Package:  gf.pkgRelPath,
							File:     relPath,
							Line:     pos.Line,
							Col:      pos.Column,
							Message:  msg,
							Snippet:  lineAt(lines, pos.Line),
						})
					}
				}
			}
		}
	}

	return findings
}

func matchesDirective(commentBody, directive string) bool {
	trimmed := strings.TrimLeft(commentBody, " \t")
	if !strings.HasPrefix(trimmed, directive) {
		return false
	}
	if len(trimmed) == len(directive) {
		return true
	}
	next := trimmed[len(directive)]
	return next == ' ' || next == '\t' || next == ':' || next == '('
}

func directiveHasReason(commentBody, directive string) bool {
	trimmed := strings.TrimLeft(commentBody, " \t")
	rest := strings.TrimSpace(trimmed[len(directive):])
	// Accept "//nolint:errcheck // reason" or "//nolint // reason".
	if idx := strings.Index(rest, "//"); idx >= 0 {
		return len(strings.TrimSpace(rest[idx+2:])) > 0
	}
	// Accept "//nolint:errcheck reason words" if there is a space after the directive token.
	if strings.HasPrefix(rest, ":") {
		fields := strings.Fields(rest)
		return len(fields) >= 2
	}
	return false
}
