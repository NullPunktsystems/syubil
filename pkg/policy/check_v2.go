// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func checkForbidTypes(files []string, rules []TypeRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []TypeRule
		for _, r := range rules {
			if len(r.ScopeGlobs) > 0 && !matchAnyFileGlob(r.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(r.ExceptGlobs, relPath) || matchAnyFileGlob(r.ExemptGlobs, relPath) {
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
			ctxAllow := makeContextSet(r.Contexts)

			reportType := func(ctxName, fnName string, expr ast.Expr) {
				if !ctxAllow[ctxName] || expr == nil {
					return
				}
				matchedType := matchForbiddenTypeExpr(gf.fset, expr, r.Types)
				if matchedType == "" {
					return
				}
				pos := gf.fset.Position(expr.Pos())
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("forbidden type %q in %s", matchedType, ctxName))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "forbid_type:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  gf.pkgRelPath,
					File:     relPath,
					Line:     pos.Line,
					Col:      pos.Column,
					Function: fnName,
					Message:  msg,
					Snippet:  lineAt(lines, pos.Line),
				})
			}

			for _, decl := range gf.astFile.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch s := spec.(type) {
						case *ast.TypeSpec:
							if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
								for _, field := range st.Fields.List {
									reportType("field", s.Name.Name, field.Type)
								}
							}
						case *ast.ValueSpec:
							if d.Tok == token.VAR && s.Type != nil {
								reportType("var", "", s.Type)
							}
						}
					}
				case *ast.FuncDecl:
					fnName := funcDisplayName(d)
					if d.Type != nil {
						if d.Type.Params != nil {
							for _, field := range d.Type.Params.List {
								reportType("param", fnName, field.Type)
							}
						}
						if d.Type.Results != nil {
							for _, field := range d.Type.Results.List {
								reportType("return", fnName, field.Type)
							}
						}
					}
					if d.Body != nil && (ctxAllow["var"] || ctxAllow["field"]) {
						ast.Inspect(d.Body, func(n ast.Node) bool {
							switch x := n.(type) {
							case *ast.ValueSpec:
								if x.Type != nil {
									reportType("var", fnName, x.Type)
								}
							case *ast.StructType:
								if x.Fields != nil {
									for _, field := range x.Fields.List {
										reportType("field", fnName, field.Type)
									}
								}
							}
							return true
						})
					}
				}
			}
		}
	}

	return findings
}

func makeContextSet(contexts []string) map[string]bool {
	if len(contexts) == 0 {
		return map[string]bool{"field": true, "param": true, "return": true, "var": true}
	}
	m := make(map[string]bool, len(contexts))
	for _, c := range contexts {
		m[strings.ToLower(strings.TrimSpace(c))] = true
	}
	return m
}

func exprTypeString(fset *token.FileSet, expr ast.Expr) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, expr)
	return strings.TrimSpace(buf.String())
}

func normalizeTypeName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "")
	if s == "interface{}" {
		return "any"
	}
	return s
}

func matchForbiddenTypeExpr(fset *token.FileSet, expr ast.Expr, banned []string) string {
	full := exprTypeString(fset, expr)
	normFull := normalizeTypeName(full)
	for _, b := range banned {
		nb := normalizeTypeName(b)
		if nb == normFull {
			return full
		}
	}
	// Also inspect nested type expressions (e.g. []float32, map[string]any, *sync.Map).
	var found string
	ast.Inspect(expr, func(n ast.Node) bool {
		if found != "" || n == nil || n == expr {
			return found == ""
		}
		sub, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		switch sub.(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.StarExpr, *ast.InterfaceType:
			subStr := exprTypeString(fset, sub)
			normSub := normalizeTypeName(subStr)
			for _, b := range banned {
				if normalizeTypeName(b) == normSub {
					found = subStr
					return false
				}
			}
		}
		return true
	})
	return found
}

func checkRequirePatterns(files []string, rules []RequirePatternRule, cache *fileCache) ([]report.Finding, error) {
	type compiledReq struct {
		rule  RequirePatternRule
		re    *regexp.Regexp
		globs []string
	}
	compiled := make([]compiledReq, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("policy: require_patterns (%s): %w", r.ID, err)
		}
		globs := r.FileGlobs
		if len(globs) == 0 {
			globs = r.ScopeGlobs
		}
		compiled = append(compiled, compiledReq{rule: r, re: re, globs: globs})
	}

	var findings []report.Finding
	for _, relPath := range files {
		var active []compiledReq
		for _, cr := range compiled {
			if len(cr.globs) > 0 && !matchAnyFileGlob(cr.globs, relPath) {
				continue
			}
			if matchAnyFileGlob(cr.rule.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, cr)
		}
		if len(active) == 0 {
			continue
		}
		data, err := cache.readBytes(relPath)
		if err != nil || isBinary(data) {
			continue
		}
		for _, cr := range active {
			if cr.re.Match(data) {
				continue
			}
			sev, status := resolveSeverity(cr.rule.Severity)
			msg := formatRuleMessage(cr.rule.ID, cr.rule.Message, fmt.Sprintf("missing required pattern %q", cr.rule.Regex))
			findings = append(findings, report.Finding{
				RuleID:   RulePolicy,
				Kind:     "require_pattern:" + cr.rule.ID,
				Status:   status,
				Severity: sev,
				Package:  pkgRelDir(relPath),
				File:     relPath,
				Line:     1,
				Col:      1,
				Message:  msg,
			})
		}
	}
	return findings, nil
}

func checkRequiredFiles(dir string, rules []RequiredFileRule) []report.Finding {
	var findings []report.Finding
	for _, r := range rules {
		sev, status := resolveSeverity(r.Severity)
		for _, req := range r.Paths {
			full := filepath.Join(dir, filepath.FromSlash(req))
			info, err := os.Stat(full)
			if err != nil || info.IsDir() {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("required file %q is missing", req))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "required_file:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  ".",
					File:     req,
					Line:     1,
					Col:      1,
					Message:  msg,
				})
				continue
			}
			if r.MinBytes > 0 && info.Size() < int64(r.MinBytes) {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("required file %q is %d bytes (min %d)", req, info.Size(), r.MinBytes))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "required_file:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  ".",
					File:     req,
					Line:     1,
					Col:      1,
					Message:  msg,
				})
			}
		}

		if len(r.AnyOf) > 0 {
			satisfied := false
			for _, cand := range r.AnyOf {
				full := filepath.Join(dir, filepath.FromSlash(cand))
				info, err := os.Stat(full)
				if err == nil && !info.IsDir() && (r.MinBytes == 0 || info.Size() >= int64(r.MinBytes)) {
					satisfied = true
					break
				}
			}
			if !satisfied {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("none of required files [%s] found", strings.Join(r.AnyOf, ", ")))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "required_file:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  ".",
					File:     r.AnyOf[0],
					Line:     1,
					Col:      1,
					Message:  msg,
				})
			}
		}
	}
	return findings
}

func checkNamingRules(files []string, rules []NamingRule, cache *fileCache) ([]report.Finding, error) {
	type compiledNaming struct {
		rule      NamingRule
		target    string
		re        *regexp.Regexp
		forbidRe  *regexp.Regexp
		forbidSet map[string]bool
	}
	compiled := make([]compiledNaming, 0, len(rules))
	for _, r := range rules {
		cn := compiledNaming{
			rule:      r,
			target:    strings.ToLower(strings.TrimSpace(r.Target)),
			forbidSet: make(map[string]bool, len(r.ForbidNames)),
		}
		if r.Pattern != "" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("policy: naming_rules (%s): %w", r.ID, err)
			}
			cn.re = re
		}
		if r.ForbidPattern != "" {
			re, err := regexp.Compile(r.ForbidPattern)
			if err != nil {
				return nil, fmt.Errorf("policy: naming_rules (%s): %w", r.ID, err)
			}
			cn.forbidRe = re
		}
		for _, fn := range r.ForbidNames {
			cn.forbidSet[strings.TrimSpace(fn)] = true
		}
		compiled = append(compiled, cn)
	}

	var findings []report.Finding
	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []compiledNaming
		for _, cn := range compiled {
			if len(cn.rule.ScopeGlobs) > 0 && !matchAnyFileGlob(cn.rule.ScopeGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(cn.rule.ExceptGlobs, relPath) {
				continue
			}
			active = append(active, cn)
		}
		if len(active) == 0 {
			continue
		}

		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		lines := splitLines(gf.data)

		for _, cn := range active {
			sev, status := resolveSeverity(cn.rule.Severity)
			checkName := func(name string, pos token.Position, fnName string) {
				if name == "" || name == "_" {
					return
				}
				violated := false
				detail := ""
				if cn.forbidSet[name] {
					violated = true
					detail = fmt.Sprintf("forbidden %s name %q", cn.target, name)
				} else if cn.forbidRe != nil && cn.forbidRe.MatchString(name) {
					violated = true
					detail = fmt.Sprintf("%s name %q matches forbidden pattern %q", cn.target, name, cn.rule.ForbidPattern)
				} else if cn.re != nil && !cn.re.MatchString(name) {
					violated = true
					detail = fmt.Sprintf("%s name %q does not match required pattern %q", cn.target, name, cn.rule.Pattern)
				}
				if !violated {
					return
				}
				msg := formatRuleMessage(cn.rule.ID, cn.rule.Message, detail)
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "naming_rule:" + cn.rule.ID,
					Status:   status,
					Severity: sev,
					Package:  gf.pkgRelPath,
					File:     relPath,
					Line:     pos.Line,
					Col:      pos.Column,
					Function: fnName,
					Message:  msg,
					Snippet:  lineAt(lines, pos.Line),
				})
			}

			switch cn.target {
			case "file":
				base := path.Base(relPath)
				checkName(base, token.Position{Line: 1, Column: 1}, "")
			case "package":
				if gf.astFile.Name != nil {
					checkName(gf.astFile.Name.Name, gf.fset.Position(gf.astFile.Name.Pos()), "")
				}
			case "func":
				for _, decl := range gf.astFile.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok {
						checkName(fn.Name.Name, gf.fset.Position(fn.Name.Pos()), funcDisplayName(fn))
					}
				}
			case "exported_func":
				for _, decl := range gf.astFile.Decls {
					if fn, ok := decl.(*ast.FuncDecl); ok && ast.IsExported(fn.Name.Name) && isExportedReceiver(fn.Recv) {
						checkName(fn.Name.Name, gf.fset.Position(fn.Name.Pos()), funcDisplayName(fn))
					}
				}
			case "exported_type":
				for _, decl := range gf.astFile.Decls {
					gd, ok := decl.(*ast.GenDecl)
					if !ok || gd.Tok != token.TYPE {
						continue
					}
					for _, spec := range gd.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok && ast.IsExported(ts.Name.Name) {
							checkName(ts.Name.Name, gf.fset.Position(ts.Name.Pos()), ts.Name.Name)
						}
					}
				}
			case "interface":
				for _, decl := range gf.astFile.Decls {
					gd, ok := decl.(*ast.GenDecl)
					if !ok || gd.Tok != token.TYPE {
						continue
					}
					for _, spec := range gd.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok && ast.IsExported(ts.Name.Name) {
							if _, isIface := ts.Type.(*ast.InterfaceType); isIface {
								checkName(ts.Name.Name, gf.fset.Position(ts.Name.Pos()), ts.Name.Name)
							}
						}
					}
				}
			case "error":
				for _, decl := range gf.astFile.Decls {
					gd, ok := decl.(*ast.GenDecl)
					if !ok || gd.Tok != token.VAR {
						continue
					}
					for _, spec := range gd.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						isErrType := vs.Type != nil && exprTypeString(gf.fset, vs.Type) == "error"
						for i, ident := range vs.Names {
							if !ast.IsExported(ident.Name) {
								continue
							}
							var rhs ast.Expr
							if i < len(vs.Values) {
								rhs = vs.Values[i]
							}
							if isErrType || isErrorConstructorExpr(rhs) {
								checkName(ident.Name, gf.fset.Position(ident.Pos()), ident.Name)
							}
						}
					}
				}
			}
		}
	}
	return findings, nil
}

func isErrorConstructorExpr(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	xIdent, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return (xIdent.Name == "errors" && sel.Sel.Name == "New") ||
		(xIdent.Name == "fmt" && sel.Sel.Name == "Errorf")
}


func checkV2Rules(dir string, files []string, p *Policy, cache *fileCache) ([]report.Finding, error) {
	var findings []report.Finding
	if len(p.ForbidTypes) > 0 {
		findings = append(findings, checkForbidTypes(files, p.ForbidTypes, cache)...)
	}
	if len(p.RequirePatterns) > 0 {
		rf, err := checkRequirePatterns(files, p.RequirePatterns, cache)
		if err != nil {
			return nil, err
		}
		findings = append(findings, rf...)
	}
	if len(p.RequiredFiles) > 0 {
		findings = append(findings, checkRequiredFiles(dir, p.RequiredFiles)...)
	}
	if len(p.NamingRules) > 0 {
		nf, err := checkNamingRules(files, p.NamingRules, cache)
		if err != nil {
			return nil, err
		}
		findings = append(findings, nf...)
	}
	if len(p.DocRules) > 0 {
		findings = append(findings, checkDocRules(files, p.DocRules, cache)...)
	}
	if len(p.ComplexityLimits) > 0 {
		findings = append(findings, checkComplexityLimits(files, p.ComplexityLimits, cache)...)
	}
	if len(p.StructTagRules) > 0 {
		sf, err := checkStructTagRules(files, p.StructTagRules, cache)
		if err != nil {
			return nil, err
		}
		findings = append(findings, sf...)
	}
	if len(p.ForbidDirectives) > 0 {
		findings = append(findings, checkForbidDirectives(files, p.ForbidDirectives, cache)...)
	}
	return findings, nil
}
