// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type parsedGoFile struct {
	relPath    string
	pkgRelPath string
	data       []byte
	fset       *token.FileSet
	astFile    *ast.File
	parseErr   error
}

type fileCache struct {
	dir    string
	raw    map[string][]byte
	parsed map[string]*parsedGoFile
}

func newFileCache(dir string) *fileCache {
	return &fileCache{
		dir:    dir,
		raw:    make(map[string][]byte),
		parsed: make(map[string]*parsedGoFile),
	}
}

func (c *fileCache) readBytes(relPath string) ([]byte, error) {
	if b, ok := c.raw[relPath]; ok {
		return b, nil
	}
	b, err := os.ReadFile(filepath.Join(c.dir, filepath.FromSlash(relPath)))
	if err != nil {
		return nil, err
	}
	c.raw[relPath] = b
	return b, nil
}

func (c *fileCache) parseGo(relPath string) (*parsedGoFile, error) {
	if gf, ok := c.parsed[relPath]; ok {
		return gf, gf.parseErr
	}
	data, err := c.readBytes(relPath)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	f, parseErr := parser.ParseFile(fset, relPath, data, parser.ParseComments)
	gf := &parsedGoFile{
		relPath:    relPath,
		pkgRelPath: pkgRelDir(relPath),
		data:       data,
		fset:       fset,
		astFile:    f,
		parseErr:   parseErr,
	}
	c.parsed[relPath] = gf
	return gf, parseErr
}

// CheckDir evaluates all rules in p against the directory tree rooted at dir.
// It does not mutate p and is safe to call concurrently with a shared *Policy.
func CheckDir(dir string, p *Policy) ([]report.Finding, error) {
	if p == nil {
		return nil, nil
	}
	if len(p.Extends) > 0 && len(p.resolvedChain) == 0 {
		resolved, err := resolveExtends(p, dir, "<memory>", nil, 0)
		if err != nil {
			return nil, err
		}
		p = resolved
	}
	if err := Validate(p); err != nil {
		return nil, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("policy: stat %q: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("policy: %q is not a directory", dir)
	}

	files, err := walkRepoFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("policy: walk %q: %w", dir, err)
	}

	modulePath := readModulePath(dir)
	cache := newFileCache(dir)

	var findings []report.Finding

	if len(p.ImportRules) > 0 {
		findings = append(findings, checkImportRules(files, modulePath, p.ImportRules, cache)...)
	}
	if len(p.ForbidCalls) > 0 {
		findings = append(findings, checkForbidCalls(files, modulePath, p.ForbidCalls, cache)...)
	}
	if len(p.ForbidPatterns) > 0 {
		pf, err := checkForbidPatterns(files, p.ForbidPatterns, cache)
		if err != nil {
			return nil, err
		}
		findings = append(findings, pf...)
	}
	v2Findings, err := checkV2Rules(dir, files, p, cache)
	if err != nil {
		return nil, err
	}
	findings = append(findings, v2Findings...)
	findings = append(findings, checkV3Rules(files, p, cache)...)
	if len(p.FileRules) > 0 {
		findings = append(findings, checkFileRules(files, p.FileRules, cache)...)
	}
	if p.LayerDAG != nil {
		findings = append(findings, checkLayerDAG(files, modulePath, p.LayerDAG, cache)...)
	}

	sortFindings(findings)
	return findings, nil
}

func checkImportRules(files []string, modulePath string, rules []ImportRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []ImportRule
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
			hasForbid := len(r.Forbid) > 0
			hasAllow := len(r.AllowOnly) > 0

			for _, imp := range gf.astFile.Imports {
				impPath, unqErr := strconv.Unquote(imp.Path.Value)
				if unqErr != nil {
					continue
				}
				relImp := moduleRelPath(impPath, modulePath)

				violated := false
				switch {
				case hasForbid && hasAllow:
					violated = matchAnyImportGlob(r.Forbid, impPath, relImp) && !matchAnyImportGlob(r.AllowOnly, impPath, relImp)
				case hasForbid:
					violated = matchAnyImportGlob(r.Forbid, impPath, relImp)
				case hasAllow:
					violated = !matchAnyImportGlob(r.AllowOnly, impPath, relImp)
				}
				if !violated {
					continue
				}

				pos := gf.fset.Position(imp.Pos())
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("forbidden import %q", impPath))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "import_rule:" + r.ID,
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

	return findings
}

func checkForbidCalls(files []string, modulePath string, rules []ForbidCallRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") {
			continue
		}
		var active []ForbidCallRule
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

		localToImport := make(map[string]string, len(gf.astFile.Imports))
		var dotImports []string
		for _, imp := range gf.astFile.Imports {
			impPath, unqErr := strconv.Unquote(imp.Path.Value)
			if unqErr != nil {
				continue
			}
			if imp.Name != nil {
				switch imp.Name.Name {
				case "_":
					continue
				case ".":
					dotImports = append(dotImports, impPath)
				default:
					localToImport[imp.Name.Name] = impPath
				}
			} else {
				localToImport[defaultPkgName(impPath)] = impPath
			}
		}

		for _, r := range active {
			sev, status := resolveSeverity(r.Severity)
			matchedLocals := make(map[string]bool)
			dotMatched := false

			if r.Pkg != "" {
				for local, impPath := range localToImport {
					if matchesPkgPattern(r.Pkg, impPath, modulePath) {
						matchedLocals[local] = true
					}
				}
				for _, impPath := range dotImports {
					if matchesPkgPattern(r.Pkg, impPath, modulePath) {
						dotMatched = true
						break
					}
				}
				if len(matchedLocals) == 0 && !dotMatched {
					continue
				}
			}

			walkCallsWithFunc(gf.astFile, func(fnName string, call *ast.CallExpr) {
				var matched bool
				var calleeDesc string

				if r.Pkg == "" {
					if ident, ok := call.Fun.(*ast.Ident); ok && matchSegment(r.Func, ident.Name) {
						if ident.Obj == nil || ident.Obj.Kind != ast.Var {
							matched = true
							calleeDesc = ident.Name + "()"
						}
					}
				} else {
					switch fn := call.Fun.(type) {
					case *ast.SelectorExpr:
						if xIdent, ok := fn.X.(*ast.Ident); ok && matchedLocals[xIdent.Name] && xIdent.Obj == nil {
							if matchSegment(r.Func, fn.Sel.Name) {
								matched = true
								calleeDesc = xIdent.Name + "." + fn.Sel.Name + "()"
							}
						}
					case *ast.Ident:
						if dotMatched && fn.Obj == nil && matchSegment(r.Func, fn.Name) {
							matched = true
							calleeDesc = fn.Name + "()"
						}
					}
				}

				if !matched {
					return
				}
				pos := gf.fset.Position(call.Pos())
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("forbidden call %s", calleeDesc))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "forbid_call:" + r.ID,
					Status:   status,
					Severity: sev,
					Package:  gf.pkgRelPath,
					Function: fnName,
					File:     relPath,
					Line:     pos.Line,
					Col:      pos.Column,
					Message:  msg,
					Snippet:  lineAt(lines, pos.Line),
				})
			})
		}
	}

	return findings
}

func walkCallsWithFunc(file *ast.File, visit func(fnName string, call *ast.CallExpr)) {
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name := funcDisplayName(d)
			if d.Body != nil {
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						visit(name, call)
					}
					return true
				})
			}
		case *ast.GenDecl:
			ast.Inspect(d, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					visit("", call)
				}
				return true
			})
		}
	}
}

func checkForbidPatterns(files []string, rules []ForbidPatternRule, cache *fileCache) ([]report.Finding, error) {
	compiled := make([]*regexp.Regexp, len(rules))
	for i, r := range rules {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("policy: forbid_patterns[%d] (%s): %w", i, r.ID, err)
		}
		compiled[i] = re
	}

	var findings []report.Finding
	for _, relPath := range files {
		var activeIdx []int
		for i, r := range rules {
			if len(r.FileGlobs) > 0 && !matchAnyFileGlob(r.FileGlobs, relPath) {
				continue
			}
			if matchAnyFileGlob(r.ExceptGlobs, relPath) {
				continue
			}
			activeIdx = append(activeIdx, i)
		}
		if len(activeIdx) == 0 {
			continue
		}

		data, err := cache.readBytes(relPath)
		if err != nil || isBinary(data) {
			continue
		}
		lines := splitLines(data)

		for _, idx := range activeIdx {
			r := rules[idx]
			re := compiled[idx]
			sev, status := resolveSeverity(r.Severity)

			for lineIdx, line := range lines {
				loc := re.FindStringIndex(line)
				if loc == nil {
					continue
				}
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("forbidden pattern %q matched", r.Regex))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "forbid_pattern:" + r.ID,
					Status:   status,
					Severity: sev,
					File:     relPath,
					Line:     lineIdx + 1,
					Col:      loc[0] + 1,
					Message:  msg,
					Snippet:  line,
				})
			}
		}
	}

	return findings, nil
}

func checkFileRules(files []string, rules []FileRule, cache *fileCache) []report.Finding {
	var findings []report.Finding

	for _, relPath := range files {
		var active []FileRule
		for _, r := range rules {
			if len(r.FileGlobs) > 0 && !matchAnyFileGlob(r.FileGlobs, relPath) {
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

		data, err := cache.readBytes(relPath)
		if err != nil || isBinary(data) {
			continue
		}
		lines := splitLines(data)
		lineCount := countLines(data)
		isGo := strings.HasSuffix(relPath, ".go")
		isTestGo := strings.HasSuffix(relPath, "_test.go")

		var gf *parsedGoFile
		ensureParsed := func() *parsedGoFile {
			if gf != nil {
				return gf
			}
			if !isGo {
				return nil
			}
			parsed, parseErr := cache.parseGo(relPath)
			if parseErr != nil || parsed == nil || parsed.astFile == nil {
				return nil
			}
			gf = parsed
			return gf
		}

		for _, r := range active {
			sev, status := resolveSeverity(r.Severity)

			if r.RequireHeader != "" && !hasRequiredHeader(data, lines, r.RequireHeader) {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("missing required header %q", r.RequireHeader))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "file_rule:" + r.ID,
					Status:   status,
					Severity: sev,
					File:     relPath,
					Line:     1,
					Col:      1,
					Message:  msg,
					Snippet:  lineAt(lines, 1),
				})
			}

			if r.MaxLines > 0 && lineCount > r.MaxLines {
				msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("file has %d lines, exceeding max_lines %d", lineCount, r.MaxLines))
				findings = append(findings, report.Finding{
					RuleID:   RulePolicy,
					Kind:     "file_rule:" + r.ID,
					Status:   status,
					Severity: sev,
					File:     relPath,
					Line:     r.MaxLines + 1,
					Col:      1,
					EndLine:  lineCount,
					Message:  msg,
				})
			}

			if r.MaxFuncLines > 0 && isGo {
				if parsed := ensureParsed(); parsed != nil {
					for _, decl := range parsed.astFile.Decls {
						fn, ok := decl.(*ast.FuncDecl)
						if !ok || fn.Body == nil {
							continue
						}
						startPos := parsed.fset.Position(fn.Pos())
						endPos := parsed.fset.Position(fn.End())
						fnLines := endPos.Line - startPos.Line + 1
						if fnLines > r.MaxFuncLines {
							fnName := funcDisplayName(fn)
							msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("function %s has %d lines, exceeding max_func_lines %d", fnName, fnLines, r.MaxFuncLines))
							findings = append(findings, report.Finding{
								RuleID:   RulePolicy,
								Kind:     "file_rule:" + r.ID,
								Status:   status,
								Severity: sev,
								Package:  parsed.pkgRelPath,
								Function: fnName,
								File:     relPath,
								Line:     startPos.Line,
								Col:      startPos.Column,
								EndLine:  endPos.Line,
								Message:  msg,
								Snippet:  lineAt(lines, startPos.Line),
							})
						}
					}
				}
			}

			if r.RequireContractsOnExported && isGo && !isTestGo {
				if parsed := ensureParsed(); parsed != nil {
					for _, decl := range parsed.astFile.Decls {
						fn, ok := decl.(*ast.FuncDecl)
						if !ok || !fn.Name.IsExported() {
							continue
						}
						if fn.Recv != nil && !isExportedReceiver(fn.Recv) {
							continue
						}
						if hasSyubilContract(fn.Doc) {
							continue
						}
						pos := parsed.fset.Position(fn.Pos())
						fnName := funcDisplayName(fn)
						msg := formatRuleMessage(r.ID, r.Message, fmt.Sprintf("exported function %s is missing a //syubil: contract", fnName))
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "file_rule:" + r.ID,
							Status:   status,
							Severity: sev,
							Package:  parsed.pkgRelPath,
							Function: fnName,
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

type importEdge struct {
	from    string
	to      string
	file    string
	line    int
	col     int
	snippet string
}

func checkLayerDAG(files []string, modulePath string, dag *LayerDAG, cache *fileCache) []report.Finding {
	if dag == nil || modulePath == "" {
		return nil
	}
	sev, status := resolveSeverity(dag.Severity)

	// Build internal package import graph from non-test Go files.
	adj := make(map[string]map[string]importEdge)
	pkgSet := make(map[string]bool)

	var findings []report.Finding

	for _, relPath := range files {
		if !strings.HasSuffix(relPath, ".go") || strings.HasSuffix(relPath, "_test.go") {
			continue
		}
		gf, err := cache.parseGo(relPath)
		if err != nil || gf.astFile == nil {
			continue
		}
		fromPkg := gf.pkgRelPath
		pkgSet[fromPkg] = true
		lines := splitLines(gf.data)

		for _, imp := range gf.astFile.Imports {
			impPath, unqErr := strconv.Unquote(imp.Path.Value)
			if unqErr != nil {
				continue
			}
			toPkg := moduleRelPath(impPath, modulePath)
			if toPkg == "" || toPkg == fromPkg {
				continue
			}
			pos := gf.fset.Position(imp.Pos())
			edge := importEdge{
				from:    fromPkg,
				to:      toPkg,
				file:    relPath,
				line:    pos.Line,
				col:     pos.Column,
				snippet: lineAt(lines, pos.Line),
			}

			pkgSet[toPkg] = true
			if adj[fromPkg] == nil {
				adj[fromPkg] = make(map[string]importEdge)
			}
			if _, exists := adj[fromPkg][toPkg]; !exists {
				adj[fromPkg][toPkg] = edge
			}

			if len(dag.Layers) > 0 {
				fromLayer := matchLayerIndex(dag.Layers, fromPkg)
				toLayer := matchLayerIndex(dag.Layers, toPkg)
				if fromLayer >= 0 && toLayer >= 0 && toLayer > fromLayer {
					detail := fmt.Sprintf(
						"layer violation: %q (layer %q, level %d) cannot import %q (layer %q, level %d)",
						fromPkg, dag.Layers[fromLayer], fromLayer, toPkg, dag.Layers[toLayer], toLayer,
					)
					findings = append(findings, report.Finding{
						RuleID:   RulePolicy,
						Kind:     "layer_dag:layer_order",
						Status:   status,
						Severity: sev,
						Package:  fromPkg,
						File:     relPath,
						Line:     pos.Line,
						Col:      pos.Column,
						Message:  formatRuleMessage("layer_dag", dag.Message, detail),
						Snippet:  edge.snippet,
					})
				}
			}
		}
	}

	if dag.ForbidCycles {
		findings = append(findings, detectCycles(pkgSet, adj, dag.Message, sev, status)...)
	}

	return findings
}

func detectCycles(
	pkgSet map[string]bool,
	adj map[string]map[string]importEdge,
	customMsg string,
	sev report.Severity,
	status report.Status,
) []report.Finding {
	nodes := make([]string, 0, len(pkgSet))
	for pkg := range pkgSet {
		nodes = append(nodes, pkg)
	}
	sort.Strings(nodes)

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(nodes))
	seenCycles := make(map[string]bool)
	var stack []string
	var findings []report.Finding

	var dfs func(u string)
	dfs = func(u string) {
		color[u] = visiting
		stack = append(stack, u)

		neighbors := make([]string, 0, len(adj[u]))
		for v := range adj[u] {
			neighbors = append(neighbors, v)
		}
		sort.Strings(neighbors)

		for _, v := range neighbors {
			switch color[v] {
			case unvisited:
				dfs(v)
			case visiting:
				// Extract cycle starting at v.
				start := -1
				for i, s := range stack {
					if s == v {
						start = i
						break
					}
				}
				if start >= 0 {
					cycleNodes := append([]string(nil), stack[start:]...)
					canon := canonicalCycleKey(cycleNodes)
					if !seenCycles[canon] {
						seenCycles[canon] = true
						edge := adj[u][v]
						cycleStr := strings.Join(append(cycleNodes, v), " -> ")
						detail := fmt.Sprintf("import cycle detected: %s", cycleStr)
						findings = append(findings, report.Finding{
							RuleID:   RulePolicy,
							Kind:     "layer_dag:cycle",
							Status:   status,
							Severity: sev,
							Package:  u,
							File:     edge.file,
							Line:     edge.line,
							Col:      edge.col,
							Message:  formatRuleMessage("layer_dag", customMsg, detail),
							Snippet:  edge.snippet,
						})
					}
				}
			}
		}

		stack = stack[:len(stack)-1]
		color[u] = visited
	}

	for _, n := range nodes {
		if color[n] == unvisited {
			dfs(n)
		}
	}
	return findings
}

func canonicalCycleKey(cycle []string) string {
	if len(cycle) == 0 {
		return ""
	}
	minIdx := 0
	for i := 1; i < len(cycle); i++ {
		if cycle[i] < cycle[minIdx] {
			minIdx = i
		}
	}
	rotated := make([]string, len(cycle))
	for i := range cycle {
		rotated[i] = cycle[(minIdx+i)%len(cycle)]
	}
	return strings.Join(rotated, "->")
}

// matchLayerIndex returns the index of the most specific layer matching pkgRel,
// or -1 if pkgRel does not belong to any declared layer.
func matchLayerIndex(layers []string, pkgRel string) int {
	bestIdx := -1
	bestLen := -1
	for i, raw := range layers {
		layer := normalizePattern(raw)
		if layer == "" {
			continue
		}
		matched := false
		if strings.ContainsAny(layer, "*?") {
			matched = matchGlob(layer, pkgRel)
		} else {
			matched = pkgRel == layer || strings.HasPrefix(pkgRel, layer+"/")
		}
		if matched && len(layer) > bestLen {
			bestIdx = i
			bestLen = len(layer)
		}
	}
	return bestIdx
}

func matchesPkgPattern(pattern, impPath, modulePath string) bool {
	pat := normalizePattern(pattern)
	if pat == "" {
		return false
	}
	relImp := moduleRelPath(impPath, modulePath)
	if matchImportGlob(pat, impPath, relImp) {
		return true
	}
	if !strings.Contains(pat, "/") {
		return matchSegment(pat, defaultPkgName(impPath))
	}
	return false
}

func moduleRelPath(importPath, modulePath string) string {
	if modulePath == "" {
		return ""
	}
	if importPath == modulePath {
		return "."
	}
	prefix := modulePath + "/"
	if strings.HasPrefix(importPath, prefix) {
		return strings.TrimPrefix(importPath, prefix)
	}
	return ""
}

func pkgRelDir(relFilePath string) string {
	dir := path.Dir(normalizeRelPath(relFilePath))
	if dir == "." || dir == "" {
		return "."
	}
	return dir
}

func defaultPkgName(importPath string) string {
	base := path.Base(importPath)
	// Handle Go module major-version suffixes like "foo/bar/v2" -> "bar".
	if len(base) >= 2 && base[0] == 'v' && isAllDigits(base[1:]) {
		parent := path.Dir(importPath)
		if parent != "." && parent != "/" {
			return path.Base(parent)
		}
	}
	return base
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasRequiredHeader(data []byte, lines []string, header string) bool {
	if strings.Contains(header, "\n") {
		limit := len(data)
		if limit > 1024 {
			limit = 1024
		}
		head := strings.ReplaceAll(string(data[:limit]), "\r\n", "\n")
		want := strings.ReplaceAll(header, "\r\n", "\n")
		return strings.Contains(head, want)
	}
	maxLines := 5
	if len(lines) < maxLines {
		maxLines = len(lines)
	}
	for i := 0; i < maxLines; i++ {
		if strings.Contains(lines[i], header) {
			return true
		}
	}
	return false
}

func hasSyubilContract(doc *ast.CommentGroup) bool {
	if doc == nil {
		return false
	}
	for _, c := range doc.List {
		s := strings.TrimSpace(c.Text)
		if strings.HasPrefix(s, "//") {
			s = strings.TrimSpace(s[2:])
		}
		if strings.HasPrefix(s, "syubil:") || strings.HasPrefix(s, "prove:") {
			return true
		}
	}
	return false
}

func isExportedReceiver(recv *ast.FieldList) bool {
	if recv == nil || len(recv.List) == 0 {
		return true
	}
	name := receiverBaseTypeName(recv.List[0].Type)
	if name == "" {
		return true
	}
	return ast.IsExported(name)
}

func receiverBaseTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return receiverBaseTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return receiverBaseTypeName(t.X)
	case *ast.IndexListExpr:
		return receiverBaseTypeName(t.X)
	default:
		return ""
	}
}

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recvName := receiverBaseTypeName(fn.Recv.List[0].Type)
	if recvName == "" {
		return fn.Name.Name
	}
	return recvName + "." + fn.Name.Name
}

func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

func splitLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	raw := strings.Split(string(data), "\n")
	if len(raw) > 0 && raw[len(raw)-1] == "" {
		raw = raw[:len(raw)-1]
	}
	for i := range raw {
		raw[i] = strings.TrimRight(raw[i], "\r")
	}
	return raw
}

func lineAt(lines []string, line int) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	return lines[line-1]
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}

func formatRuleMessage(ruleID, custom, detail string) string {
	custom = strings.TrimSpace(custom)
	if custom == "" {
		return fmt.Sprintf("[%s] %s", ruleID, detail)
	}
	return fmt.Sprintf("[%s] %s (%s)", ruleID, custom, detail)
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Function != b.Function {
			return a.Function < b.Function
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}
