// SPDX-License-Identifier: Apache-2.0

package archcheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func collectFileImports(fset *token.FileSet, f *ast.File, node *PackageNode) {
	for _, spec := range f.Imports {
		if spec.Path == nil {
			continue
		}
		target, ok := importPathFromSpec(spec.Path.Value)
		if !ok {
			continue
		}
		pos := fset.Position(spec.Path.Pos())
		node.Imports = append(node.Imports, ImportSite{
			Target: target,
			File:   pos.Filename,
			Line:   pos.Line,
			Col:    pos.Column,
		})
	}
}

// CheckGraph evaluates all graph-based ArchRules (forbidden imports, layer
// direction, headless/GUI isolation, and import cycles) on g.
func CheckGraph(g *ImportGraph, opts Options) []report.Finding {
	if g == nil || !opts.RuleEnabled(RuleArchBoundary) {
		return nil
	}

	relPaths := make([]string, 0, len(g.Packages))
	for rp := range g.Packages {
		relPaths = append(relPaths, rp)
	}
	sort.Strings(relPaths)

	var findings []report.Finding

	// 1. Forbidden import rules.
	for _, rp := range relPaths {
		node := g.Packages[rp]
		for _, rule := range opts.Rules.Forbidden {
			if !matchesAnyPkg(node, rule.From) {
				continue
			}
			if matchesAnyPkg(node, rule.Exceptions) {
				continue
			}
			for _, imp := range node.Imports {
				targetRel := g.toRelPath(imp.Target)
				if matchAnyImport(imp.Target, targetRel, rule.Import) {
					label := rule.Name
					if label == "" {
						label = "forbidden-import"
					}
					reason := rule.Reason
					if reason == "" {
						reason = fmt.Sprintf("package %q must not import %q (rule %s)", node.RelPath, imp.Target, label)
					} else {
						reason = fmt.Sprintf("package %q imports forbidden %q: %s", node.RelPath, imp.Target, reason)
					}
					findings = append(findings, makeFinding(
						"arch_forbidden_import",
						node.RelPath,
						imp.File,
						imp.Line,
						imp.Col,
						report.SeverityError,
						reason,
						fmt.Sprintf("Remove import %q from %q or move shared types to a lower layer", imp.Target, node.RelPath),
					))
				}
			}
		}
	}

	// 2. Headless / GUI isolation rules.
	for _, rp := range relPaths {
		node := g.Packages[rp]
		for _, iso := range opts.Rules.Isolation {
			if matchesAnyPkg(node, iso.AllowedImporters) {
				continue
			}
			for _, imp := range node.Imports {
				targetRel := g.toRelPath(imp.Target)
				if matchAnyImport(imp.Target, targetRel, iso.RestrictedImports) {
					name := iso.Name
					if name == "" {
						name = "isolation"
					}
					msg := fmt.Sprintf("isolation violation (%s): package %q imports restricted %q", name, node.RelPath, imp.Target)
					if iso.Reason != "" {
						msg += ": " + iso.Reason
					}
					findings = append(findings, makeFinding(
						"arch_isolation",
						node.RelPath,
						imp.File,
						imp.Line,
						imp.Col,
						report.SeverityError,
						msg,
						fmt.Sprintf("Restrict imports of %q to allowed packages (%s)", imp.Target, strings.Join(iso.AllowedImporters, ", ")),
					))
				}
			}
		}
	}

	// 3. Layer direction rules.
	if len(opts.Rules.Layers) > 0 {
		findings = append(findings, checkLayers(g, relPaths, opts.Rules.Layers)...)
	}

	// 4. Import cycle detection.
	if opts.Rules.CheckCycles {
		findings = append(findings, checkCycles(g, relPaths)...)
	}

	sortFindings(findings)
	return findings
}

func checkLayers(g *ImportGraph, relPaths []string, layers []Layer) []report.Finding {
	layerIdxByName := make(map[string]int, len(layers))
	for i, l := range layers {
		layerIdxByName[l.Name] = i
	}

	classify := func(rel, full string) (int, bool) {
		for i, l := range layers {
			if matchAnyPattern(rel, l.Patterns) || (full != "" && matchAnyPattern(full, l.Patterns)) {
				return i, true
			}
		}
		return -1, false
	}

	var findings []report.Finding
	for _, rp := range relPaths {
		node := g.Packages[rp]
		srcIdx, ok := classify(node.RelPath, node.FullPath)
		if !ok {
			continue
		}
		srcLayer := layers[srcIdx]
		var allowedSet map[int]bool
		if len(srcLayer.AllowLayers) > 0 {
			allowedSet = map[int]bool{srcIdx: true}
			for _, name := range srcLayer.AllowLayers {
				if idx, exists := layerIdxByName[name]; exists {
					allowedSet[idx] = true
				}
			}
		}

		for _, imp := range node.Imports {
			targetRel := g.toRelPath(imp.Target)
			dstIdx, ok := classify(targetRel, imp.Target)
			if !ok {
				continue
			}
			if allowedSet != nil {
				if !allowedSet[dstIdx] {
					findings = append(findings, makeFinding(
						"arch_layer_violation",
						node.RelPath,
						imp.File,
						imp.Line,
						imp.Col,
						report.SeverityError,
						fmt.Sprintf("layer violation: %q (layer %q) cannot import %q (layer %q)", node.RelPath, srcLayer.Name, targetRel, layers[dstIdx].Name),
						fmt.Sprintf("Respect layer boundaries: layer %q may only import [%s]", srcLayer.Name, strings.Join(srcLayer.AllowLayers, ", ")),
					))
				}
				continue
			}
			// Default ordered DAG: layer i may only import layers <= i.
			if dstIdx > srcIdx {
				findings = append(findings, makeFinding(
					"arch_layer_violation",
					node.RelPath,
					imp.File,
					imp.Line,
					imp.Col,
					report.SeverityError,
					fmt.Sprintf("layer violation: lower layer %q (%s) imports higher layer %q (%s)", srcLayer.Name, node.RelPath, layers[dstIdx].Name, targetRel),
					fmt.Sprintf("Invert the dependency or move shared interfaces into layer %q or below", srcLayer.Name),
				))
			}
		}
	}
	return findings
}

// checkCycles finds all elementary import cycles among internal packages in g
// using deterministic DFS with canonical cycle deduplication.
func checkCycles(g *ImportGraph, relPaths []string) []report.Finding {
	adj := make(map[string][]string, len(relPaths))
	edgeSite := make(map[string]ImportSite)

	for _, rp := range relPaths {
		node := g.Packages[rp]
		seen := make(map[string]bool)
		var nbrs []string
		for _, imp := range node.Imports {
			targetRel := g.toRelPath(imp.Target)
			if _, internal := g.Packages[targetRel]; !internal {
				continue
			}
			if !seen[targetRel] {
				seen[targetRel] = true
				nbrs = append(nbrs, targetRel)
				edgeSite[rp+"->"+targetRel] = imp
			}
		}
		sort.Strings(nbrs)
		adj[rp] = nbrs
	}

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(relPaths))
	var stack []string
	seenCycles := make(map[string]bool)
	var findings []report.Finding

	var dfs func(u string)
	dfs = func(u string) {
		state[u] = visiting
		stack = append(stack, u)

		for _, v := range adj[u] {
			if state[v] == visiting {
				// Extract cycle slice from v..u.
				start := -1
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i] == v {
						start = i
						break
					}
				}
				if start >= 0 {
					cyc := append([]string(nil), stack[start:]...)
					canon := canonicalCycle(cyc)
					key := strings.Join(canon, " -> ")
					if !seenCycles[key] {
						seenCycles[key] = true
						site := edgeSite[u+"->"+v]
						chain := key + " -> " + canon[0]
						findings = append(findings, makeFinding(
							"arch_import_cycle",
							u,
							site.File,
							site.Line,
							site.Col,
							report.SeverityError,
							fmt.Sprintf("import cycle detected: %s", chain),
							"Break the dependency cycle by extracting shared types/interfaces into a lower-level package",
						))
					}
				}
				continue
			}
			if state[v] == unvisited {
				dfs(v)
			}
		}

		stack = stack[:len(stack)-1]
		state[u] = visited
	}

	for _, rp := range relPaths {
		if state[rp] == unvisited {
			dfs(rp)
		}
	}
	return findings
}

func canonicalCycle(cyc []string) []string {
	if len(cyc) <= 1 {
		return cyc
	}
	minIdx := 0
	for i := 1; i < len(cyc); i++ {
		if cyc[i] < cyc[minIdx] {
			minIdx = i
		}
	}
	out := make([]string, len(cyc))
	for i := range cyc {
		out[i] = cyc[(minIdx+i)%len(cyc)]
	}
	return out
}

// CheckGoMod checks a go.mod file for forbidden `replace` directives.
func CheckGoMod(goModPath string, src []byte, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleArchBoundary) || !opts.Rules.ForbidReplace {
		return nil
	}

	var findings []report.Finding
	lines := strings.Split(string(src), "\n")
	inReplaceBlock := false

	for idx, raw := range lines {
		lineNum := idx + 1
		line := stripGoModComment(raw)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		if inReplaceBlock {
			if strings.HasPrefix(trimmed, ")") {
				inReplaceBlock = false
				continue
			}
			mod := extractReplaceLHS(trimmed)
			if mod != "" && !matchAnyPattern(mod, opts.Rules.AllowedReplaces) {
				findings = append(findings, makeFinding(
					"arch_gomod_replace",
					"go.mod",
					goModPath,
					lineNum,
					1,
					report.SeverityError,
					fmt.Sprintf("forbidden go.mod replace directive for %q", mod),
					"Remove local replace directive and pin an explicit pushed commit SHA or tagged release",
				))
			}
			continue
		}

		if strings.HasPrefix(trimmed, "replace") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "replace"))
			// Ensure "replace" is a standalone keyword, not e.g. "replacefoo".
			if len(trimmed) > len("replace") && trimmed[len("replace")] != ' ' && trimmed[len("replace")] != '\t' && trimmed[len("replace")] != '(' {
				continue
			}
			if strings.HasPrefix(rest, "(") {
				inReplaceBlock = true
				inner := strings.TrimSpace(strings.TrimPrefix(rest, "("))
				if strings.Contains(inner, ")") {
					inReplaceBlock = false
					inner = strings.TrimSpace(strings.SplitN(inner, ")", 2)[0])
				}
				if inner != "" {
					mod := extractReplaceLHS(inner)
					if mod != "" && !matchAnyPattern(mod, opts.Rules.AllowedReplaces) {
						findings = append(findings, makeFinding(
							"arch_gomod_replace",
							"go.mod",
							goModPath,
							lineNum,
							1,
							report.SeverityError,
							fmt.Sprintf("forbidden go.mod replace directive for %q", mod),
							"Remove local replace directive and pin an explicit pushed commit SHA or tagged release",
						))
					}
				}
				continue
			}
			mod := extractReplaceLHS(rest)
			if mod != "" && !matchAnyPattern(mod, opts.Rules.AllowedReplaces) {
				findings = append(findings, makeFinding(
					"arch_gomod_replace",
					"go.mod",
					goModPath,
					lineNum,
					1,
					report.SeverityError,
					fmt.Sprintf("forbidden go.mod replace directive for %q", mod),
					"Remove local replace directive and pin an explicit pushed commit SHA or tagged release",
				))
			}
		}
	}

	return findings
}

func parseModulePath(src []byte) string {
	for _, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimSpace(stripGoModComment(raw))
		if strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "module\t") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				mod := fields[1]
				if unq, err := strconv.Unquote(mod); err == nil {
					return unq
				}
				return mod
			}
		}
	}
	return ""
}

func stripGoModComment(line string) string {
	if i := strings.Index(line, "//"); i >= 0 {
		return line[:i]
	}
	return line
}

func extractReplaceLHS(spec string) string {
	parts := strings.SplitN(spec, "=>", 2)
	if len(parts) < 2 {
		return ""
	}
	fields := strings.Fields(parts[0])
	if len(fields) == 0 {
		return ""
	}
	mod := fields[0]
	if unq, err := strconv.Unquote(mod); err == nil {
		return unq
	}
	return mod
}

func (g *ImportGraph) toRelPath(imp string) string {
	if g.ModulePath == "" {
		return imp
	}
	if imp == g.ModulePath {
		return "."
	}
	prefix := g.ModulePath + "/"
	if strings.HasPrefix(imp, prefix) {
		return strings.TrimPrefix(imp, prefix)
	}
	return imp
}

func matchesAnyPkg(node *PackageNode, patterns []string) bool {
	return matchAnyPattern(node.RelPath, patterns) || (node.FullPath != "" && matchAnyPattern(node.FullPath, patterns))
}

func matchAnyImport(fullImp, relImp string, patterns []string) bool {
	return matchAnyPattern(fullImp, patterns) || (relImp != fullImp && matchAnyPattern(relImp, patterns))
}

func matchAnyPattern(target string, patterns []string) bool {
	for _, pat := range patterns {
		if matchPattern(pat, target) {
			return true
		}
	}
	return false
}

// matchPattern supports exact matches, Go-style "/..." suffixes, "**" recursive
// globs, and single-segment "*" wildcards.
func matchPattern(pattern, target string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == target {
		return true
	}
	// Support Go import-style suffix "foo/..." -> matches "foo" and "foo/anything".
	if strings.HasSuffix(pattern, "/...") {
		prefix := strings.TrimSuffix(pattern, "/...")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	// Support "**" suffix "foo/**" -> matches "foo" and "foo/anything".
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if pattern == "**" {
		return true
	}
	// General "**" matching across path segments.
	if strings.Contains(pattern, "**") {
		return matchDoubleStar(strings.Split(pattern, "/"), strings.Split(target, "/"))
	}
	ok, err := path.Match(pattern, target)
	return err == nil && ok
}

func matchDoubleStar(patSegs, tgtSegs []string) bool {
	if len(patSegs) == 0 {
		return len(tgtSegs) == 0
	}
	if patSegs[0] == "**" {
		// Match zero segments OR consume one target segment.
		if matchDoubleStar(patSegs[1:], tgtSegs) {
			return true
		}
		if len(tgtSegs) > 0 {
			return matchDoubleStar(patSegs, tgtSegs[1:])
		}
		return false
	}
	if len(tgtSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], tgtSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchDoubleStar(patSegs[1:], tgtSegs[1:])
}

// ParseRulesTOML parses an [arch] section (plus [[arch.forbidden]], [[arch.layers]],
// [[arch.isolation]]) from a syubil.toml byte slice with zero external dependencies.
func ParseRulesTOML(data []byte) (ArchRules, error) {
	var rules ArchRules
	section := ""
	var curForb *ForbiddenRule
	var curLayer *Layer
	var curIso *IsolationRule

	flush := func() {
		if curForb != nil {
			rules.Forbidden = append(rules.Forbidden, *curForb)
			curForb = nil
		}
		if curLayer != nil {
			rules.Layers = append(rules.Layers, *curLayer)
			curLayer = nil
		}
		if curIso != nil {
			rules.Isolation = append(rules.Isolation, *curIso)
			curIso = nil
		}
	}

	lines := strings.Split(string(data), "\n")
	for i, raw := range lines {
		lineNum := i + 1
		line := strings.TrimSpace(stripTOMLComment(raw))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			flush()
			section = strings.TrimSpace(line[2 : len(line)-2])
			switch section {
			case "arch.forbidden":
				curForb = &ForbiddenRule{}
			case "arch.layers":
				curLayer = &Layer{}
			case "arch.isolation":
				curIso = &IsolationRule{}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case "arch":
			switch key {
			case "check_cycles":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: invalid bool for check_cycles: %w", lineNum, err)
				}
				rules.CheckCycles = b
			case "forbid_replace":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: invalid bool for forbid_replace: %w", lineNum, err)
				}
				rules.ForbidReplace = b
			case "allowed_replaces":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				rules.AllowedReplaces = arr
			}
		case "arch.forbidden":
			if curForb == nil {
				continue
			}
			switch key {
			case "name":
				s, err := parseTOMLString(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curForb.Name = s
			case "reason":
				s, err := parseTOMLString(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curForb.Reason = s
			case "from":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curForb.From = arr
			case "import":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curForb.Import = arr
			case "exceptions":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curForb.Exceptions = arr
			}
		case "arch.layers":
			if curLayer == nil {
				continue
			}
			switch key {
			case "name":
				s, err := parseTOMLString(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curLayer.Name = s
			case "patterns":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curLayer.Patterns = arr
			case "allow_layers":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curLayer.AllowLayers = arr
			}
		case "arch.isolation":
			if curIso == nil {
				continue
			}
			switch key {
			case "name":
				s, err := parseTOMLString(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curIso.Name = s
			case "reason":
				s, err := parseTOMLString(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curIso.Reason = s
			case "restricted_imports":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curIso.RestrictedImports = arr
			case "allowed_importers":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return rules, fmt.Errorf("archcheck toml line %d: %w", lineNum, err)
				}
				curIso.AllowedImporters = arr
			}
		}
	}
	flush()
	return rules, nil
}

func stripTOMLComment(s string) string {
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if c == '#' && !inQuotes {
			return s[:i]
		}
	}
	return s
}

func parseTOMLString(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], nil
	}
	return strconv.Unquote(s)
}

func parseTOMLStringArray(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected array [...], got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			cur.WriteByte(c)
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuotes {
			elem := strings.TrimSpace(cur.String())
			if elem != "" {
				v, err := parseTOMLString(elem)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if elem := strings.TrimSpace(cur.String()); elem != "" {
		v, err := parseTOMLString(elem)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
