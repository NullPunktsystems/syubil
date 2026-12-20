// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var knownTopLevelKeys = []string{
	"extends", "profile", "fail_on", "cache_dir", "baseline", "baseline_ratchet",
	"no_cache", "include_tests", "max_workers", "timeout_ms", "exclude",
}

var knownSections = []string{
	"check", "test", "rules", "git", "lineguard", "lineguard.overrides",
	"secrets", "arch", "baseline", "binary_audit",
	"autotest", "perf", "prover", "deviance", "typestate", "taint",
	"diff", "fuzz", "mutate", "report", "verify",
	"suppress", "workspace", "lsp",
}

var knownArrayTables = []string{
	"override", "overrides", "lineguard.override", "secrets.rule",
	"binary", "gate.external", "typestate.pair", "taint.rule",
}

// ParseTOML parses a syubil.toml document into a validated Config.
// It supports top-level keys, extends (preset:*), [rules], [rules.<ID>],
// [rules.<ID>.params], inline tables, multi-line arrays, [[override]], and all v2 sections.
func ParseTOML(data []byte) (*Config, error) {
	return ParseTOMLWithBaseDir(data, "")
}

// ParseTOMLWithBaseDir parses a syubil.toml document and resolves relative
// file paths in `extends` against baseDir.
func ParseTOMLWithBaseDir(data []byte, baseDir string) (*Config, error) {
	return parseTOMLInternal(data, baseDir, "<inline>", nil, 0)
}

func parseTOMLInternal(data []byte, baseDir, sourceLabel string, visited map[string]bool, depth int) (*Config, error) {
	if depth > MaxExtendsDepth {
		return nil, fmt.Errorf("extends depth exceeds limit (%d) at %q", MaxExtendsDepth, sourceLabel)
	}
	lines := strings.Split(string(data), "\n")

	// Pre-scan for top-level or [check] `profile` and `extends`.
	profile := ""
	var extends []string
	preSec := ""
	for i := 0; i < len(lines); i++ {
		line := stripTOMLComment(lines[i])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			preSec = strings.TrimSpace(line[2 : len(line)-2])
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			preSec = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if preSec == "" || preSec == "check" {
			k, v, ok := splitKV(line)
			if !ok {
				continue
			}
			if k == "profile" {
				if s, err := parseTOMLString(v); err == nil {
					profile = s
				}
			} else if k == "extends" {
				fullV, nextIdx, err := collectBalanced(lines, i, v, '[', ']')
				if err != nil {
					return nil, fmt.Errorf("line %d: extends: %w", i+1, err)
				}
				i = nextIdx
				if arr, err := parseTOMLStringArray(fullV); err == nil {
					extends = arr
				} else if s, err := parseTOMLString(fullV); err == nil {
					extends = []string{s}
				} else {
					return nil, fmt.Errorf("line %d: extends: expected string or string array", i+1)
				}
			}
		}
	}

	var cfg *Config
	var err error
	if len(extends) > 0 {
		nextVisited := make(map[string]bool, len(visited)+1)
		for k, v := range visited {
			nextVisited[k] = v
		}
		if sourceLabel != "<inline>" {
			nextVisited[sourceLabel] = true
		}
		cfg = DefaultConfig()
		for _, ref := range extends {
			ref = strings.TrimSpace(ref)
			if ref == "" {
				return nil, fmt.Errorf("extends contains empty entry")
			}
			if strings.HasPrefix(ref, "preset:") {
				pName := strings.TrimPrefix(ref, "preset:")
				parent, err := ForProfile(pName)
				if err != nil {
					return nil, fmt.Errorf("extends %q: %w", ref, err)
				}
				cfg = parent
				continue
			}
			if baseDir == "" {
				return nil, fmt.Errorf("cannot resolve relative extends %q without a base directory", ref)
			}
			target := ref
			if !filepath.IsAbs(target) {
				target = filepath.Join(baseDir, filepath.FromSlash(ref))
			}
			absTarget, err := filepath.Abs(target)
			if err != nil {
				return nil, fmt.Errorf("resolve extends %q: %w", ref, err)
			}
			if nextVisited[absTarget] {
				return nil, fmt.Errorf("extends cycle detected involving %q", absTarget)
			}
			parentData, err := os.ReadFile(absTarget)
			if err != nil {
				return nil, fmt.Errorf("read extends %q: %w", ref, err)
			}
			parentCfg, err := parseTOMLInternal(parentData, filepath.Dir(absTarget), absTarget, nextVisited, depth+1)
			if err != nil {
				return nil, fmt.Errorf("parse extends %q: %w", ref, err)
			}
			cfg = parentCfg
		}
		if profile != "" {
			// Explicit profile in child overrides base profile defaults.
			profCfg, err := ForProfile(profile)
			if err != nil {
				return nil, err
			}
			cfg = profCfg
		}
		cfg.Extends = append([]string(nil), extends...)
	} else {
		if profile == "" {
			profile = "balanced"
		}
		cfg, err = ForProfile(profile)
		if err != nil {
			return nil, err
		}
	}

	section := ""
	curOverride := -1
	v07 := &v07ParseState{}
	v2 := &v2ParseState{}

	for i := 0; i < len(lines); i++ {
		lineNum := i + 1
		line := stripTOMLComment(lines[i])
		if line == "" {
			continue
		}

		// Handle [[...]] array-of-tables headers.
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			name := strings.TrimSpace(line[2 : len(line)-2])
			switch name {
			case "override", "overrides":
				cfg.Overrides = append(cfg.Overrides, Override{Rules: make(map[string]RuleConfig)})
				curOverride = len(cfg.Overrides) - 1
				section = "override"
			default:
				if nextSec, ok := v07.beginArrayTable(cfg, name); ok {
					section = nextSec
				} else if nextSec, ok := v2.beginArrayTable(cfg, name); ok {
					section = nextSec
				} else {
					hint := suggestClosest(name, knownArrayTables, 3)
					if hint != "" {
						return nil, fmt.Errorf("line %d: unknown array table [[%s]] (did you mean [[%s]]?)", lineNum, name, hint)
					}
					return nil, fmt.Errorf("line %d: unknown array table [[%s]]", lineNum, name)
				}
			}
			continue
		}

		// Handle [section] header.
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}

		key, val, ok := splitKV(line)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", lineNum, line)
		}

		// Collect multi-line array or inline table if unclosed.
		if strings.HasPrefix(val, "[") && !isBalanced(val, '[', ']') {
			val, i, err = collectBalanced(lines, i, val, '[', ']')
			if err != nil {
				return nil, fmt.Errorf("line %d: unterminated array for key %q", lineNum, key)
			}
		} else if strings.HasPrefix(val, "{") && !isBalanced(val, '{', '}') {
			val, i, err = collectBalanced(lines, i, val, '{', '}')
			if err != nil {
				return nil, fmt.Errorf("line %d: unterminated inline table for key %q", lineNum, key)
			}
		}

		if err := applyTOMLKey(cfg, section, curOverride, v07, v2, key, val, lineNum); err != nil {
			return nil, err
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func collectBalanced(lines []string, startIdx int, initial string, openCh, closeCh byte) (string, int, error) {
	if isBalanced(initial, openCh, closeCh) {
		return initial, startIdx, nil
	}
	var buf strings.Builder
	buf.WriteString(initial)
	i := startIdx
	for i+1 < len(lines) && !isBalanced(buf.String(), openCh, closeCh) {
		i++
		next := stripTOMLComment(lines[i])
		if next != "" {
			buf.WriteByte(' ')
			buf.WriteString(next)
		}
	}
	val := buf.String()
	if !isBalanced(val, openCh, closeCh) {
		return "", i, fmt.Errorf("unterminated %c...%c", openCh, closeCh)
	}
	return val, i, nil
}

func applyTOMLKey(cfg *Config, section string, curOverride int, v07 *v07ParseState, v2 *v2ParseState, key, val string, lineNum int) error {
	switch {
	case section == "" || section == "check":
		return applyRootKey(cfg, key, val, lineNum)
	case section == "test":
		return applyTestKey(&cfg.Test, key, val, lineNum)
	case section == "rules":
		rc, err := parseRuleValue(val, lineNum)
		if err != nil {
			return err
		}
		id := strings.ToUpper(key)
		cfg.Rules[id] = mergeRuleConfig(cfg.Rules[id], rc)
		return nil
	case strings.HasPrefix(section, "rules."):
		rest := strings.TrimPrefix(section, "rules.")
		if strings.HasSuffix(rest, ".params") {
			ruleID := strings.ToUpper(strings.TrimSuffix(rest, ".params"))
			rc := cfg.Rules[ruleID]
			if rc.Params == nil {
				rc.Params = make(map[string]any)
			}
			parsed, err := parseTOMLAny(val)
			if err != nil {
				return fmt.Errorf("line %d: rules.%s.params.%s: %w", lineNum, ruleID, key, err)
			}
			rc.Params[key] = parsed
			cfg.Rules[ruleID] = rc
			return nil
		}
		ruleID := strings.ToUpper(rest)
		rc := cfg.Rules[ruleID]
		if err := applyRuleField(&rc, key, val, lineNum); err != nil {
			return err
		}
		cfg.Rules[ruleID] = rc
		return nil
	case section == "override":
		if curOverride < 0 || curOverride >= len(cfg.Overrides) {
			return fmt.Errorf("line %d: override key outside [[override]]", lineNum)
		}
		ov := &cfg.Overrides[curOverride]
		switch key {
		case "paths":
			arr, err := parseTOMLStringArray(val)
			if err != nil {
				return fmt.Errorf("line %d: paths: %w", lineNum, err)
			}
			ov.Paths = arr
			return nil
		case "exclude":
			b, err := parseTOMLBool(val)
			if err != nil {
				return fmt.Errorf("line %d: exclude: %w", lineNum, err)
			}
			ov.Exclude = b
			return nil
		default:
			rc, err := parseRuleValue(val, lineNum)
			if err != nil {
				return err
			}
			id := strings.ToUpper(key)
			ov.Rules[id] = mergeRuleConfig(ov.Rules[id], rc)
			return nil
		}
	default:
		if handled, err := applyV07SectionKey(cfg, section, v07, key, val, lineNum); handled {
			return err
		}
		if handled, err := applyV2SectionKey(cfg, section, v2, key, val, lineNum); handled {
			return err
		}
		hint := suggestClosest(section, knownSections, 3)
		if hint != "" {
			return fmt.Errorf("line %d: unknown section [%s] (did you mean [%s]?)", lineNum, section, hint)
		}
		return fmt.Errorf("line %d: unknown section [%s]", lineNum, section)
	}
}

func applyRootKey(cfg *Config, key, val string, lineNum int) error {
	switch key {
	case "extends":
		if arr, err := parseTOMLStringArray(val); err == nil {
			cfg.Extends = arr
		} else if s, err := parseTOMLString(val); err == nil {
			cfg.Extends = []string{s}
		} else {
			return fmt.Errorf("line %d: extends: expected string or string array", lineNum)
		}
	case "profile":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: profile: %w", lineNum, err)
		}
		cfg.Profile = strings.ToLower(s)
	case "fail_on":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: fail_on: %w", lineNum, err)
		}
		cfg.FailOn = strings.ToLower(s)
	case "cache_dir":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: cache_dir: %w", lineNum, err)
		}
		cfg.CacheDir = s
	case "baseline":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: baseline: %w", lineNum, err)
		}
		cfg.Baseline = s
	case "baseline_ratchet":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: baseline_ratchet: %w", lineNum, err)
		}
		cfg.BaselineRatchet = b
	case "no_cache":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: no_cache: %w", lineNum, err)
		}
		cfg.NoCache = b
	case "include_tests":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: include_tests: %w", lineNum, err)
		}
		cfg.IncludeTests = b
	case "max_workers":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: max_workers: %w", lineNum, err)
		}
		cfg.MaxWorkers = n
	case "timeout_ms":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: timeout_ms: %w", lineNum, err)
		}
		cfg.TimeoutMS = n
	case "exclude":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: exclude: %w", lineNum, err)
		}
		cfg.Exclude = arr
	default:
		hint := suggestClosest(key, knownTopLevelKeys, 3)
		if hint != "" {
			return fmt.Errorf("line %d: unknown top-level key %q (did you mean %q?)", lineNum, key, hint)
		}
		return fmt.Errorf("line %d: unknown top-level key %q", lineNum, key)
	}
	return nil
}

func applyTestKey(tc *TestConfig, key, val string, lineNum int) error {
	switch key {
	case "race":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: test.race: %w", lineNum, err)
		}
		tc.Race = b
	case "repeat":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: test.repeat: %w", lineNum, err)
		}
		tc.Repeat = n
	case "proptest":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: test.proptest: %w", lineNum, err)
		}
		tc.Proptest = b
	case "fail_fast_static":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: test.fail_fast_static: %w", lineNum, err)
		}
		tc.FailFastStatic = b
	default:
		return unknownKeyErr(lineNum, "test", key, []string{"race", "repeat", "proptest", "fail_fast_static"})
	}
	return nil
}

func parseRuleValue(val string, lineNum int) (RuleConfig, error) {
	val = strings.TrimSpace(val)
	if b, err := parseTOMLBool(val); err == nil {
		return RuleConfig{Enabled: boolPtr(b)}, nil
	}
	if s, err := parseTOMLString(val); err == nil {
		if strings.EqualFold(s, "off") {
			return RuleConfig{Enabled: boolPtr(false), Severity: "off"}, nil
		}
		return RuleConfig{Enabled: boolPtr(true), Severity: strings.ToLower(s)}, nil
	}
	if !strings.HasPrefix(val, "{") || !strings.HasSuffix(val, "}") {
		return RuleConfig{}, fmt.Errorf("line %d: expected inline table, bool, or severity string, got %q", lineNum, val)
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	var rc RuleConfig
	if inner == "" {
		return rc, nil
	}
	for _, part := range splitTopLevel(inner, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := splitKV(part)
		if !ok {
			return RuleConfig{}, fmt.Errorf("line %d: invalid inline table entry %q", lineNum, part)
		}
		if err := applyRuleField(&rc, k, v, lineNum); err != nil {
			return RuleConfig{}, err
		}
	}
	return rc, nil
}

func applyRuleField(rc *RuleConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: enabled: %w", lineNum, err)
		}
		rc.Enabled = boolPtr(b)
	case "severity":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: severity: %w", lineNum, err)
		}
		rc.Severity = strings.ToLower(s)
	case "exclude_paths":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: exclude_paths: %w", lineNum, err)
		}
		rc.ExcludePaths = arr
	case "ignore_funcs":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: ignore_funcs: %w", lineNum, err)
		}
		rc.IgnoreFuncs = arr
	case "max_findings":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: max_findings: %w", lineNum, err)
		}
		rc.MaxFindings = n
	case "tags":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: tags: %w", lineNum, err)
		}
		rc.Tags = arr
	case "params":
		m, err := parseTOMLInlineTable(val)
		if err != nil {
			return fmt.Errorf("line %d: params: %w", lineNum, err)
		}
		if rc.Params == nil {
			rc.Params = make(map[string]any, len(m))
		}
		for k, v := range m {
			rc.Params[k] = v
		}
	default:
		hint := suggestClosest(key, []string{"enabled", "severity", "params", "exclude_paths", "ignore_funcs", "max_findings", "tags"}, 3)
		if hint != "" {
			return fmt.Errorf("line %d: unknown rule field %q (did you mean %q?)", lineNum, key, hint)
		}
		return fmt.Errorf("line %d: unknown rule field %q", lineNum, key)
	}
	return nil
}

func mergeRuleConfig(base, over RuleConfig) RuleConfig {
	out := base
	if over.Enabled != nil {
		out.Enabled = over.Enabled
	}
	if over.Severity != "" {
		out.Severity = over.Severity
	}
	if len(over.ExcludePaths) > 0 {
		out.ExcludePaths = append([]string(nil), over.ExcludePaths...)
	}
	if len(over.IgnoreFuncs) > 0 {
		out.IgnoreFuncs = append([]string(nil), over.IgnoreFuncs...)
	}
	if over.MaxFindings > 0 {
		out.MaxFindings = over.MaxFindings
	}
	if len(over.Tags) > 0 {
		out.Tags = append([]string(nil), over.Tags...)
	}
	if len(over.Params) > 0 {
		merged := make(map[string]any, len(base.Params)+len(over.Params))
		for k, v := range base.Params {
			merged[k] = v
		}
		for k, v := range over.Params {
			merged[k] = v
		}
		out.Params = merged
	}
	return out
}

func parseTOMLInlineTable(val string) (map[string]any, error) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "{") || !strings.HasSuffix(val, "}") {
		return nil, fmt.Errorf("expected inline table {...}, got %q", val)
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	out := make(map[string]any)
	if inner == "" {
		return out, nil
	}
	for _, part := range splitTopLevel(inner, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := splitKV(part)
		if !ok {
			return nil, fmt.Errorf("invalid inline table entry %q", part)
		}
		parsed, err := parseTOMLAny(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		out[k] = parsed
	}
	return out, nil
}

func parseTOMLAny(val string) (any, error) {
	val = strings.TrimSpace(val)
	if b, err := parseTOMLBool(val); err == nil {
		return b, nil
	}
	if s, err := parseTOMLString(val); err == nil {
		return s, nil
	}
	if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
		if arr, err := parseTOMLStringArray(val); err == nil {
			return arr, nil
		}
		inner := strings.TrimSpace(val[1 : len(val)-1])
		if inner == "" {
			return []any{}, nil
		}
		var items []any
		for _, item := range splitTopLevel(inner, ',') {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			v, err := parseTOMLAny(item)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
		}
		return items, nil
	}
	if strings.HasPrefix(val, "{") && strings.HasSuffix(val, "}") {
		return parseTOMLInlineTable(val)
	}
	if n, err := strconv.Atoi(val); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(val, 64); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("unsupported TOML value %q", val)
}

func stripTOMLComment(line string) string {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func splitKV(line string) (string, string, bool) {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '=' {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(line[i+1:])
			k = strings.Trim(k, `"'`)
			return k, v, k != ""
		}
	}
	return "", "", false
}

func parseTOMLString(val string) (string, error) {
	val = strings.TrimSpace(val)
	if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
		return strconv.Unquote(val)
	}
	if len(val) >= 2 && val[0] == '\'' && val[len(val)-1] == '\'' {
		return val[1 : len(val)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", val)
}

func parseTOMLBool(val string) (bool, error) {
	switch strings.TrimSpace(val) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("expected true or false, got %q", val)
	}
}

func parseTOMLStringArray(val string) ([]string, error) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, fmt.Errorf("expected string array [...], got %q", val)
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	for _, item := range splitTopLevel(inner, ',') {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		s, err := parseTOMLString(item)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func isBalanced(s string, openCh, closeCh byte) bool {
	depth := 0
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
		} else if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
		}
	}
	return depth == 0
}

func splitTopLevel(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuote := byte(0)
	escaped := false
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' {
				escaped = true
			} else if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		default:
			if c == sep && depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}
