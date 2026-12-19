package config

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseTOML parses a syubil.toml document into a validated Config.
// It supports top-level keys, [rules], [rules.<ID>], inline tables,
// multi-line string arrays, and [[override]] sections with zero external deps.
func ParseTOML(data []byte) (*Config, error) {
	lines := strings.Split(string(data), "\n")

	// Pre-scan for top-level or [check] profile so profile defaults are applied before overrides.
	profile := "balanced"
	preSec := ""
	for _, raw := range lines {
		line := stripTOMLComment(raw)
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
			if k, v, ok := splitKV(line); ok && k == "profile" {
				if s, err := parseTOMLString(v); err == nil {
					profile = s
				}
			}
		}
	}

	cfg, err := ForProfile(profile)
	if err != nil {
		return nil, err
	}

	section := ""
	curOverride := -1
	v07 := &v07ParseState{}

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
				} else {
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

		// Collect multi-line array if '[' is unclosed.
		if strings.HasPrefix(val, "[") && !isBalancedBrackets(val) {
			var buf strings.Builder
			buf.WriteString(val)
			for i+1 < len(lines) && !isBalancedBrackets(buf.String()) {
				i++
				next := stripTOMLComment(lines[i])
				if next != "" {
					buf.WriteByte(' ')
					buf.WriteString(next)
				}
			}
			val = buf.String()
			if !isBalancedBrackets(val) {
				return nil, fmt.Errorf("line %d: unterminated array for key %q", lineNum, key)
			}
		}

		if err := applyTOMLKey(cfg, section, curOverride, v07, key, val, lineNum); err != nil {
			return nil, err
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyTOMLKey(cfg *Config, section string, curOverride int, v07 *v07ParseState, key, val string, lineNum int) error {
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
		cfg.Rules[strings.ToUpper(key)] = mergeRuleConfig(cfg.Rules[strings.ToUpper(key)], rc)
		return nil
	case strings.HasPrefix(section, "rules."):
		ruleID := strings.ToUpper(strings.TrimPrefix(section, "rules."))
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
			ov.Rules[strings.ToUpper(key)] = mergeRuleConfig(ov.Rules[strings.ToUpper(key)], rc)
			return nil
		}
	default:
		if handled, err := applyV07SectionKey(cfg, section, v07, key, val, lineNum); handled {
			return err
		}
		return fmt.Errorf("line %d: unknown section [%s]", lineNum, section)
	}
}

func applyRootKey(cfg *Config, key, val string, lineNum int) error {
	switch key {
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
		return fmt.Errorf("line %d: unknown [test] key %q", lineNum, key)
	}
	return nil
}

func parseRuleValue(val string, lineNum int) (RuleConfig, error) {
	val = strings.TrimSpace(val)
	// Support shorthand: SYUBIL008 = false or SYUBIL008 = "warning"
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
	default:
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
	return out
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

func isBalancedBrackets(s string) bool {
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
		} else if c == '[' {
			depth++
		} else if c == ']' {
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
