// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ApplyEnv overlays supported SYUBIL_* environment variables onto c.
// Supported variables:
//   - SYUBIL_PROFILE (re-applies profile defaults before remaining env overrides)
//   - SYUBIL_WORKERS
//   - SYUBIL_NO_CACHE
//   - SYUBIL_FAIL_ON
//   - SYUBIL_TYPED
//   - SYUBIL_TIMEOUT_MS
//   - SYUBIL_CACHE_DIR
//   - SYUBIL_INCLUDE_TESTS
//   - SYUBIL_BASELINE
func ApplyEnv(c *Config) error {
	return ApplyEnvLookup(c, os.LookupEnv)
}

// ApplyEnvLookup overlays SYUBIL_* environment variables using a custom lookup
// function (useful for deterministic unit tests).
func ApplyEnvLookup(c *Config, lookup func(string) (string, bool)) error {
	if c == nil || lookup == nil {
		return nil
	}
	if v, ok := lookup("SYUBIL_PROFILE"); ok && strings.TrimSpace(v) != "" {
		prof, err := ForProfile(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("SYUBIL_PROFILE: %w", err)
		}
		*c = *prof
	}
	if v, ok := lookup("SYUBIL_WORKERS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("SYUBIL_WORKERS: %w", err)
		}
		c.MaxWorkers = n
		c.Perf.MaxWorkers = n
	}
	if v, ok := lookup("SYUBIL_NO_CACHE"); ok && strings.TrimSpace(v) != "" {
		b, err := parseFlexibleBool(v)
		if err != nil {
			return fmt.Errorf("SYUBIL_NO_CACHE: %w", err)
		}
		c.NoCache = b
	}
	if v, ok := lookup("SYUBIL_FAIL_ON"); ok && strings.TrimSpace(v) != "" {
		c.FailOn = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookup("SYUBIL_TYPED"); ok && strings.TrimSpace(v) != "" {
		b, err := parseFlexibleBool(v)
		if err != nil {
			return fmt.Errorf("SYUBIL_TYPED: %w", err)
		}
		c.Prover.TypedMode = b
	}
	if v, ok := lookup("SYUBIL_TIMEOUT_MS"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("SYUBIL_TIMEOUT_MS: %w", err)
		}
		c.TimeoutMS = n
	}
	if v, ok := lookup("SYUBIL_CACHE_DIR"); ok && strings.TrimSpace(v) != "" {
		c.CacheDir = strings.TrimSpace(v)
	}
	if v, ok := lookup("SYUBIL_INCLUDE_TESTS"); ok && strings.TrimSpace(v) != "" {
		b, err := parseFlexibleBool(v)
		if err != nil {
			return fmt.Errorf("SYUBIL_INCLUDE_TESTS: %w", err)
		}
		c.IncludeTests = b
	}
	if v, ok := lookup("SYUBIL_BASELINE"); ok && strings.TrimSpace(v) != "" {
		c.Baseline = strings.TrimSpace(v)
	}
	return c.Validate()
}

// ApplySets applies a sequence of `--set key=value` overrides onto c.
func ApplySets(c *Config, exprs []string) error {
	for _, expr := range exprs {
		if err := ApplySet(c, expr); err != nil {
			return err
		}
	}
	return c.Validate()
}

// ApplySet parses and applies a single `--set key=value` override onto c.
// Examples:
//   - fail_on=warning
//   - max_workers=8
//   - deviance.min_samples=5
//   - deviance.min_confidence=0.90
//   - prover.typed_mode=true
//   - rules.SYUBIL036.severity=error
//   - rules.SYUBIL036.enabled=false
//   - rules.SYUBIL036.params.threshold=5
func ApplySet(c *Config, expr string) error {
	if c == nil {
		return fmt.Errorf("nil config")
	}
	eq := strings.IndexByte(expr, '=')
	if eq <= 0 {
		return fmt.Errorf("invalid --set expression %q (expected key=value)", expr)
	}
	rawKey := strings.TrimSpace(expr[:eq])
	rawVal := strings.TrimSpace(expr[eq+1:])
	if rawKey == "" {
		return fmt.Errorf("invalid --set expression %q: empty key", expr)
	}

	// Handle rules.<ID>.<field> or rules.<ID>.params.<param>
	if strings.HasPrefix(rawKey, "rules.") {
		parts := strings.Split(rawKey, ".")
		if len(parts) < 3 {
			return fmt.Errorf("--set %q: expected rules.<RULE_ID>.<field>", rawKey)
		}
		ruleID := strings.ToUpper(parts[1])
		if c.Rules == nil {
			c.Rules = make(map[string]RuleConfig)
		}
		rc := c.Rules[ruleID]
		if parts[2] == "params" && len(parts) == 4 {
			if rc.Params == nil {
				rc.Params = make(map[string]any)
			}
			rc.Params[parts[3]] = parseSetAny(rawVal)
			c.Rules[ruleID] = rc
			return nil
		}
		if len(parts) != 3 {
			return fmt.Errorf("--set %q: unsupported rule key path", rawKey)
		}
		field := parts[2]
		val := formatSetValueForField(field, rawVal)
		if err := applyRuleField(&rc, field, val, 0); err != nil {
			return fmt.Errorf("--set %s: %w", rawKey, err)
		}
		c.Rules[ruleID] = rc
		return nil
	}

	// Top-level key (no dot).
	if !strings.Contains(rawKey, ".") {
		if rawKey == "profile" {
			prof, err := ForProfile(strings.Trim(rawVal, `"'`))
			if err != nil {
				return fmt.Errorf("--set profile: %w", err)
			}
			*c = *prof
			return nil
		}
		val := formatSetValueForField(rawKey, rawVal)
		if err := applyRootKey(c, rawKey, val, 0); err != nil {
			return fmt.Errorf("--set %s: %w", rawKey, err)
		}
		return nil
	}

	// Section.key (e.g. deviance.min_samples, prover.typed_mode, report.format).
	dot := strings.IndexByte(rawKey, '.')
	if dot <= 0 || dot >= len(rawKey)-1 {
		return fmt.Errorf("--set %s: unknown key %q (expected key or section.key)", rawKey, rawKey)
	}
	section := rawKey[:dot]
	key := rawKey[dot+1:]
	val := formatSetValueForField(key, rawVal)

	if section == "test" {
		return applyTestKey(&c.Test, key, val, 0)
	}
	v07 := &v07ParseState{}
	if handled, err := applyV07SectionKey(c, section, v07, key, val, 0); handled {
		return err
	}
	v2 := &v2ParseState{}
	if handled, err := applyV2SectionKey(c, section, v2, key, val, 0); handled {
		return err
	}
	hint := suggestClosest(section, knownSections, 3)
	if hint != "" {
		return fmt.Errorf("--set %s: unknown section %q (did you mean %q?)", rawKey, section, hint)
	}
	return fmt.Errorf("--set %s: unknown section %q", rawKey, section)
}

func parseFlexibleBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", s)
	}
}

func parseSetAny(raw string) any {
	raw = strings.TrimSpace(raw)
	if b, err := parseTOMLBool(raw); err == nil {
		return b
	}
	if n, err := strconv.Atoi(raw); err == nil {
		return n
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil {
		return f
	}
	if s, err := parseTOMLString(raw); err == nil {
		return s
	}
	return raw
}

// formatSetValueForField converts bare CLI values (e.g. `warning` or `a,b`)
// into TOML-formatted literals expected by apply*Key helpers.
func formatSetValueForField(key, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return `""`
	}
	// Already quoted, bracketed, or boolean/number.
	if (strings.HasPrefix(raw, `"`) && strings.HasSuffix(raw, `"`)) ||
		(strings.HasPrefix(raw, `'`) && strings.HasSuffix(raw, `'`)) ||
		(strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]")) ||
		(strings.HasPrefix(raw, "{") && strings.HasSuffix(raw, "}")) {
		return raw
	}
	if raw == "true" || raw == "false" {
		return raw
	}
	if _, err := strconv.Atoi(raw); err == nil {
		return raw
	}
	if _, err := strconv.ParseFloat(raw, 64); err == nil {
		return raw
	}
	// Array-typed keys accept comma-separated bare strings: --set exclude=vendor/**,tmp/**
	switch key {
	case "exclude", "exclude_paths", "ignore_funcs", "ignore_symbols", "tags",
		"sources", "sinks", "sanitizers", "operators", "stages", "extensions",
		"protected_branches", "protected_path_patterns", "allowlist_paths", "disabled_rules",
		"allowed_replaces", "forbid_rules", "members":
		parts := strings.Split(raw, ",")
		quoted := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				quoted = append(quoted, strconv.Quote(p))
			}
		}
		return "[" + strings.Join(quoted, ", ") + "]"
	}
	return strconv.Quote(raw)
}
