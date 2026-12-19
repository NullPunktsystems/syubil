// SPDX-License-Identifier: Apache-2.0

package secretscan

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// ParseTOML parses [secrets] and [[secrets.rule]] sections from a syubil.toml
// document with zero external dependencies. Unrelated sections are ignored.
func ParseTOML(data []byte) (Config, error) {
	cfg := DefaultConfig()
	section := ""
	var curRule *CustomRule

	flushRule := func() {
		if curRule != nil {
			cfg.CustomRules = append(cfg.CustomRules, *curRule)
			curRule = nil
		}
	}

	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		lineNum := i + 1
		line := strings.TrimSpace(stripTOMLComment(lines[i]))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			flushRule()
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "secrets.rule" || section == "secrets.rules" {
				curRule = &CustomRule{}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushRule()
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "secrets" && section != "secrets.rule" && section != "secrets.rules" {
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		if strings.HasPrefix(val, "[") && !isBalancedBrackets(val) {
			var buf strings.Builder
			buf.WriteString(val)
			for i+1 < len(lines) && !isBalancedBrackets(buf.String()) {
				i++
				next := strings.TrimSpace(stripTOMLComment(lines[i]))
				if next != "" {
					buf.WriteByte(' ')
					buf.WriteString(next)
				}
			}
			val = buf.String()
			if !isBalancedBrackets(val) {
				return cfg, fmt.Errorf("secretscan toml line %d: unterminated array for key %q", lineNum, key)
			}
		}

		switch section {
		case "secrets":
			switch key {
			case "disable_builtins":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: invalid bool for disable_builtins: %w", lineNum, err)
				}
				cfg.DisableBuiltins = b
			case "disabled_rules":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				cfg.DisabledRuleIDs = arr
			case "allowlist_paths":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				cfg.AllowlistPaths = arr
			case "max_file_size_bytes":
				n, err := strconv.ParseInt(val, 10, 64)
				if err != nil || n < 0 {
					return cfg, fmt.Errorf("secretscan toml line %d: invalid max_file_size_bytes %q", lineNum, val)
				}
				cfg.MaxFileSizeBytes = n
			}
		case "secrets.rule", "secrets.rules":
			if curRule == nil {
				continue
			}
			switch key {
			case "id":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				curRule.ID = s
			case "description":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				curRule.Description = s
			case "pattern":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				curRule.Pattern = s
			case "severity":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("secretscan toml line %d: %w", lineNum, err)
				}
				curRule.Severity = report.Severity(strings.ToLower(strings.TrimSpace(s)))
			}
		}
	}
	flushRule()
	return cfg, nil
}

func stripTOMLComment(s string) string {
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			continue
		}
		if c == '#' && !inQuotes {
			return s[:i]
		}
	}
	return s
}

func isBalancedBrackets(s string) bool {
	depth := 0
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			continue
		}
		if !inQuotes {
			if c == '[' {
				depth++
			} else if c == ']' {
				depth--
			}
		}
	}
	return depth == 0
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
