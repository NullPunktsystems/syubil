// SPDX-License-Identifier: Apache-2.0

package elfcheck

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseTOML parses [[binary]] and optional [binary_audit] sections from a
// syubil.toml document with zero external dependencies. Unrelated sections are ignored.
func ParseTOML(data []byte) (Config, error) {
	cfg := Config{
		TimeoutSec: DefaultTimeoutSec,
	}
	section := ""
	var curTarget *Target

	flushTarget := func() {
		if curTarget != nil {
			cfg.Targets = append(cfg.Targets, *curTarget)
			curTarget = nil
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
			flushTarget()
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "binary" {
				curTarget = &Target{}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushTarget()
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "binary" && section != "binary_audit" {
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
				return cfg, fmt.Errorf("elfcheck toml line %d: unterminated array for key %q", lineNum, key)
			}
		}

		switch section {
		case "binary_audit":
			if key == "timeout_sec" {
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return cfg, fmt.Errorf("elfcheck toml line %d: invalid timeout_sec %q", lineNum, val)
				}
				cfg.TimeoutSec = n
			}
		case "binary":
			if curTarget == nil {
				continue
			}
			switch key {
			case "name":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.Name = s
			case "pkg":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.Pkg = s
			case "trimpath":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: invalid bool for trimpath: %w", lineNum, err)
				}
				curTarget.Trimpath = b
			case "cgo_enabled":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: invalid bool for cgo_enabled: %w", lineNum, err)
				}
				curTarget.CGOEnabled = &b
			case "ldflags":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.LDFlags = s
			case "tags":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.Tags = arr
			case "required_strings":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.RequiredStrings = arr
			case "forbidden_strings":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.ForbiddenStrings = arr
			case "forbidden_regexes":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: %w", lineNum, err)
				}
				curTarget.ForbiddenRegexes = arr
			case "check_home_path":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return cfg, fmt.Errorf("elfcheck toml line %d: invalid bool for check_home_path: %w", lineNum, err)
				}
				curTarget.CheckHomePath = b
			}
		}
	}
	flushTarget()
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
