// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SuppressConfig configures inline `//syubil:ignore` and `//syubil:ignore-file` governance.
type SuppressConfig struct {
	RequireReason bool     `json:"require_reason"`
	ForbidRules   []string `json:"forbid_rules,omitempty"`
	MaxPerFile    int      `json:"max_per_file"`
	ReportUnused  bool     `json:"report_unused"`
}

// DefaultSuppressConfig returns sensible defaults for [suppress].
func DefaultSuppressConfig() SuppressConfig {
	return SuppressConfig{
		RequireReason: false,
		MaxPerFile:    0,
		ReportUnused:  false,
	}
}

// SuppressionDirective represents a parsed `//syubil:ignore` or `//syubil:ignore-file` comment.
type SuppressionDirective struct {
	FileLevel bool     `json:"file_level"`
	Line      int      `json:"line"`
	Rules     []string `json:"rules"` // uppercase rule IDs or "*" for all
	Reason    string   `json:"reason,omitempty"`
}

// MatchesRule reports whether d suppresses ruleID.
func (d SuppressionDirective) MatchesRule(ruleID string) bool {
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	for _, r := range d.Rules {
		if r == "*" || r == "ALL" || r == id {
			return true
		}
	}
	return false
}

// ParseSuppressions extracts all `//syubil:ignore` and `//syubil:ignore-file`
// directives from Go source bytes.
//
// Supported forms:
//   - //syubil:ignore SYUBIL001 reason="guarded by caller"
//   - //syubil:ignore SYUBIL001,SYUBIL005 reason="verified safe"
//   - //syubil:ignore SYUBIL001 -- guarded by caller
//   - //syubil:ignore-file SYUBIL036 reason="generated glue"
func ParseSuppressions(src []byte) []SuppressionDirective {
	lines := strings.Split(string(src), "\n")
	var out []SuppressionDirective

	for i, raw := range lines {
		idx := strings.Index(raw, "//syubil:ignore")
		if idx < 0 {
			continue
		}
		rest := raw[idx+len("//syubil:ignore"):]
		fileLevel := false
		if strings.HasPrefix(rest, "-file") {
			fileLevel = true
			rest = rest[len("-file"):]
		} else if len(rest) > 0 && rest[0] != ' ' && rest[0] != '\t' {
			continue
		}
		rest = strings.TrimSpace(rest)
		if rest == "" {
			continue
		}

		rulesPart := rest
		reason := ""

		if rIdx := strings.Index(rest, "reason="); rIdx >= 0 {
			rulesPart = strings.TrimSpace(rest[:rIdx])
			rVal := strings.TrimSpace(rest[rIdx+len("reason="):])
			if parsed, err := parseTOMLString(rVal); err == nil {
				reason = parsed
			} else if len(rVal) > 0 && rVal[0] == '"' {
				if end := strings.IndexByte(rVal[1:], '"'); end >= 0 {
					reason = rVal[1 : 1+end]
				} else {
					reason = strings.Trim(rVal, `"`)
				}
			} else {
				reason = rVal
			}
		} else if dIdx := strings.Index(rest, "--"); dIdx >= 0 {
			rulesPart = strings.TrimSpace(rest[:dIdx])
			reason = strings.TrimSpace(rest[dIdx+2:])
		} else if fields := strings.Fields(rest); len(fields) > 1 {
			rulesPart = fields[0]
			reason = strings.TrimSpace(strings.TrimPrefix(rest, fields[0]))
		}

		var rules []string
		for _, tok := range strings.Split(rulesPart, ",") {
			tok = strings.ToUpper(strings.TrimSpace(tok))
			if tok != "" {
				rules = append(rules, tok)
			}
		}
		if len(rules) == 0 {
			continue
		}
		out = append(out, SuppressionDirective{
			FileLevel: fileLevel,
			Line:      i + 1,
			Rules:     rules,
			Reason:    strings.TrimSpace(reason),
		})
	}
	return out
}

// ApplySuppressions filters findings using inline `//syubil:ignore` and
// `//syubil:ignore-file` directives from fileSources, and returns governance
// violations (forbidden rules, missing reason, max_per_file exceeded, unused).
func (c *Config) ApplySuppressions(findings []report.Finding, fileSources map[string][]byte) (kept []report.Finding, violations []report.Finding) {
	if c == nil {
		return findings, nil
	}
	sc := c.Suppress
	forbidSet := make(map[string]bool, len(sc.ForbidRules))
	for _, r := range sc.ForbidRules {
		forbidSet[strings.ToUpper(strings.TrimSpace(r))] = true
	}

	parsedByFile := make(map[string][]SuppressionDirective, len(fileSources))
	usedByFile := make(map[string][]bool, len(fileSources))
	normSources := make(map[string][]byte, len(fileSources))
	for path, src := range fileSources {
		norm := filepath.ToSlash(filepath.Clean(path))
		normSources[norm] = src
		dirs := ParseSuppressions(src)
		if len(dirs) > 0 {
			parsedByFile[norm] = dirs
			usedByFile[norm] = make([]bool, len(dirs))
		}
	}

	// Validate suppression governance per file.
	for norm, dirs := range parsedByFile {
		if sc.MaxPerFile > 0 && len(dirs) > sc.MaxPerFile {
			violations = append(violations, report.Finding{
				RuleID:   "SYUBIL_SUPPRESS",
				Kind:     "suppress_max_per_file",
				Status:   report.StatusFailed,
				Severity: report.SeverityError,
				File:     norm,
				Line:     dirs[sc.MaxPerFile].Line,
				Message:  fmt.Sprintf("file has %d //syubil:ignore directives, exceeding [suppress] max_per_file=%d", len(dirs), sc.MaxPerFile),
			})
		}
		for _, d := range dirs {
			if sc.RequireReason && strings.TrimSpace(d.Reason) == "" {
				violations = append(violations, report.Finding{
					RuleID:   "SYUBIL_SUPPRESS",
					Kind:     "suppress_missing_reason",
					Status:   report.StatusFailed,
					Severity: report.SeverityError,
					File:     norm,
					Line:     d.Line,
					Message:  fmt.Sprintf("//syubil:ignore for %s requires an explicit reason=\"...\" ([suppress] require_reason=true)", strings.Join(d.Rules, ",")),
				})
			}
			for _, r := range d.Rules {
				if forbidSet[r] {
					violations = append(violations, report.Finding{
						RuleID:   "SYUBIL_SUPPRESS",
						Kind:     "suppress_forbidden_rule",
						Status:   report.StatusFailed,
						Severity: report.SeverityError,
						File:     norm,
						Line:     d.Line,
						Message:  fmt.Sprintf("suppressing %s is forbidden by [suppress] forbid_rules", r),
					})
				}
			}
		}
	}

	// Filter findings against allowed suppressions.
	kept = make([]report.Finding, 0, len(findings))
	for _, f := range findings {
		norm := filepath.ToSlash(filepath.Clean(f.File))
		dirs := parsedByFile[norm]
		if len(dirs) == 0 {
			kept = append(kept, f)
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(f.RuleID))
		if forbidSet[id] {
			// Forbidden rules cannot be suppressed.
			kept = append(kept, f)
			continue
		}
		suppressed := false
		for idx, d := range dirs {
			if sc.RequireReason && strings.TrimSpace(d.Reason) == "" {
				continue
			}
			if !d.MatchesRule(id) {
				continue
			}
			if d.FileLevel || d.Line == f.Line || d.Line == f.Line-1 {
				suppressed = true
				usedByFile[norm][idx] = true
				break
			}
		}
		if !suppressed {
			kept = append(kept, f)
		}
	}

	// Report unused suppressions if configured.
	if sc.ReportUnused {
		for norm, dirs := range parsedByFile {
			for idx, d := range dirs {
				if !usedByFile[norm][idx] {
					violations = append(violations, report.Finding{
						RuleID:   "SYUBIL_SUPPRESS",
						Kind:     "suppress_unused",
						Status:   report.StatusWarning,
						Severity: report.SeverityWarning,
						File:     norm,
						Line:     d.Line,
						Message:  fmt.Sprintf("unused //syubil:ignore directive for %s", strings.Join(d.Rules, ",")),
					})
				}
			}
		}
	}

	return kept, violations
}
