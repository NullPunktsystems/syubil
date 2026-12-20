// SPDX-License-Identifier: Apache-2.0

package config

import (
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// EffectiveRuleConfig resolves the merged RuleConfig for ruleID on relPath,
// combining top-level [rules.<ID>] with all matching [[override]] entries in order.
func (c *Config) EffectiveRuleConfig(ruleID, relPath string) RuleConfig {
	if c == nil {
		return RuleConfig{Enabled: boolPtr(true), Severity: "error"}
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	eff := c.Rules[id]
	norm := filepath.ToSlash(filepath.Clean(relPath))
	for _, ov := range c.Overrides {
		if !matchAnyGlob(ov.Paths, norm) {
			continue
		}
		if rc, ok := ov.Rules[id]; ok {
			eff = mergeRuleConfig(eff, rc)
		}
	}
	if eff.Enabled == nil {
		eff.Enabled = boolPtr(!strings.EqualFold(eff.Severity, "off"))
	}
	if strings.EqualFold(eff.Severity, "off") {
		eff.Enabled = boolPtr(false)
	}
	return eff
}

// RuleParamInt returns the effective integer parameter for ruleID on relPath.
func (c *Config) RuleParamInt(ruleID, relPath, key string, fallback int) int {
	return c.EffectiveRuleConfig(ruleID, relPath).ParamInt(key, fallback)
}

// RuleParamFloat returns the effective float64 parameter for ruleID on relPath.
func (c *Config) RuleParamFloat(ruleID, relPath, key string, fallback float64) float64 {
	return c.EffectiveRuleConfig(ruleID, relPath).ParamFloat(key, fallback)
}

// RuleParamBool returns the effective bool parameter for ruleID on relPath.
func (c *Config) RuleParamBool(ruleID, relPath, key string, fallback bool) bool {
	return c.EffectiveRuleConfig(ruleID, relPath).ParamBool(key, fallback)
}

// RuleParamString returns the effective string parameter for ruleID on relPath.
func (c *Config) RuleParamString(ruleID, relPath, key, fallback string) string {
	return c.EffectiveRuleConfig(ruleID, relPath).ParamString(key, fallback)
}

// RuleParamStringSlice returns the effective []string parameter for ruleID on relPath.
func (c *Config) RuleParamStringSlice(ruleID, relPath, key string, fallback []string) []string {
	return c.EffectiveRuleConfig(ruleID, relPath).ParamStringSlice(key, fallback)
}

// IsRuleIgnoredFunc reports whether funcName is ignored for ruleID on relPath,
// honoring both top-level [rules.<ID>] and matching [[override]] ignore_funcs.
func (c *Config) IsRuleIgnoredFunc(ruleID, relPath, funcName string) bool {
	if c == nil || funcName == "" {
		return false
	}
	eff := c.EffectiveRuleConfig(ruleID, relPath)
	for _, pat := range eff.IgnoreFuncs {
		if pat == funcName || MatchGlob(pat, funcName) {
			return true
		}
	}
	return false
}

// ApplyRuleFilters filters and adjusts findings according to c:
//   - Drops findings in globally excluded paths (IsExcluded)
//   - Drops findings where the rule is disabled or file matches ExcludePaths
//   - Drops findings whose Function matches IgnoreFuncs
//   - Applies effective RuleSeverity ("error", "warning", "note") and status
//   - Enforces per-rule MaxFindings caps (0 = unlimited)
func (c *Config) ApplyRuleFilters(findings []report.Finding) []report.Finding {
	if c == nil || len(findings) == 0 {
		return findings
	}
	counts := make(map[string]int)
	out := make([]report.Finding, 0, len(findings))

	for _, f := range findings {
		if f.File != "" && c.IsExcluded(f.File) {
			continue
		}
		if f.Status == report.StatusProved {
			out = append(out, f)
			continue
		}
		id := strings.ToUpper(strings.TrimSpace(f.RuleID))
		if id != "" {
			if !c.RuleEnabled(id, f.File) {
				continue
			}
			if f.Function != "" && c.IsRuleIgnoredFunc(id, f.File, f.Function) {
				continue
			}
			sev := c.RuleSeverity(id, f.File)
			if sev == "off" {
				continue
			}
			switch sev {
			case "error":
				f.Severity = report.SeverityError
				f.Status = report.StatusFailed
			case "warning":
				f.Severity = report.SeverityWarning
				f.Status = report.StatusWarning
			case "note":
				f.Severity = report.SeverityNote
				f.Status = report.StatusWarning
			}
			if limit := c.RuleMaxFindings(id, f.File); limit > 0 {
				if counts[id] >= limit {
					continue
				}
				counts[id]++
			}
		}
		out = append(out, f)
	}
	return out
}
