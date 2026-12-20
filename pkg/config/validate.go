// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/extgate"
)

// ValidationIssue describes a single configuration validation problem.
type ValidationIssue struct {
	Path       string `json:"path"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
}

func (v ValidationIssue) String() string {
	if v.Suggestion != "" {
		return fmt.Sprintf("%s: %s (did you mean %q?)", v.Path, v.Message, v.Suggestion)
	}
	return fmt.Sprintf("%s: %s", v.Path, v.Message)
}

// Validate checks that all core configuration values are legal.
func (c *Config) Validate() error {
	issues := c.validate(false)
	if len(issues) > 0 {
		return fmt.Errorf("%s", issues[0].String())
	}
	return nil
}

// ValidateStrict performs thorough validation of all keys, rule IDs, regexes,
// globs, and numeric ranges, returning every issue with Levenshtein suggestions.
func (c *Config) ValidateStrict() []ValidationIssue {
	return c.validate(true)
}

func (c *Config) validate(strict bool) []ValidationIssue {
	if c == nil {
		return []ValidationIssue{{Path: "config", Message: "nil config"}}
	}
	var issues []ValidationIssue
	add := func(path, msg, suggestion string) {
		issues = append(issues, ValidationIssue{Path: path, Message: msg, Suggestion: suggestion})
	}

	if c.Profile != "" {
		validProfile := false
		low := strings.ToLower(c.Profile)
		for _, p := range allProfileNames {
			if p == low {
				validProfile = true
				break
			}
		}
		if !validProfile {
			add("profile", fmt.Sprintf("invalid profile %q", c.Profile), suggestClosest(low, allProfileNames, 3))
		}
	}

	switch strings.ToLower(c.FailOn) {
	case "", "error", "warning":
	default:
		add("fail_on", fmt.Sprintf("invalid fail_on %q (expected error or warning)", c.FailOn), suggestClosest(strings.ToLower(c.FailOn), []string{"error", "warning"}, 3))
	}

	if c.MaxWorkers < 0 {
		add("max_workers", fmt.Sprintf("must be >= 0, got %d", c.MaxWorkers), "")
	}
	if c.TimeoutMS < 0 {
		add("timeout_ms", fmt.Sprintf("must be >= 0, got %d", c.TimeoutMS), "")
	}
	if c.Test.Repeat < 0 {
		add("test.repeat", fmt.Sprintf("must be >= 0, got %d", c.Test.Repeat), "")
	}

	knownRuleSet := make(map[string]struct{}, len(AllRuleIDs))
	for _, id := range AllRuleIDs {
		knownRuleSet[id] = struct{}{}
	}

	for id, rc := range c.Rules {
		if strict {
			if _, ok := knownRuleSet[strings.ToUpper(id)]; !ok {
				add("rules."+id, fmt.Sprintf("unknown rule ID %q", id), suggestClosest(strings.ToUpper(id), AllRuleIDs, 3))
			}
		}
		if err := validateSeverity(id, rc.Severity); err != nil {
			add("rules."+id+".severity", err.Error(), suggestClosest(strings.ToLower(rc.Severity), []string{"error", "warning", "note", "off"}, 3))
		}
		if rc.MaxFindings < 0 {
			add("rules."+id+".max_findings", fmt.Sprintf("must be >= 0, got %d", rc.MaxFindings), "")
		}
	}

	for i, ov := range c.Overrides {
		if strict && len(ov.Paths) == 0 {
			add(fmt.Sprintf("override[%d].paths", i), "override must specify at least one path glob", "")
		}
		for id, rc := range ov.Rules {
			if strict {
				if _, ok := knownRuleSet[strings.ToUpper(id)]; !ok {
					add(fmt.Sprintf("override[%d].%s", i, id), fmt.Sprintf("unknown rule ID %q", id), suggestClosest(strings.ToUpper(id), AllRuleIDs, 3))
				}
			}
			if err := validateSeverity(fmt.Sprintf("override[%d].%s", i, id), rc.Severity); err != nil {
				add(fmt.Sprintf("override[%d].%s.severity", i, id), err.Error(), suggestClosest(strings.ToLower(rc.Severity), []string{"error", "warning", "note", "off"}, 3))
			}
		}
	}

	if err := c.Git.Validate(); err != nil {
		add("git", err.Error(), "")
	}
	for i, g := range c.ExternalGates {
		if err := extgate.ValidateGate(g); err != nil {
			add(fmt.Sprintf("gate.external[%d]", i), err.Error(), "")
		}
	}
	for i, r := range c.Secrets.CustomRules {
		if r.Pattern != "" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				add(fmt.Sprintf("secrets.rule[%d].pattern", i), fmt.Sprintf("invalid regex: %v", err), "")
			}
		}
	}

	// Validate v2 sections.
	if c.Autotest.MaxCasesPerFunc < 0 {
		add("autotest.max_cases_per_func", fmt.Sprintf("must be >= 0, got %d", c.Autotest.MaxCasesPerFunc), "")
	}
	if c.Autotest.TimeoutSec < 0 {
		add("autotest.timeout_sec", fmt.Sprintf("must be >= 0, got %d", c.Autotest.TimeoutSec), "")
	}
	if c.Perf.MaxWorkers < 0 {
		add("perf.max_workers", fmt.Sprintf("must be >= 0, got %d", c.Perf.MaxWorkers), "")
	}
	if c.Perf.CacheVersion < 0 || c.Perf.CacheVersion > 2 {
		add("perf.cache_version", fmt.Sprintf("must be 0, 1, or 2, got %d", c.Perf.CacheVersion), "")
	}
	if c.Prover.MaxPathDepth < 0 {
		add("prover.max_path_depth", fmt.Sprintf("must be >= 0, got %d", c.Prover.MaxPathDepth), "")
	}
	if c.Prover.FuelLimit < 0 {
		add("prover.fuel_limit", fmt.Sprintf("must be >= 0, got %d", c.Prover.FuelLimit), "")
	}
	if c.Prover.SMTTimeoutMS < 0 {
		add("prover.smt_timeout_ms", fmt.Sprintf("must be >= 0, got %d", c.Prover.SMTTimeoutMS), "")
	}
	if c.Deviance.MinSamples < 0 {
		add("deviance.min_samples", fmt.Sprintf("must be >= 0, got %d", c.Deviance.MinSamples), "")
	}
	if c.Deviance.MinConfidence < 0 || c.Deviance.MinConfidence > 1.0 {
		add("deviance.min_confidence", fmt.Sprintf("must be in [0.0, 1.0], got %g", c.Deviance.MinConfidence), "")
	}
	for i, pair := range c.Typestate.Pairs {
		if strings.TrimSpace(pair.Acquire) == "" || strings.TrimSpace(pair.Release) == "" {
			add(fmt.Sprintf("typestate.pair[%d]", i), "both acquire and release are required", "")
		}
	}
	if c.Taint.MaxDepth < 0 {
		add("taint.max_depth", fmt.Sprintf("must be >= 0, got %d", c.Taint.MaxDepth), "")
	}
	for i, tr := range c.Taint.CustomRules {
		if strings.TrimSpace(tr.ID) == "" {
			add(fmt.Sprintf("taint.rule[%d].id", i), "id is required", "")
		}
		if err := validateSeverity(fmt.Sprintf("taint.rule[%d]", i), tr.Severity); err != nil {
			add(fmt.Sprintf("taint.rule[%d].severity", i), err.Error(), "")
		}
	}
	if c.Diff.ContextLines < 0 {
		add("diff.context_lines", fmt.Sprintf("must be >= 0, got %d", c.Diff.ContextLines), "")
	}
	if c.Fuzz.DurationSec < 0 {
		add("fuzz.duration_sec", fmt.Sprintf("must be >= 0, got %d", c.Fuzz.DurationSec), "")
	}
	if c.Fuzz.Workers < 0 {
		add("fuzz.workers", fmt.Sprintf("must be >= 0, got %d", c.Fuzz.Workers), "")
	}
	if c.Fuzz.MaxCorpusSize < 0 {
		add("fuzz.max_corpus_size", fmt.Sprintf("must be >= 0, got %d", c.Fuzz.MaxCorpusSize), "")
	}
	if c.Mutate.MinScore < 0 || c.Mutate.MinScore > 100 {
		add("mutate.min_score", fmt.Sprintf("must be in [0, 100], got %g", c.Mutate.MinScore), "")
	}
	if c.Mutate.TimeoutSec < 0 {
		add("mutate.timeout_sec", fmt.Sprintf("must be >= 0, got %d", c.Mutate.TimeoutSec), "")
	}
	if c.Report.Format != "" {
		formats := []string{"terminal", "json", "sarif", "markdown", "compact"}
		valid := false
		for _, f := range formats {
			if f == strings.ToLower(c.Report.Format) {
				valid = true
				break
			}
		}
		if !valid {
			add("report.format", fmt.Sprintf("invalid format %q", c.Report.Format), suggestClosest(strings.ToLower(c.Report.Format), formats, 3))
		}
	}
	if c.Report.Color != "" {
		colors := []string{"auto", "always", "never"}
		valid := false
		for _, col := range colors {
			if col == strings.ToLower(c.Report.Color) {
				valid = true
				break
			}
		}
		if !valid {
			add("report.color", fmt.Sprintf("invalid color %q", c.Report.Color), suggestClosest(strings.ToLower(c.Report.Color), colors, 3))
		}
	}
	if c.Report.GroupBy != "" {
		groups := []string{"file", "rule", "severity"}
		valid := false
		for _, g := range groups {
			if g == strings.ToLower(c.Report.GroupBy) {
				valid = true
				break
			}
		}
		if !valid {
			add("report.group_by", fmt.Sprintf("invalid group_by %q", c.Report.GroupBy), suggestClosest(strings.ToLower(c.Report.GroupBy), groups, 3))
		}
	}
	if c.Report.MaxFindings < 0 {
		add("report.max_findings", fmt.Sprintf("must be >= 0, got %d", c.Report.MaxFindings), "")
	}
	if c.Suppress.MaxPerFile < 0 {
		add("suppress.max_per_file", fmt.Sprintf("must be >= 0, got %d", c.Suppress.MaxPerFile), "")
	}
	if strict {
		for i, r := range c.Suppress.ForbidRules {
			up := strings.ToUpper(strings.TrimSpace(r))
			if _, ok := knownRuleSet[up]; !ok {
				add(fmt.Sprintf("suppress.forbid_rules[%d]", i), fmt.Sprintf("unknown rule ID %q", r), suggestClosest(up, AllRuleIDs, 3))
			}
		}
	}
	if c.LSP.DebounceMS < 0 {
		add("lsp.debounce_ms", fmt.Sprintf("must be >= 0, got %d", c.LSP.DebounceMS), "")
	}
	if strict {
		validStages := []string{"check", "policy", "autotest", "test", "diff", "binary", "git", "external"}
		for i, st := range c.Verify.Stages {
			ok := false
			for _, vs := range validStages {
				if vs == strings.ToLower(st) {
					ok = true
					break
				}
			}
			if !ok {
				add(fmt.Sprintf("verify.stages[%d]", i), fmt.Sprintf("unknown verify stage %q", st), suggestClosest(strings.ToLower(st), validStages, 3))
			}
		}
	}

	return issues
}

func validateSeverity(label, sev string) error {
	switch strings.ToLower(sev) {
	case "", "error", "warning", "note", "off":
		return nil
	default:
		return fmt.Errorf("invalid severity %q for %s (expected error, warning, note, or off)", sev, label)
	}
}

// levenshtein computes the Levenshtein edit distance between a and b.
func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

// suggestClosest returns the candidate with smallest Levenshtein distance <= maxDist.
func suggestClosest(input string, candidates []string, maxDist int) string {
	input = strings.ToLower(strings.TrimSpace(input))
	if input == "" {
		return ""
	}
	best := ""
	bestDist := maxDist + 1
	for _, cand := range candidates {
		d := levenshtein(input, strings.ToLower(cand))
		if d < bestDist {
			bestDist = d
			best = cand
		}
	}
	if bestDist <= maxDist {
		return best
	}
	return ""
}
