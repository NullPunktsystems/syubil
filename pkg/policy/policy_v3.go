// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"strings"
)

// SupportedVersionV3 is the v3 schema version supporting custom_typestates,
// custom_taint, must_follow, forbid_ast_patterns, and v3 built-in presets.
const SupportedVersionV3 = "3"

// CustomTypestateRule declares a custom acquire/release resource protocol.
type CustomTypestateRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Type        string   `json:"type,omitempty"`
	Acquire     string   `json:"acquire"`
	Release     string   `json:"release"`
	Use         []string `json:"use,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// CustomTaintRule declares custom taint sources, sinks, and sanitizers.
type CustomTaintRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Sources     []string `json:"sources"`
	Sinks       []string `json:"sinks"`
	Sanitizers  []string `json:"sanitizers,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// MustFollowRule requires that calling FirstPkg.FirstFunc in a function is
// followed by (or paired with a deferred) call to ThenPkg.ThenFunc.
type MustFollowRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	FirstPkg    string   `json:"first_pkg,omitempty"`
	FirstFunc   string   `json:"first_func"`
	ThenPkg     string   `json:"then_pkg,omitempty"`
	ThenFunc    string   `json:"then_func"`
	AllowDefer  *bool    `json:"allow_defer,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// ForbidASTPatternRule bans specific structural Go AST anti-patterns.
// Supported patterns: "defer_in_loop", "empty_branch", "naked_return",
// "global_mutable_var", "init_func", "goroutine_no_recover", "interface_any".
type ForbidASTPatternRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Pattern     string   `json:"pattern"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

var validASTPatterns = map[string]bool{
	"defer_in_loop":        true,
	"empty_branch":         true,
	"naked_return":         true,
	"global_mutable_var":   true,
	"init_func":            true,
	"goroutine_no_recover": true,
	"interface_any":        true,
}

func hasV3Features(p *Policy) bool {
	return len(p.CustomTypestates) > 0 ||
		len(p.CustomTaint) > 0 ||
		len(p.MustFollow) > 0 ||
		len(p.ForbidASTPatterns) > 0
}

func validateV3Rules(p *Policy, checkID func(section, id string, idx int) error) error {
	for i, r := range p.CustomTypestates {
		if err := checkID("custom_typestates", r.ID, i); err != nil {
			return err
		}
		if strings.TrimSpace(r.Acquire) == "" || strings.TrimSpace(r.Release) == "" {
			return fmt.Errorf("policy: custom_typestates[%d] (%s): both acquire and release are required", i, r.ID)
		}
		if err := validateSeverity("custom_typestates", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("custom_typestates", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("custom_typestates", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.CustomTaint {
		if err := checkID("custom_taint", r.ID, i); err != nil {
			return err
		}
		if len(r.Sources) == 0 || len(r.Sinks) == 0 {
			return fmt.Errorf("policy: custom_taint[%d] (%s): both sources and sinks are required", i, r.ID)
		}
		if err := validateSeverity("custom_taint", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("custom_taint", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("custom_taint", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.MustFollow {
		if err := checkID("must_follow", r.ID, i); err != nil {
			return err
		}
		if strings.TrimSpace(r.FirstFunc) == "" || strings.TrimSpace(r.ThenFunc) == "" {
			return fmt.Errorf("policy: must_follow[%d] (%s): both first_func and then_func are required", i, r.ID)
		}
		if err := validateSeverity("must_follow", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("must_follow", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("must_follow", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.ForbidASTPatterns {
		if err := checkID("forbid_ast_patterns", r.ID, i); err != nil {
			return err
		}
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		if !validASTPatterns[pat] {
			return fmt.Errorf("policy: forbid_ast_patterns[%d] (%s): unsupported pattern %q", i, r.ID, r.Pattern)
		}
		if err := validateSeverity("forbid_ast_patterns", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("forbid_ast_patterns", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_ast_patterns", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	return nil
}

func recordV3Origins(p *Policy, add func(string)) {
	for _, r := range p.CustomTypestates {
		add(r.ID)
	}
	for _, r := range p.CustomTaint {
		add(r.ID)
	}
	for _, r := range p.MustFollow {
		add(r.ID)
	}
	for _, r := range p.ForbidASTPatterns {
		add(r.ID)
	}
}

func mergeV3PolicyInto(dst, src *Policy) {
	dst.CustomTypestates = mergeByID(dst.CustomTypestates, src.CustomTypestates, func(r CustomTypestateRule) string { return r.ID })
	dst.CustomTaint = mergeByID(dst.CustomTaint, src.CustomTaint, func(r CustomTaintRule) string { return r.ID })
	dst.MustFollow = mergeByID(dst.MustFollow, src.MustFollow, func(r MustFollowRule) string { return r.ID })
	dst.ForbidASTPatterns = mergeByID(dst.ForbidASTPatterns, src.ForbidASTPatterns, func(r ForbidASTPatternRule) string { return r.ID })
}

func activeV3Rules(p *Policy, sevOrDefault func(string) string, originOf func(string) []string) []RuleExplanation {
	var out []RuleExplanation
	for _, r := range p.CustomTypestates {
		out = append(out, RuleExplanation{ID: r.ID, Category: "custom_typestates", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.CustomTaint {
		out = append(out, RuleExplanation{ID: r.ID, Category: "custom_taint", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.MustFollow {
		out = append(out, RuleExplanation{ID: r.ID, Category: "must_follow", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ForbidASTPatterns {
		out = append(out, RuleExplanation{ID: r.ID, Category: "forbid_ast_patterns", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	return out
}
