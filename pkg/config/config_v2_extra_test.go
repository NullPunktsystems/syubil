// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestEffectiveRuleConfigAndApplyRuleFilters(t *testing.T) {
	raw := `
profile = "balanced"

[rules.SYUBIL036]
enabled = true
severity = "warning"
exclude_paths = ["generated/**"]
ignore_funcs = ["legacy*"]
max_findings = 2
params = { min_samples = 4, min_confidence = 0.85, strict = true, mode = "full" }

[[override]]
paths = ["pkg/critical/**"]
SYUBIL036 = { severity = "error", ignore_funcs = ["hotBypass"], max_findings = 1, params = { min_samples = 2 } }
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML: %v", err)
	}

	if got := cfg.RuleParamInt("SYUBIL036", "pkg/normal/a.go", "min_samples", 0); got != 4 {
		t.Fatalf("normal min_samples = %d, want 4", got)
	}
	if got := cfg.RuleParamInt("SYUBIL036", "pkg/critical/a.go", "min_samples", 0); got != 2 {
		t.Fatalf("override min_samples = %d, want 2", got)
	}
	if got := cfg.RuleParamFloat("SYUBIL036", "pkg/critical/a.go", "min_confidence", 0); got != 0.85 {
		t.Fatalf("inherited min_confidence = %g, want 0.85", got)
	}
	if !cfg.RuleParamBool("SYUBIL036", "pkg/critical/a.go", "strict", false) {
		t.Fatal("expected inherited strict=true")
	}
	if got := cfg.RuleParamString("SYUBIL036", "pkg/critical/a.go", "mode", ""); got != "full" {
		t.Fatalf("inherited mode = %q, want full", got)
	}
	if !cfg.IsRuleIgnoredFunc("SYUBIL036", "pkg/normal/a.go", "legacyInit") {
		t.Fatal("expected legacyInit ignored in pkg/normal")
	}
	if !cfg.IsRuleIgnoredFunc("SYUBIL036", "pkg/critical/a.go", "hotBypass") {
		t.Fatal("expected hotBypass ignored in pkg/critical")
	}

	findings := []report.Finding{
		{RuleID: "SYUBIL036", File: "vendor/dep/a.go", Function: "f1", Line: 1},        // globally excluded
		{RuleID: "SYUBIL036", File: "generated/a.go", Function: "f2", Line: 2},         // rule exclude_paths
		{RuleID: "SYUBIL036", File: "pkg/normal/a.go", Function: "legacyFoo", Line: 3}, // rule ignore_funcs
		{RuleID: "SYUBIL036", File: "pkg/normal/a.go", Function: "ok1", Line: 10},      // kept (1/2)
		{RuleID: "SYUBIL036", File: "pkg/normal/a.go", Function: "ok2", Line: 20},      // kept (2/2)
		{RuleID: "SYUBIL036", File: "pkg/normal/a.go", Function: "ok3", Line: 30},      // dropped by max_findings=2
		{RuleID: "SYUBIL036", File: "pkg/critical/a.go", Function: "hotBypass", Line: 4},
	}
	filtered := cfg.ApplyRuleFilters(findings)
	if len(filtered) != 2 {
		t.Fatalf("expected 2 filtered findings, got %d: %+v", len(filtered), filtered)
	}
	for _, f := range filtered {
		if f.Severity != report.SeverityWarning || f.Status != report.StatusWarning {
			t.Fatalf("expected warning severity/status, got %s/%s", f.Severity, f.Status)
		}
	}
}

func TestSuppressionsAndGovernance(t *testing.T) {
	raw := `
profile = "balanced"

[suppress]
require_reason = true
forbid_rules = ["SYUBIL016"]
max_per_file = 2
report_unused = true
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML [suppress]: %v", err)
	}
	if issues := cfg.ValidateStrict(); len(issues) > 0 {
		t.Fatalf("ValidateStrict [suppress]: %v", issues)
	}

	srcGood := `package p
//syubil:ignore SYUBIL001 reason="divisor proven nonzero"
func div(a, b int) int { return a / b }
//syubil:ignore SYUBIL039 reason="intentional unused"
func other() {}
`
	srcBad := `package p
//syubil:ignore SYUBIL001
func noReason(a, b int) int { return a / b }
//syubil:ignore SYUBIL016 reason="cannot suppress secrets"
var key = "secret"
//syubil:ignore SYUBIL037 reason="third directive exceeds max_per_file=2"
func extra() {}
`
	findings := []report.Finding{
		{RuleID: "SYUBIL001", File: "pkg/good.go", Line: 3},
		{RuleID: "SYUBIL001", File: "pkg/bad.go", Line: 3},
		{RuleID: "SYUBIL016", File: "pkg/bad.go", Line: 5},
	}
	sources := map[string][]byte{
		"pkg/good.go": []byte(srcGood),
		"pkg/bad.go":  []byte(srcBad),
	}

	kept, violations := cfg.ApplySuppressions(findings, sources)
	// pkg/good.go:3 should be suppressed; pkg/bad.go:3 (no reason) and pkg/bad.go:5 (forbidden) must remain!
	if len(kept) != 2 {
		t.Fatalf("expected 2 kept findings, got %d: %+v", len(kept), kept)
	}

	kinds := make(map[string]int)
	for _, v := range violations {
		kinds[v.Kind]++
	}
	for _, want := range []string{"suppress_missing_reason", "suppress_forbidden_rule", "suppress_max_per_file", "suppress_unused"} {
		if kinds[want] == 0 {
			t.Errorf("expected violation kind %q, got kinds=%v", want, kinds)
		}
	}

	// File-level suppression test.
	cfgRelaxed := DefaultConfig()
	fileSrc := "//syubil:ignore-file SYUBIL036 reason=\"generated\"\npackage g\nfunc f() {}\n"
	keptFile, violFile := cfgRelaxed.ApplySuppressions(
		[]report.Finding{{RuleID: "SYUBIL036", File: "pkg/gen.go", Line: 99}},
		map[string][]byte{"pkg/gen.go": []byte(fileSrc)},
	)
	if len(keptFile) != 0 || len(violFile) != 0 {
		t.Fatalf("expected file-level suppression to drop finding cleanly, got kept=%d viol=%d", len(keptFile), len(violFile))
	}
}

func TestWorkspaceLSPSectionsAndHashAndSchema(t *testing.T) {
	raw := `
profile = "balanced"

[workspace]
members = ["syubil", "aperture", "trace"]
shared_cache = true
fail_fast_repo = true

[lsp]
debounce_ms = 250
hover_proofs = true
code_actions = false
inlay_contracts = true
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML workspace+lsp: %v", err)
	}
	if len(cfg.Workspace.Members) != 3 || !cfg.Workspace.FailFastRepo || cfg.LSP.DebounceMS != 250 || cfg.LSP.CodeActions {
		t.Fatalf("unexpected workspace/lsp: %+v %+v", cfg.Workspace, cfg.LSP)
	}
	h1 := cfg.ConfigHash()
	cfg.LSP.DebounceMS = 300
	if cfg.ConfigHash() == h1 {
		t.Fatal("ConfigHash did not change after mutating [lsp]")
	}
	h2 := cfg.ConfigHash()
	cfg.Workspace.FailFastRepo = false
	if cfg.ConfigHash() == h2 {
		t.Fatal("ConfigHash did not change after mutating [workspace]")
	}

	// FormatTOML round-trip with new sections.
	reparsed, err := ParseTOML([]byte(cfg.FormatTOML()))
	if err != nil {
		t.Fatalf("FormatTOML round-trip failed: %v", err)
	}
	if reparsed.LSP.DebounceMS != 300 || len(reparsed.Workspace.Members) != 3 {
		t.Fatalf("round-trip lost workspace/lsp values: %+v %+v", reparsed.Workspace, reparsed.LSP)
	}

	// JSON Schema includes suppress, workspace, lsp.
	var sch map[string]any
	if err := json.Unmarshal(JSONSchema(), &sch); err != nil {
		t.Fatalf("JSONSchema invalid: %v", err)
	}
	props := sch["properties"].(map[string]any)
	for _, sec := range []string{"suppress", "workspace", "lsp"} {
		if _, ok := props[sec]; !ok {
			t.Fatalf("JSONSchema missing section %q", sec)
		}
	}
}

func TestConfigPrecedenceOrder(t *testing.T) {
	// Precedence: --set > SYUBIL_* env > TOML > extends > profile
	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "base.toml")
	childPath := filepath.Join(tmp, "syubil.toml")

	// Profile "balanced" has max_workers=0, fail_on="error", timeout_ms=30000.
	// extends (base.toml) sets max_workers=2, timeout_ms=10000, fail_on="warning".
	baseTOML := `
profile = "balanced"
max_workers = 2
timeout_ms = 10000
fail_on = "warning"
`
	// child TOML overrides max_workers=4, timeout_ms=20000 (keeps fail_on="warning" from extends).
	childTOML := `
extends = ["base.toml"]
max_workers = 4
timeout_ms = 20000
`
	if err := os.WriteFile(basePath, []byte(baseTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, []byte(childTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(childPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.MaxWorkers != 4 || cfg.TimeoutMS != 20000 || cfg.FailOn != "warning" {
		t.Fatalf("after TOML > extends > profile: workers=%d timeout=%d fail_on=%q", cfg.MaxWorkers, cfg.TimeoutMS, cfg.FailOn)
	}

	// Env overrides TOML: SYUBIL_WORKERS=6, SYUBIL_TIMEOUT_MS=25000.
	env := map[string]string{
		"SYUBIL_WORKERS":    "6",
		"SYUBIL_TIMEOUT_MS": "25000",
	}
	if err := ApplyEnvLookup(cfg, func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err != nil {
		t.Fatalf("ApplyEnvLookup: %v", err)
	}
	if cfg.MaxWorkers != 6 || cfg.TimeoutMS != 25000 || cfg.FailOn != "warning" {
		t.Fatalf("after env > TOML: workers=%d timeout=%d fail_on=%q", cfg.MaxWorkers, cfg.TimeoutMS, cfg.FailOn)
	}

	// --set overrides env: max_workers=8, fail_on=error.
	if err := ApplySets(cfg, []string{"max_workers=8", "fail_on=error"}); err != nil {
		t.Fatalf("ApplySets: %v", err)
	}
	if cfg.MaxWorkers != 8 || cfg.TimeoutMS != 25000 || cfg.FailOn != "error" {
		t.Fatalf("after --set > env: workers=%d timeout=%d fail_on=%q", cfg.MaxWorkers, cfg.TimeoutMS, cfg.FailOn)
	}
}
