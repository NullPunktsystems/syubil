// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV2All9ProfilesAndRuleCount(t *testing.T) {
	if len(AllRuleIDs) != 40 {
		t.Fatalf("expected 40 rules in AllRuleIDs (SYUBIL001..SYUBIL040), got %d", len(AllRuleIDs))
	}
	profiles := AllProfileNames()
	if len(profiles) != 9 {
		t.Fatalf("expected 9 built-in profiles, got %d: %v", len(profiles), profiles)
	}
	infos := ListProfiles()
	if len(infos) != 9 {
		t.Fatalf("expected 9 ProfileInfo entries, got %d", len(infos))
	}
	for _, name := range profiles {
		cfg, err := ForProfile(name)
		if err != nil {
			t.Fatalf("ForProfile(%q): %v", name, err)
		}
		if issues := cfg.ValidateStrict(); len(issues) > 0 {
			t.Fatalf("profile %q failed strict validation: %v", name, issues)
		}
		if len(cfg.Rules) != len(AllRuleIDs) {
			t.Fatalf("profile %q has %d rules, want %d", name, len(cfg.Rules), len(AllRuleIDs))
		}
	}
	// Verify zero-test and aerospace profile specifics.
	zt, _ := ForProfile("zero-test")
	if !zt.Verify.RunAutoTest || !zt.Autotest.BatchOverlay {
		t.Fatalf("zero-test profile should enable Verify.RunAutoTest and Autotest.BatchOverlay")
	}
	aero, _ := ForProfile("aerospace")
	if !aero.Prover.StrictContracts || !aero.Prover.TypedMode || !aero.Mutate.Enabled {
		t.Fatalf("aerospace profile should enable strict prover, typed mode, and mutate")
	}
}

func TestV2ExtendsInheritanceAndCycleDetection(t *testing.T) {
	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "base.toml")
	childPath := filepath.Join(tmp, "syubil.toml")

	baseTOML := `
profile = "strict"
max_workers = 4

[deviance]
min_samples = 5
min_confidence = 0.85
`
	childTOML := `
extends = ["base.toml"]
fail_on = "error"

[deviance]
min_samples = 4
`
	if err := os.WriteFile(basePath, []byte(baseTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childPath, []byte(childTOML), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(childPath)
	if err != nil {
		t.Fatalf("LoadFile with extends: %v", err)
	}
	if cfg.MaxWorkers != 4 {
		t.Fatalf("expected inherited max_workers=4, got %d", cfg.MaxWorkers)
	}
	if cfg.FailOn != "error" {
		t.Fatalf("expected child fail_on=error, got %q", cfg.FailOn)
	}
	if cfg.Deviance.MinSamples != 4 || cfg.Deviance.MinConfidence != 0.85 {
		t.Fatalf("unexpected merged [deviance]: %+v", cfg.Deviance)
	}

	// Preset extends works inline without baseDir.
	presetCfg, err := ParseTOML([]byte("extends = [\"preset:aerospace\"]\nmax_workers = 6\n"))
	if err != nil {
		t.Fatalf("ParseTOML preset extends: %v", err)
	}
	if !presetCfg.Prover.StrictContracts || presetCfg.MaxWorkers != 6 {
		t.Fatalf("preset extends did not inherit aerospace settings: %+v", presetCfg.Prover)
	}

	// Cycle detection.
	cycA := filepath.Join(tmp, "a.toml")
	cycB := filepath.Join(tmp, "b.toml")
	_ = os.WriteFile(cycA, []byte(`extends = ["b.toml"]`+"\n"), 0o644)
	_ = os.WriteFile(cycB, []byte(`extends = ["a.toml"]`+"\n"), 0o644)
	if _, err := LoadFile(cycA); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected extends cycle error, got %v", err)
	}
}

func TestV2SectionsAndPerRuleParams(t *testing.T) {
	raw := `
profile = "balanced"

[autotest]
enabled = true
batch_overlay = true
cache = true
max_cases_per_func = 24
timeout_sec = 45
race = true
smt_branches = true
round_trip = true
algebraic = true
zero_value = true
lifecycle = true
exclude_paths = ["cmd/**"]

[perf]
max_workers = 8
use_fast_parse = true
cache_version = 2
mtime_shortcut = true
dep_invalidation = true
share_workspace = true

[prover]
max_path_depth = 48
fuel_limit = 20000
cross_pkg_infer = true
typed_mode = true
smt_timeout_ms = 3000
strict_contracts = true

[deviance]
enabled = true
min_samples = 4
min_confidence = 0.85
check_locks = true
check_errors = true
check_nil = false
check_guards = true
ignore_symbols = ["debugLog"]

[typestate]
enabled = true
auto_discover = true
check_double_close = true
check_use_after_close = true
check_leaks = true

[[typestate.pair]]
type = "Conn"
acquire = "Open"
release = "Close"
use = ["Read", "Write"]

[taint]
enabled = true
max_depth = 10
sources = ["r.FormValue"]
sinks = ["exec.Command"]
sanitizers = ["filepath.Clean"]

[[taint.rule]]
id = "custom-sql"
sources = ["req.Body"]
sinks = ["db.Query"]
severity = "error"
message = "unsanitized body in SQL"

[diff]
base_ref = "origin/main"
equiv_check = true
only_changed = true
context_lines = 5
fail_on_new_only = true

[fuzz]
duration_sec = 60
workers = 4
seed_dir = "testdata/fuzz"
max_corpus_size = 500
minimize = true

[mutate]
enabled = true
min_score = 80.5
timeout_sec = 20
workers = 2
operators = ["arithmetic", "conditional"]
exclude_paths = ["cmd/**"]

[report]
format = "sarif"
output = "syubil.sarif"
show_snippets = false
color = "never"
max_findings = 100
group_by = "rule"
sarif_category = "nullpunkt"

[verify]
stages = ["check", "policy", "autotest", "test"]
fail_fast = true
require_clean_git = true
write_stamp = true
stamp_path = ".syubil-stamp"
run_auto_test = true
run_tests = true

[rules.SYUBIL036]
enabled = true
severity = "error"
exclude_paths = ["legacy/**"]
ignore_funcs = ["init*", "legacyHandler"]
max_findings = 5
tags = ["statistical", "v010"]
params = { min_samples = 4, min_confidence = 0.9, strict = true, mode = "full" }
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML v2: %v", err)
	}
	if issues := cfg.ValidateStrict(); len(issues) > 0 {
		t.Fatalf("ValidateStrict failed: %v", issues)
	}
	if cfg.Autotest.MaxCasesPerFunc != 24 || cfg.Perf.CacheVersion != 2 || !cfg.Prover.TypedMode {
		t.Fatalf("unexpected autotest/perf/prover: %+v %+v %+v", cfg.Autotest, cfg.Perf, cfg.Prover)
	}
	if cfg.Deviance.MinSamples != 4 || cfg.Deviance.MinConfidence != 0.85 || cfg.Deviance.CheckNil {
		t.Fatalf("unexpected deviance: %+v", cfg.Deviance)
	}
	if len(cfg.Typestate.Pairs) != 1 || cfg.Typestate.Pairs[0].Acquire != "Open" {
		t.Fatalf("unexpected typestate: %+v", cfg.Typestate)
	}
	if len(cfg.Taint.CustomRules) != 1 || cfg.Taint.CustomRules[0].ID != "custom-sql" {
		t.Fatalf("unexpected taint: %+v", cfg.Taint)
	}
	if cfg.Diff.BaseRef != "origin/main" || !cfg.Diff.EquivCheck || cfg.Fuzz.DurationSec != 60 || cfg.Mutate.MinScore != 80.5 {
		t.Fatalf("unexpected diff/fuzz/mutate")
	}
	if cfg.Report.Format != "sarif" || !cfg.Verify.RunAutoTest {
		t.Fatalf("unexpected report/verify")
	}

	rc := cfg.Rules["SYUBIL036"]
	if rc.ParamInt("min_samples", 0) != 4 || rc.ParamFloat("min_confidence", 0) != 0.9 || !rc.ParamBool("strict", false) || rc.ParamString("mode", "") != "full" {
		t.Fatalf("unexpected rule params: %+v", rc.Params)
	}
	if cfg.RuleEnabled("SYUBIL036", "legacy/old.go") {
		t.Fatal("SYUBIL036 should be excluded on legacy/old.go")
	}
	if !cfg.RuleFuncIgnored("SYUBIL036", "initServer") || !cfg.RuleFuncIgnored("SYUBIL036", "legacyHandler") {
		t.Fatal("expected initServer and legacyHandler to be ignored for SYUBIL036")
	}
	if cfg.RuleMaxFindings("SYUBIL036", "pkg/a.go") != 5 {
		t.Fatalf("RuleMaxFindings = %d, want 5", cfg.RuleMaxFindings("SYUBIL036", "pkg/a.go"))
	}

	// ConfigHash must change when v2 sections change.
	h1 := cfg.ConfigHash()
	cfg.Deviance.MinSamples = 9
	if cfg.ConfigHash() == h1 {
		t.Fatal("ConfigHash did not change after mutating [deviance]")
	}
}

func TestV2EnvAndSetOverrides(t *testing.T) {
	cfg := DefaultConfig()
	env := map[string]string{
		"SYUBIL_WORKERS":       "6",
		"SYUBIL_NO_CACHE":      "true",
		"SYUBIL_FAIL_ON":       "warning",
		"SYUBIL_TYPED":         "1",
		"SYUBIL_TIMEOUT_MS":    "15000",
		"SYUBIL_CACHE_DIR":     "/tmp/syubil-cache",
		"SYUBIL_INCLUDE_TESTS": "true",
	}
	err := ApplyEnvLookup(cfg, func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("ApplyEnvLookup: %v", err)
	}
	if cfg.MaxWorkers != 6 || !cfg.NoCache || cfg.FailOn != "warning" || !cfg.Prover.TypedMode || cfg.TimeoutMS != 15000 || !cfg.IncludeTests {
		t.Fatalf("env overrides not applied: %+v", cfg)
	}

	err = ApplySets(cfg, []string{
		"deviance.min_samples=7",
		"deviance.min_confidence=0.92",
		"report.format=json",
		"rules.SYUBIL039.severity=warning",
		"rules.SYUBIL039.params.strict=true",
	})
	if err != nil {
		t.Fatalf("ApplySets: %v", err)
	}
	if cfg.Deviance.MinSamples != 7 || cfg.Deviance.MinConfidence != 0.92 || cfg.Report.Format != "json" {
		t.Fatalf("--set overrides not applied")
	}
	if cfg.RuleSeverity("SYUBIL039", "pkg/a.go") != "warning" || !cfg.Rules["SYUBIL039"].ParamBool("strict", false) {
		t.Fatalf("--set rule override not applied: %+v", cfg.Rules["SYUBIL039"])
	}
}

func TestV2LevenshteinSuggestionsAndSchemaAndDiff(t *testing.T) {
	if _, err := ForProfile("balancd"); err == nil || !strings.Contains(err.Error(), "balanced") {
		t.Fatalf("expected Levenshtein suggestion for 'balancd', got %v", err)
	}
	if _, err := ParseTOML([]byte("max_workrs = 4\n")); err == nil || !strings.Contains(err.Error(), "max_workers") {
		t.Fatalf("expected Levenshtein suggestion for 'max_workrs', got %v", err)
	}
	if _, err := ParseTOML([]byte("[devianc]\nmin_samples = 3\n")); err == nil || !strings.Contains(err.Error(), "deviance") {
		t.Fatalf("expected Levenshtein suggestion for '[devianc]', got %v", err)
	}

	// Strict validation catches unknown rule ID with typo suggestion.
	cfg := DefaultConfig()
	cfg.Rules["SYUBIL03"] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
	issues := cfg.ValidateStrict()
	if len(issues) == 0 || !strings.Contains(issues[0].String(), "SYUBIL03") {
		t.Fatalf("expected strict validation issue for SYUBIL03, got %v", issues)
	}

	// JSON Schema Draft 2020-12 must be valid JSON.
	var schema map[string]any
	if err := json.Unmarshal(JSONSchema(), &schema); err != nil {
		t.Fatalf("JSONSchema is not valid JSON: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %v", schema["$schema"])
	}

	// FormatTOML round-trip + DiffAgainst.
	strictCfg, _ := ForProfile("strict")
	balCfg, _ := ForProfile("balanced")
	diffs := strictCfg.DiffAgainst(balCfg)
	if len(diffs) == 0 {
		t.Fatal("expected non-empty diff between strict and balanced")
	}
	rendered := balCfg.FormatTOML()
	reparsed, err := ParseTOML([]byte(rendered))
	if err != nil {
		t.Fatalf("FormatTOML did not round-trip cleanly: %v\n%s", err, rendered)
	}
	if reparsed.Profile != "balanced" {
		t.Fatalf("reparsed profile = %q, want balanced", reparsed.Profile)
	}
}
