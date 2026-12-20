// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestV010ProfileMatrix(t *testing.T) {
	expectedProfiles := []string{
		"balanced", "strict", "fast", "ci", "security",
		"zero-test", "aerospace", "microservice", "library",
	}
	seenHashes := make(map[string]string, len(expectedProfiles))
	balancedCfg, err := ForProfile("balanced")
	if err != nil {
		t.Fatalf("ForProfile(balanced): %v", err)
	}

	for _, name := range expectedProfiles {
		t.Run(name, func(t *testing.T) {
			cfg, err := ForProfile(name)
			if err != nil {
				t.Fatalf("ForProfile(%q): %v", name, err)
			}
			if cfg.Profile != name {
				t.Fatalf("Profile = %q, want %q", cfg.Profile, name)
			}
			if len(cfg.Rules) != 40 {
				t.Fatalf("len(Rules) = %d, want 40", len(cfg.Rules))
			}
			for _, id := range AllRuleIDs {
				if _, ok := cfg.Rules[id]; !ok {
					t.Errorf("profile %q missing rule %s", name, id)
				}
			}
			if issues := cfg.ValidateStrict(); len(issues) > 0 {
				t.Fatalf("ValidateStrict(%q) issues: %v", name, issues)
			}

			// Deterministic ConfigHash & distinct across profiles.
			h1 := cfg.ConfigHash()
			h2 := cfg.ConfigHash()
			if h1 == "" || h1 != h2 {
				t.Fatalf("ConfigHash non-deterministic: %q vs %q", h1, h2)
			}
			if prev, dup := seenHashes[h1]; dup {
				t.Fatalf("profile %q collides ConfigHash with %q (%s)", name, prev, h1)
			}
			seenHashes[h1] = name

			// FormatTOML round-trip must parse cleanly and pass strict validation.
			rendered := cfg.FormatTOML()
			reparsed, err := ParseTOML([]byte(rendered))
			if err != nil {
				t.Fatalf("FormatTOML round-trip failed for %q: %v", name, err)
			}
			if issues := reparsed.ValidateStrict(); len(issues) > 0 {
				t.Fatalf("reparsed %q failed ValidateStrict: %v", name, issues)
			}

			// DiffAgainst balanced: empty for balanced, non-empty for every other profile.
			diffs := cfg.DiffAgainst(balancedCfg)
			if name == "balanced" && len(diffs) != 0 {
				t.Fatalf("balanced diff against itself should be empty, got %d", len(diffs))
			}
			if name != "balanced" && len(diffs) == 0 {
				t.Fatalf("profile %q diff against balanced should be non-empty", name)
			}
		})
	}
}

func TestV010ExtendsMultiLevelAndDepthAndCycles(t *testing.T) {
	tmp := t.TempDir()

	// 3-level chain: preset:strict -> org.toml -> team.toml -> syubil.toml
	orgPath := filepath.Join(tmp, "org.toml")
	teamPath := filepath.Join(tmp, "team.toml")
	appPath := filepath.Join(tmp, "syubil.toml")

	_ = os.WriteFile(orgPath, []byte(`
extends = ["preset:strict"]
max_workers = 4

[deviance]
min_samples = 5
min_confidence = 0.85
`), 0o644)

	_ = os.WriteFile(teamPath, []byte(`
extends = ["org.toml"]
fail_on = "error"

[deviance]
min_samples = 4

[lsp]
debounce_ms = 120
`), 0o644)

	_ = os.WriteFile(appPath, []byte(`
extends = ["team.toml"]
timeout_ms = 45000

[workspace]
members = ["syubil", "trace"]
`), 0o644)

	cfg, err := LoadFile(appPath)
	if err != nil {
		t.Fatalf("LoadFile 3-level extends: %v", err)
	}
	if !cfg.Prover.StrictContracts {
		t.Fatal("expected Prover.StrictContracts=true inherited from preset:strict")
	}
	if cfg.MaxWorkers != 4 || cfg.FailOn != "error" || cfg.TimeoutMS != 45000 {
		t.Fatalf("unexpected inherited top-level fields: workers=%d fail_on=%q timeout=%d", cfg.MaxWorkers, cfg.FailOn, cfg.TimeoutMS)
	}
	if cfg.Deviance.MinSamples != 4 || cfg.Deviance.MinConfidence != 0.85 {
		t.Fatalf("unexpected inherited [deviance]: %+v", cfg.Deviance)
	}
	if cfg.LSP.DebounceMS != 120 || len(cfg.Workspace.Members) != 2 {
		t.Fatalf("unexpected inherited [lsp]/[workspace]: %+v %+v", cfg.LSP, cfg.Workspace)
	}

	// Transitive 3-node cycle: c1 -> c2 -> c3 -> c1.
	c1 := filepath.Join(tmp, "c1.toml")
	c2 := filepath.Join(tmp, "c2.toml")
	c3 := filepath.Join(tmp, "c3.toml")
	_ = os.WriteFile(c1, []byte("extends = [\"c2.toml\"]\n"), 0o644)
	_ = os.WriteFile(c2, []byte("extends = [\"c3.toml\"]\n"), 0o644)
	_ = os.WriteFile(c3, []byte("extends = [\"c1.toml\"]\n"), 0o644)
	if _, err := LoadFile(c1); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected 3-node cycle error, got %v", err)
	}

	// Depth > MaxExtendsDepth rejection.
	for i := 0; i <= MaxExtendsDepth+2; i++ {
		p := filepath.Join(tmp, fmt.Sprintf("d%d.toml", i))
		if i == MaxExtendsDepth+2 {
			_ = os.WriteFile(p, []byte("profile = \"balanced\"\n"), 0o644)
		} else {
			_ = os.WriteFile(p, []byte(fmt.Sprintf("extends = [\"d%d.toml\"]\n", i+1)), 0o644)
		}
	}
	if _, err := LoadFile(filepath.Join(tmp, "d0.toml")); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected max extends depth error, got %v", err)
	}
}

func TestV010JSONSchemaCompleteness(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(JSONSchema(), &schema); err != nil {
		t.Fatalf("JSONSchema invalid JSON: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %v", schema["$schema"])
	}

	defs := schema["$defs"].(map[string]any)
	profDef := defs["profile"].(map[string]any)
	enumVals := profDef["enum"].([]any)
	if len(enumVals) != 9 {
		t.Fatalf("schema profile enum has %d entries, want 9: %v", len(enumVals), enumVals)
	}

	props := schema["properties"].(map[string]any)
	requiredSections := []string{
		"extends", "profile", "rules", "override", "test",
		"autotest", "perf", "prover", "deviance", "typestate",
		"taint", "diff", "fuzz", "mutate", "report", "verify",
		"suppress", "workspace", "lsp",
	}
	for _, sec := range requiredSections {
		if _, ok := props[sec]; !ok {
			t.Errorf("JSONSchema missing property %q", sec)
		}
	}
}

func TestV010LevenshteinTypoMatrix(t *testing.T) {
	cases := []struct {
		name string
		toml string
		want string
	}{
		{"top_level_key", "fail_onn = \"error\"\n", "fail_on"},
		{"section_name", "[typestat]\nenabled = true\n", "typestate"},
		{"array_table", "[[taint.rul]]\nid = \"x\"\n", "taint.rule"},
		{"deviance_key", "[deviance]\nmin_sampls = 3\n", "min_samples"},
		{"rule_field", "[rules.SYUBIL001]\nseverty = \"error\"\n", "severity"},
		{"profile_typo", "profile = \"microservic\"\n", "microservice"},
		{"report_format", "[report]\nformat = \"sari\"\n", "sarif"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTOML([]byte(tc.toml))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q did not suggest %q", err.Error(), tc.want)
			}
		})
	}
}

func TestV010SuppressionMatrix(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Suppress = SuppressConfig{
		RequireReason: true,
		ForbidRules:   []string{"SYUBIL014", "SYUBIL016"},
		MaxPerFile:    3,
		ReportUnused:  true,
	}

	src := `package demo
//syubil:ignore SYUBIL001,SYUBIL004 reason="bounds proved by caller"
func f(a []int, i int) int { return a[i] / i }
//syubil:ignore SYUBIL039 -- intentional cutset
func g(s string) string { return s }
//syubil:ignore SYUBIL014 reason="trying to bypass crypto check"
func h() {}
`
	findings := []report.Finding{
		{RuleID: "SYUBIL001", File: "demo.go", Line: 3},
		{RuleID: "SYUBIL004", File: "demo.go", Line: 3},
		{RuleID: "SYUBIL039", File: "demo.go", Line: 5},
		{RuleID: "SYUBIL014", File: "demo.go", Line: 7},
	}

	kept, violations := cfg.ApplySuppressions(findings, map[string][]byte{"demo.go": []byte(src)})
	// SYUBIL001, SYUBIL004, SYUBIL039 suppressed; SYUBIL014 is forbidden so it stays in kept.
	if len(kept) != 1 || kept[0].RuleID != "SYUBIL014" {
		t.Fatalf("expected only SYUBIL014 kept, got %+v", kept)
	}
	foundForbidden := false
	for _, v := range violations {
		if v.Kind == "suppress_forbidden_rule" {
			foundForbidden = true
		}
	}
	if !foundForbidden {
		t.Fatalf("expected suppress_forbidden_rule violation, got %+v", violations)
	}
}
