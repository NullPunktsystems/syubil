package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfilesAndDefaults(t *testing.T) {
	if len(AllRuleIDs) < 22 {
		t.Fatalf("expected >= 22 rules in AllRuleIDs, got %d", len(AllRuleIDs))
	}
	for _, name := range []string{"strict", "balanced", "fast", "ci", "security"} {
		cfg, err := ForProfile(name)
		if err != nil {
			t.Fatalf("ForProfile(%q): %v", name, err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(%q): %v", name, err)
		}
		if len(cfg.Rules) != len(AllRuleIDs) {
			t.Fatalf("profile %q should configure all %d rules, got %d", name, len(AllRuleIDs), len(cfg.Rules))
		}
	}
	if _, err := ForProfile("nonexistent"); err == nil {
		t.Fatal("expected error for unknown profile")
	}

	fast, _ := ForProfile("fast")
	if !fast.RuleEnabled("SYUBIL001", "pkg/a.go") {
		t.Fatal("fast profile must enable SYUBIL001")
	}
	if fast.RuleEnabled("SYUBIL008", "pkg/a_test.go") {
		t.Fatal("fast profile should disable SYUBIL008")
	}
	if fast.Test.Race || fast.Test.Proptest {
		t.Fatalf("fast profile should disable race/proptest: %+v", fast.Test)
	}

	sec, _ := ForProfile("security")
	for _, id := range []string{"SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL015", "SYUBIL016", "SYUBIL017", "SYUBIL018", "SYUBIL019", "SYUBIL020"} {
		if !sec.RuleEnabled(id, "pkg/a.go") || sec.RuleSeverity(id, "pkg/a.go") != "error" {
			t.Fatalf("security profile must enable %s as error", id)
		}
	}
	if sec.RuleEnabled("SYUBIL008", "pkg/a_test.go") {
		t.Fatal("security profile should disable SYUBIL008")
	}
}

func TestParseTOMLAndOverrides(t *testing.T) {
	raw := `
profile = "ci"
fail_on = "warning"
max_workers = 4
timeout_ms = 12000
cache_dir = ".custom-cache"
baseline = ".syubil-baseline.json"
include_tests = true

exclude = [
  "vendor/**",
  "**/*_generated.go",
]

[test]
race = false
repeat = 5
proptest = false
fail_fast_static = true

[rules]
SYUBIL008 = { enabled = false }
SYUBIL010 = "error"
SYUBIL014 = { enabled = true, severity = "error" }

[rules.SYUBIL006]
enabled = true
severity = "error"

[[override]]
paths = ["examples/**", "cmd/**"]
SYUBIL006 = { enabled = false }

[[override]]
paths = ["legacy/**"]
exclude = true
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML: %v", err)
	}
	if cfg.Profile != "ci" || cfg.FailOn != "warning" || cfg.MaxWorkers != 4 || cfg.TimeoutMS != 12000 {
		t.Fatalf("unexpected top-level fields: %+v", cfg)
	}
	if cfg.CacheDir != ".custom-cache" || cfg.Baseline != ".syubil-baseline.json" || !cfg.IncludeTests {
		t.Fatalf("unexpected paths/flags: %+v", cfg)
	}
	if cfg.Test.Race || cfg.Test.Repeat != 5 || cfg.Test.Proptest || !cfg.Test.FailFastStatic {
		t.Fatalf("unexpected [test] section: %+v", cfg.Test)
	}
	if !cfg.RuleEnabled("SYUBIL014", "pkg/foo.go") || cfg.RuleSeverity("SYUBIL014", "pkg/foo.go") != "error" {
		t.Fatal("SYUBIL014 should be enabled error")
	}
	if cfg.RuleEnabled("SYUBIL008", "pkg/foo.go") {
		t.Fatal("SYUBIL008 should be disabled")
	}
	if cfg.RuleSeverity("SYUBIL010", "pkg/foo.go") != "error" {
		t.Fatalf("SYUBIL010 severity = %q, want error", cfg.RuleSeverity("SYUBIL010", "pkg/foo.go"))
	}
	if !cfg.RuleEnabled("SYUBIL006", "pkg/foo.go") || cfg.RuleSeverity("SYUBIL006", "pkg/foo.go") != "error" {
		t.Fatal("SYUBIL006 should be enabled error in pkg/")
	}
	if cfg.RuleEnabled("SYUBIL006", "examples/aerospace/math.go") {
		t.Fatal("override should disable SYUBIL006 in examples/**")
	}
	if !cfg.IsExcluded("vendor/foo/bar.go") || !cfg.IsExcluded("pkg/a/x_generated.go") || !cfg.IsExcluded("legacy/old.go") {
		t.Fatal("expected vendor, _generated.go, and legacy/** to be excluded")
	}
	if cfg.IsExcluded("pkg/prover/eval.go") {
		t.Fatal("pkg/prover/eval.go should not be excluded")
	}
}

func TestTemplateRoundTripAndDiscover(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "syubil.toml")
	if err := WriteTemplate(cfgPath, false); err != nil {
		t.Fatalf("WriteTemplate: %v", err)
	}
	if err := WriteTemplate(cfgPath, false); err == nil {
		t.Fatal("expected WriteTemplate without overwrite to fail on existing file")
	}

	sub := filepath.Join(tmp, "pkg", "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, found, err := Discover(sub)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if found != cfgPath {
		t.Fatalf("found = %q, want %q", found, cfgPath)
	}
	h1 := cfg.ConfigHash()
	h2 := cfg.ConfigHash()
	if h1 == "" || h1 != h2 {
		t.Fatalf("ConfigHash not deterministic: %q vs %q", h1, h2)
	}
	cfg.FailOn = "warning"
	if cfg.ConfigHash() == h1 {
		t.Fatal("ConfigHash did not change after mutating config")
	}
}

func TestParseV07Sections(t *testing.T) {
	raw := `
profile = "balanced"

[git]
protected_branches = ["main", "release"]
allowed_branch_pattern = "^(feat|fix|chore)/[a-z0-9-]+$"
protected_path_patterns = ["^go\\.mod$", "secret\\.key$"]
min_reason_length = 16
placeholder_reasons = ["todo", "wip"]
require_stamp = true
stamp_max_age_sec = 3600
redact_patterns = ["SECRET_[0-9]+"]
log_archive_dir = ".syubil-logs"

[lineguard]
max_lines = 800
extensions = [".go", ".sh"]
exclude_paths = ["vendor/**"]
skip_generated = false

[lineguard.overrides]
"pkg/big.go" = 1200

[[lineguard.override]]
pattern = "cmd/*.go"
max_lines = 900

[secrets]
disable_builtins = false
disabled_rules = ["hex-private-key"]
allowlist_paths = ["testdata/**"]
max_file_size_bytes = 524288

[[secrets.rule]]
id = "custom-token"
description = "Custom internal token"
pattern = "TOK_[A-Z0-9]{16}"
severity = "error"

[binary_audit]
timeout_sec = 90

[[binary]]
name = "cli"
pkg = "./cmd/syubil"
trimpath = true
cgo_enabled = false
ldflags = "-s -w"
tags = ["netgo"]
required_strings = ["syubil"]
forbidden_strings = ["INTERNAL_DEV_ONLY"]
forbidden_regexes = ["debug_[0-9]+"]
check_home_path = true

[[gate.external]]
name = "doc-check"
command = "echo"
args = ["ok"]
path_regex = "\\.md$"
modes = ["verify", "full"]
timeout_sec = 30
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML v07: %v", err)
	}
	if len(cfg.Git.ProtectedBranches) != 2 || cfg.Git.MinReasonLength != 16 || cfg.Git.StampMaxAgeSec != 3600 {
		t.Fatalf("unexpected [git]: %+v", cfg.Git)
	}
	if cfg.LineGuard.MaxLines != 800 || cfg.LineGuard.SkipGenerated || len(cfg.LineGuard.Overrides) != 2 {
		t.Fatalf("unexpected [lineguard]: %+v", cfg.LineGuard)
	}
	if cfg.Secrets.MaxFileSizeBytes != 524288 || len(cfg.Secrets.CustomRules) != 1 || cfg.Secrets.CustomRules[0].ID != "custom-token" {
		t.Fatalf("unexpected [secrets]: %+v", cfg.Secrets)
	}
	if cfg.BinaryAudit.TimeoutSec != 90 || len(cfg.BinaryAudit.Targets) != 1 || cfg.BinaryAudit.Targets[0].Name != "cli" || cfg.BinaryAudit.Targets[0].CGOEnabled == nil || *cfg.BinaryAudit.Targets[0].CGOEnabled {
		t.Fatalf("unexpected [binary_audit]: %+v", cfg.BinaryAudit)
	}
	if len(cfg.ExternalGates) != 1 || cfg.ExternalGates[0].Name != "doc-check" || cfg.ExternalGates[0].TimeoutSec != 30 {
		t.Fatalf("unexpected [[gate.external]]: %+v", cfg.ExternalGates)
	}
}

func TestParseCheckAndArchSections(t *testing.T) {
	raw := `
[check]
profile = "ci"
fail_on = "error"
max_workers = 2

[arch]
check_cycles = true
forbid_replace = true
allowed_replaces = ["example.com/local"]

[baseline]
file = ".syubil-baseline.json"
ratchet = true
`
	cfg, err := ParseTOML([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTOML check+arch: %v", err)
	}
	if cfg.Profile != "ci" || cfg.FailOn != "error" || cfg.MaxWorkers != 2 {
		t.Fatalf("unexpected [check]: profile=%q fail_on=%q max_workers=%d", cfg.Profile, cfg.FailOn, cfg.MaxWorkers)
	}
	if !cfg.Arch.CheckCycles || !cfg.Arch.ForbidReplace || len(cfg.Arch.AllowedReplaces) != 1 || cfg.Arch.AllowedReplaces[0] != "example.com/local" {
		t.Fatalf("unexpected [arch]: %+v", cfg.Arch)
	}
	if cfg.Baseline != ".syubil-baseline.json" || !cfg.BaselineRatchet {
		t.Fatalf("unexpected [baseline]: file=%q ratchet=%v", cfg.Baseline, cfg.BaselineRatchet)
	}
}
