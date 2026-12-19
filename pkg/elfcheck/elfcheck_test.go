// SPDX-License-Identifier: Apache-2.0

package elfcheck

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScanBinaryBytes(t *testing.T) {
	t.Parallel()
	payload := []byte("\x7fELF\x00BUILD_2026_12_19\x00internal-debug-token\x00/home/alice/work/app.go\x00")

	target := Target{
		Pkg:              "./cmd/demo",
		RequiredStrings:  []string{"BUILD_2026_12_19", "MISSING_VERSION_STAMP"},
		ForbiddenStrings: []string{"internal-debug-token"},
		ForbiddenRegexes: []string{`debug-[a-z]+`},
		CheckHomePath:    true,
	}

	violations, err := ScanBinaryBytes(payload, target)
	if err != nil {
		t.Fatalf("ScanBinaryBytes error: %v", err)
	}
	kinds := make(map[string]bool)
	for _, v := range violations {
		kinds[v.Kind] = true
	}
	for _, want := range []string{"missing_required", "forbidden_string", "forbidden_regex", "home_path_leak"} {
		if !kinds[want] {
			t.Fatalf("expected violation kind %q, got %+v", want, violations)
		}
	}

	// Clean binary passes.
	clean := []byte("\x7fELF\x00BUILD_2026_12_19\x00clean-release-binary\x00")
	cleanTarget := Target{
		Pkg:              "./cmd/demo",
		RequiredStrings:  []string{"BUILD_2026_12_19"},
		ForbiddenStrings: []string{"internal-debug-token"},
		ForbiddenRegexes: []string{`debug-[a-z]+`},
		CheckHomePath:    true,
	}
	violations, err = ScanBinaryBytes(clean, cleanTarget)
	if err != nil {
		t.Fatalf("ScanBinaryBytes clean error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations on clean binary, got %+v", violations)
	}
}

func TestAuditEndToEndBuildAndScan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	goMod := "module example.com/elfcheckdemo\n\ngo 1.24\n"
	mainGo := `package main

import "fmt"

var buildStamp = "unset"
var forbiddenMarker = "CLEAN_RELEASE_MARKER"

func main() {
	fmt.Println(buildStamp, forbiddenMarker)
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "cmd", "demo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmd", "demo", "main.go"), []byte(mainGo), 0o644); err != nil {
		t.Fatal(err)
	}

	cgoFalse := false
	cfg := Config{
		TimeoutSec: 60,
		Targets: []Target{
			{
				Name:             "demo-pass",
				Pkg:              "./cmd/demo",
				Trimpath:         true,
				CGOEnabled:       &cgoFalse,
				LDFlags:          `-s -w -X main.buildStamp=STAMP_20261219`,
				RequiredStrings:  []string{"STAMP_20261219"},
				ForbiddenStrings: []string{"DO_NOT_SHIP_TOKEN"},
				CheckHomePath:    true,
			},
			{
				Name:             "demo-fail",
				Pkg:              "./cmd/demo",
				Trimpath:         true,
				CGOEnabled:       &cgoFalse,
				LDFlags:          `-s -w -X main.buildStamp=STAMP_20261219`,
				RequiredStrings:  []string{"STAMP_20261219"},
				ForbiddenStrings: []string{"CLEAN_RELEASE_MARKER"},
				CheckHomePath:    true,
			},
		},
	}

	res := Audit(context.Background(), dir, cfg)
	if res.Passed {
		t.Fatalf("expected overall Audit Passed=false due to demo-fail, got %+v", res)
	}
	if len(res.Targets) != 2 {
		t.Fatalf("expected 2 target results, got %d", len(res.Targets))
	}
	if !res.Targets[0].Passed {
		t.Fatalf("expected demo-pass to pass, got violations: %+v", res.Targets[0].Violations)
	}
	if res.Targets[0].BinarySizeBytes <= 0 {
		t.Fatalf("expected BinarySizeBytes > 0, got %d", res.Targets[0].BinarySizeBytes)
	}
	if res.Targets[1].Passed || len(res.Targets[1].Violations) != 1 || res.Targets[1].Violations[0].Kind != "forbidden_string" {
		t.Fatalf("expected demo-fail forbidden_string violation, got %+v", res.Targets[1])
	}
	if findings := res.ToFindings(); len(findings) != 1 {
		t.Fatalf("expected 1 report finding, got %d", len(findings))
	}
}

func TestParseTOML(t *testing.T) {
	t.Parallel()
	src := `
[binary_audit]
timeout_sec = 90

[[binary]]
name = "cli"
pkg = "./cmd/cli"
trimpath = true
cgo_enabled = false
ldflags = "-s -w -X main.version=1.0.0"
tags = ["headless", "prod"]
required_strings = ["1.0.0"]
forbidden_strings = ["INTERNAL_ONLY"]
forbidden_regexes = ['secret_[0-9]+']
check_home_path = true
`
	cfg, err := ParseTOML([]byte(src))
	if err != nil {
		t.Fatalf("ParseTOML error: %v", err)
	}
	if cfg.TimeoutSec != 90 {
		t.Fatalf("TimeoutSec = %d, want 90", cfg.TimeoutSec)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(cfg.Targets))
	}
	tgt := cfg.Targets[0]
	if tgt.Name != "cli" || tgt.Pkg != "./cmd/cli" || !tgt.Trimpath || !tgt.CheckHomePath {
		t.Fatalf("unexpected target: %+v", tgt)
	}
	if tgt.CGOEnabled == nil || *tgt.CGOEnabled {
		t.Fatalf("expected CGOEnabled=false, got %v", tgt.CGOEnabled)
	}
	if len(tgt.Tags) != 2 || len(tgt.RequiredStrings) != 1 || len(tgt.ForbiddenStrings) != 1 || len(tgt.ForbiddenRegexes) != 1 {
		t.Fatalf("unexpected arrays in target: %+v", tgt)
	}
}
