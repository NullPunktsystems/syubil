// SPDX-License-Identifier: Apache-2.0

package archcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestForbiddenImportsAndExceptions(t *testing.T) {
	files := map[string]string{
		"pkg/core/math.go": `package core
import "unsafe"
var _ = unsafe.Sizeof(0)
`,
		"pkg/core/safe/ok.go": `package safe
import "unsafe"
var _ = unsafe.Sizeof(0)
`,
	}

	opts := Options{
		Rules: ArchRules{
			Forbidden: []ForbiddenRule{
				{
					Name:       "no-unsafe",
					From:       []string{"pkg/**"},
					Import:     []string{"unsafe"},
					Exceptions: []string{"pkg/core/safe"},
					Reason:     "unsafe is restricted to pkg/core/safe",
				},
			},
		},
	}

	findings, err := CheckSources("example.com/app", files, "", opts)
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 forbidden import finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].RuleID != RuleArchBoundary || findings[0].Kind != "arch_forbidden_import" {
		t.Errorf("unexpected finding: %+v", findings[0])
	}
	if findings[0].Package != "pkg/core" {
		t.Errorf("expected violation in pkg/core, got %q", findings[0].Package)
	}
}

func TestLayerDirectionDAG(t *testing.T) {
	files := map[string]string{
		"pkg/core/core.go": `package core
import "example.com/app/pkg/ui"
var _ = ui.Version
`,
		"pkg/domain/domain.go": `package domain
import "example.com/app/pkg/core"
var _ = core.Version
`,
		"pkg/ui/ui.go": `package ui
import "example.com/app/pkg/domain"
var _ = domain.Version
`,
	}

	opts := Options{
		Rules: ArchRules{
			Layers: []Layer{
				{Name: "core", Patterns: []string{"pkg/core", "pkg/core/**"}},
				{Name: "domain", Patterns: []string{"pkg/domain/**"}},
				{Name: "ui", Patterns: []string{"pkg/ui/**"}},
			},
		},
	}

	findings, err := CheckSources("example.com/app", files, "", opts)
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 layer violation (core -> ui), got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "arch_layer_violation" {
		t.Errorf("expected arch_layer_violation, got %s", findings[0].Kind)
	}
	if !strings.Contains(findings[0].Message, "core") || !strings.Contains(findings[0].Message, "ui") {
		t.Errorf("unexpected message: %s", findings[0].Message)
	}
}

func TestHeadlessGUIIsolation(t *testing.T) {
	files := map[string]string{
		"pkg/physics/solver.go": `package physics
import "gioui.org/layout"
var _ layout.Context
`,
		"pkg/ui/view.go": `package ui
import "gioui.org/layout"
var _ layout.Context
`,
		"cmd/app/main.go": `package main
import "gioui.org/app"
var _ = app.Window{}
`,
	}

	opts := Options{
		Rules: ArchRules{
			Isolation: []IsolationRule{
				{
					Name:              "headless-gui-isolation",
					RestrictedImports: []string{"gioui.org/**"},
					AllowedImporters:  []string{"pkg/ui/**", "pkg/app", "cmd/**"},
					Reason:            "headless packages must remain CGO_ENABLED=0 and GUI-free",
				},
			},
		},
	}

	findings, err := CheckSources("example.com/cad", files, "", opts)
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 isolation violation in pkg/physics, got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "arch_isolation" || findings[0].Package != "pkg/physics" {
		t.Errorf("unexpected finding: %+v", findings[0])
	}
}

func TestCycleDetection(t *testing.T) {
	files := map[string]string{
		"pkg/a/a.go": `package a
import "example.com/cyc/pkg/b"
var _ = b.X
`,
		"pkg/b/b.go": `package b
import "example.com/cyc/pkg/c"
var _ = c.X
`,
		"pkg/c/c.go": `package c
import "example.com/cyc/pkg/a"
var _ = a.X
`,
	}

	opts := Options{
		Rules: ArchRules{
			CheckCycles: true,
		},
	}

	findings, err := CheckSources("example.com/cyc", files, "", opts)
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 deduplicated cycle finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "arch_import_cycle" {
		t.Errorf("expected arch_import_cycle, got %s", findings[0].Kind)
	}
	if !strings.Contains(findings[0].Message, "pkg/a -> pkg/b -> pkg/c -> pkg/a") {
		t.Errorf("unexpected cycle message: %s", findings[0].Message)
	}
}

func TestGoModForbidReplace(t *testing.T) {
	goMod := `module example.com/app

go 1.24

// replace example.com/commented => ../commented

replace example.com/local => ../local

replace (
	example.com/allowed => ../allowed
	example.com/bad v1.0.0 => ../bad // trailing comment
)
`
	opts := Options{
		Rules: ArchRules{
			ForbidReplace:   true,
			AllowedReplaces: []string{"example.com/allowed"},
		},
	}

	findings := CheckGoMod("go.mod", []byte(goMod), opts)
	if len(findings) != 2 {
		t.Fatalf("expected 2 go.mod replace findings, got %d: %+v", len(findings), findings)
	}
	if findings[0].Line != 7 || !strings.Contains(findings[0].Message, "example.com/local") {
		t.Errorf("unexpected first finding: %+v", findings[0])
	}
	if findings[1].Line != 11 || !strings.Contains(findings[1].Message, "example.com/bad") {
		t.Errorf("unexpected second finding: %+v", findings[1])
	}
}

func TestParseRulesTOMLAndCheckDir(t *testing.T) {
	tomlData := `
[arch]
check_cycles = true
forbid_replace = true
allowed_replaces = ["example.com/ok"]

[[arch.forbidden]]
name = "no-cgo"
from = ["pkg/**"]
import = ["C"]
reason = "pure Go only"

[[arch.layers]]
name = "core"
patterns = ["pkg/core/**"]

[[arch.layers]]
name = "app"
patterns = ["cmd/**"]

[[arch.isolation]]
name = "gui-boundary"
restricted_imports = ["gioui.org/..."]
allowed_importers = ["pkg/ui/...", "cmd/..."]
`
	rules, err := ParseRulesTOML([]byte(tomlData))
	if err != nil {
		t.Fatalf("ParseRulesTOML failed: %v", err)
	}
	if !rules.CheckCycles || !rules.ForbidReplace || len(rules.AllowedReplaces) != 1 {
		t.Fatalf("unexpected top-level arch rules: %+v", rules)
	}
	if len(rules.Forbidden) != 1 || len(rules.Layers) != 2 || len(rules.Isolation) != 1 {
		t.Fatalf("unexpected rule counts: %+v", rules)
	}

	// End-to-end CheckDir on a temporary Go module.
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg", "core"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/test\n\ngo 1.24\nreplace example.com/foo => ../foo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "core", "a.go"), []byte("package core\nimport \"gioui.org/app\"\nvar _ = app.Window{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := CheckDir(dir, Options{Rules: rules})
	if err != nil {
		t.Fatalf("CheckDir failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (gui-boundary + go.mod replace), got %d: %+v", len(findings), findings)
	}

	// Verify disablement works.
	disabled := Options{
		Disabled: map[string]bool{RuleArchBoundary: true},
		Rules:    rules,
	}
	gotDisabled, err := CheckDir(dir, disabled)
	if err != nil {
		t.Fatalf("CheckDir disabled failed: %v", err)
	}
	if len(gotDisabled) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(gotDisabled))
	}
}
