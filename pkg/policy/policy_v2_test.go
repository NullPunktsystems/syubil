// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyV2StarterAndSchema(t *testing.T) {
	p, err := Parse(StarterV2JSON(nil))
	if err != nil {
		t.Fatalf("StarterV2JSON failed Parse: %v", err)
	}
	if p.Version != SupportedVersionV2 {
		t.Fatalf("version = %q, want %q", p.Version, SupportedVersionV2)
	}
	if len(p.ActiveRules()) == 0 {
		t.Fatal("expected active rules from StarterV2JSON")
	}

	var schemaDoc map[string]any
	if err := json.Unmarshal(JSONSchema(), &schemaDoc); err != nil {
		t.Fatalf("JSONSchema invalid JSON: %v", err)
	}
	if schemaDoc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatalf("unexpected $schema: %v", schemaDoc["$schema"])
	}
}

func TestPolicyV2ExtendsPresetsAndOverride(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/test\n\ngo 1.24\n",
		"base.rules.json": `{
			"version": "2",
			"extends": ["preset:go-strict", "preset:zero-cgo"],
			"forbid_types": [{
				"id": "no-any",
				"scope_globs": ["pkg/**"],
				"types": ["any"],
				"message": "avoid any",
				"autofix_hint": "Use a concrete type or generic constraint.",
				"severity": "error"
			}]
		}`,
		"syubil.rules.json": `{
			"version": "2",
			"extends": ["./base.rules.json", "preset:security-hardened"],
			"forbid_types": [{
				"id": "no-any",
				"scope_globs": ["pkg/**"],
				"exempt_globs": ["pkg/exempt.go"],
				"types": ["any"],
				"message": "avoid any (overridden)",
				"autofix_hint": "Use typed structs.",
				"severity": "warning"
			}]
		}`,
		"pkg/bad.go": `package pkg

import (
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"unsafe"
)

func init() { _ = unsafe.Sizeof(0) }
func Bad(x any) int {
	fmt.Println(x, http.DefaultClient, rand.Int())
	os.Exit(1)
	panic("boom")
}
`,
		"pkg/exempt.go": `package pkg

func Allowed(x any) any { return x }
`,
	})

	pol, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if pol == nil {
		t.Fatal("expected non-nil policy")
	}

	exp, ok := pol.ExplainRule("no-any")
	if !ok {
		t.Fatal("expected ExplainRule(no-any) to succeed")
	}
	if exp.Severity != "warning" || exp.AutofixHint != "Use typed structs." {
		t.Fatalf("override not applied: %+v", exp)
	}
	if len(exp.Chain) < 2 {
		t.Fatalf("expected multi-step provenance chain, got %v", exp.Chain)
	}

	findings, err := CheckDir(dir, pol)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	kinds := make(map[string]int)
	for _, f := range findings {
		kinds[f.Kind]++
		if f.File == "pkg/exempt.go" && f.Kind == "forbid_type:no-any" {
			t.Fatalf("exempt file should not trigger no-any: %+v", f)
		}
	}
	for _, wantKind := range []string{
		"forbid_call:go-strict:no-os-exit-in-pkg",
		"forbid_call:go-strict:no-panic-in-lib",
		"forbid_call:go-strict:no-fmt-print-in-pkg",
		"naming_rule:go-strict:no-init-funcs",
		"import_rule:zero-cgo:no-unsafe",
		"import_rule:security:no-math-rand",
		"forbid_pattern:security:no-http-default-client",
		"forbid_type:no-any",
	} {
		if kinds[wantKind] == 0 {
			t.Errorf("missing expected finding kind %q; got %v", wantKind, kinds)
		}
	}
}

func TestPolicyV2ExtendsCycleGuard(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"a.json": `{"version":"2","extends":["./b.json"]}`,
		"b.json": `{"version":"2","extends":["./a.json"]}`,
	})
	_, err := LoadFile(filepath.Join(dir, "a.json"))
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
}

func TestPolicyV2AllNewRuleFamilies(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/v2test\n\ngo 1.24\n",
		"pkg/util/api_handler.go": `package util

import "errors"

var BadErr = errors.New("bad")

type SecretConfig struct {
	Password string ` + "`json:\"password\"`" + `
	Public   string
	Val      float32
}

//go:linkname foo bar
//nolint
//nolint:errcheck // explicit reason allowed
func Deep(a, b, c, d int) int {
	if a > 0 {
		if b > 0 {
			if c > 0 {
				return a + b + c + d
			}
		}
	}
	return 0
}
`,
	})

	raw := `{
		"version": "2",
		"forbid_types": [
			{"id": "no-f32", "scope_globs": ["pkg/**"], "types": ["float32"], "contexts": ["field"], "severity": "error"}
		],
		"require_patterns": [
			{"id": "handler-auth", "file_globs": ["**/*_handler.go"], "regex": "RequireAuth\\(", "severity": "error"}
		],
		"required_files": [
			{"id": "need-license", "paths": ["LICENSE"], "severity": "error"}
		],
		"naming_rules": [
			{"id": "err-prefix", "scope_globs": ["pkg/**"], "target": "error", "pattern": "^Err[A-Z]", "severity": "error"},
			{"id": "no-util-pkg", "scope_globs": ["pkg/**"], "target": "package", "forbid_names": ["util"], "severity": "error"}
		],
		"doc_rules": [
			{"id": "doc-exported", "scope_globs": ["pkg/**"], "require_package_doc": true, "require_exported_funcs": true, "require_exported_types": true, "severity": "warning"}
		],
		"complexity_limits": [
			{"id": "tight-limits", "scope_globs": ["pkg/**"], "max_params": 3, "max_nesting": 2, "max_cyclomatic": 3, "severity": "warning"}
		],
		"struct_tag_rules": [
			{"id": "redact-secrets", "scope_globs": ["pkg/**"], "field_regex": "(?i)password", "require_tag_value": {"json": "-"}, "severity": "error"},
			{"id": "dto-json-tags", "scope_globs": ["pkg/**"], "struct_regex": "Config$", "exported_only": true, "require_tags": ["json"], "severity": "warning"}
		],
		"forbid_directives": [
			{"id": "no-linkname", "scope_globs": ["pkg/**"], "directives": ["go:linkname"], "severity": "error"},
			{"id": "nolint-reason", "scope_globs": ["pkg/**"], "directives": ["nolint"], "require_reason": true, "severity": "warning"}
		]
	}`

	pol, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse v2: %v", err)
	}
	findings, err := CheckDir(dir, pol)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}

	kinds := make(map[string]int)
	for _, f := range findings {
		kinds[f.Kind]++
	}
	want := []string{
		"forbid_type:no-f32",
		"require_pattern:handler-auth",
		"required_file:need-license",
		"naming_rule:err-prefix",
		"naming_rule:no-util-pkg",
		"doc_rule:doc-exported",
		"complexity:tight-limits",
		"struct_tag:redact-secrets",
		"struct_tag:dto-json-tags",
		"forbid_directive:no-linkname",
		"forbid_directive:nolint-reason",
	}
	for _, k := range want {
		if kinds[k] == 0 {
			t.Errorf("missing expected finding kind %q; got %v", k, kinds)
		}
	}
	// Ensure the reasoned //nolint:errcheck // explicit reason allowed was NOT flagged.
	if kinds["forbid_directive:nolint-reason"] != 1 {
		t.Errorf("expected exactly 1 bare nolint finding, got %d", kinds["forbid_directive:nolint-reason"])
	}
}

func TestPolicyV1RejectsV2Fields(t *testing.T) {
	_, err := Parse([]byte(`{"version":"1","extends":["preset:go-strict"]}`))
	if err == nil || !strings.Contains(err.Error(), `"version": "2"`) {
		t.Fatalf("expected version 2 requirement error, got %v", err)
	}
}
