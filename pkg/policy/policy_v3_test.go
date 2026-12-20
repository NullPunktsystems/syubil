// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicyV3PresetsAndStarter(t *testing.T) {
	expected := []string{
		"preset:nullpunkt",
		"preset:web-api",
		"preset:systems-cgo",
		"preset:zero-boilerplate",
	}
	for _, name := range expected {
		p, ok := BuiltinPreset(name)
		if !ok {
			t.Fatalf("missing built-in v3 preset %q", name)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("preset %q failed validation: %v", name, err)
		}
		if len(p.ActiveRules()) == 0 {
			t.Fatalf("preset %q has 0 active rules", name)
		}
	}

	starter := StarterV3JSON(nil)
	p, err := Parse(starter)
	if err != nil {
		t.Fatalf("StarterV3JSON parse failed: %v", err)
	}
	if p.Version != SupportedVersionV3 {
		t.Fatalf("StarterV3JSON version = %q, want %q", p.Version, SupportedVersionV3)
	}

	// Reject v3 fields when version == "2".
	badV2 := `{"version":"2","must_follow":[{"id":"m1","first_func":"Lock","then_func":"Unlock"}]}`
	if _, err := Parse([]byte(badV2)); err == nil || !strings.Contains(err.Error(), `version": "3"`) {
		t.Fatalf("expected version 3 error for v3 fields in v2 policy, got %v", err)
	}

	// Verify JSONSchema is valid JSON and includes v3.
	var sch map[string]any
	if err := json.Unmarshal(JSONSchema(), &sch); err != nil {
		t.Fatalf("policy JSONSchema invalid: %v", err)
	}
	props := sch["properties"].(map[string]any)
	for _, key := range []string{"custom_typestates", "custom_taint", "must_follow", "forbid_ast_patterns"} {
		if _, ok := props[key]; !ok {
			t.Fatalf("policy JSONSchema missing v3 property %q", key)
		}
	}
}

func TestPolicyV3MustFollowAndASTPatternsAndTypestateAndTaint(t *testing.T) {
	tmp := t.TempDir()
	src := `package sample

import "sync"

func badLock(mu *sync.Mutex) {
	mu.Lock()
}

func goodLock(mu *sync.Mutex) {
	mu.Lock()
	defer mu.Unlock()
}

func badLoopDefer(items []int, closeFn func()) {
	for range items {
		defer closeFn()
	}
}

func badEmptyBranch(x int) {
	if x > 0 {
	}
}

func badTypestate(c *Conn) {
	c.Acquire()
}

func badTaint(r Req) {
	v := r.FormValue("cmd")
	execCommand(v)
}

func goodTaint(r Req) {
	v := sanitize(r.FormValue("cmd"))
	execCommand(v)
}
`
	if err := os.WriteFile(filepath.Join(tmp, "sample.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	rawPolicy := `{
  "version": "3",
  "must_follow": [
    {
      "id": "lock-unlock",
      "first_func": "Lock",
      "then_func": "Unlock",
      "severity": "error"
    }
  ],
  "forbid_ast_patterns": [
    {
      "id": "no-defer-loop",
      "pattern": "defer_in_loop",
      "severity": "error"
    },
    {
      "id": "no-empty-if",
      "pattern": "empty_branch",
      "severity": "warning"
    }
  ],
  "custom_typestates": [
    {
      "id": "conn-acquire-release",
      "acquire": "Acquire",
      "release": "Release",
      "severity": "error"
    }
  ],
  "custom_taint": [
    {
      "id": "form-to-exec",
      "sources": ["r.FormValue"],
      "sinks": ["execCommand"],
      "sanitizers": ["sanitize"],
      "severity": "error"
    }
  ]
}`
	pol, err := Parse([]byte(rawPolicy))
	if err != nil {
		t.Fatalf("Parse v3 policy: %v", err)
	}

	findings, err := CheckDir(tmp, pol)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}

	gotKinds := make(map[string]int)
	for _, f := range findings {
		gotKinds[f.Kind]++
	}
	wantKinds := []string{
		"must_follow:lock-unlock",
		"forbid_ast_pattern:no-defer-loop",
		"forbid_ast_pattern:no-empty-if",
		"custom_typestate:conn-acquire-release",
		"custom_taint:form-to-exec",
	}
	for _, wk := range wantKinds {
		if gotKinds[wk] != 1 {
			t.Errorf("kind %q count = %d, want 1 (all findings: %+v)", wk, gotKinds[wk], findings)
		}
	}
}
