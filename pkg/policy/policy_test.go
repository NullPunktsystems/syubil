// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func writeTestFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
}

func TestStarterJSONValid(t *testing.T) {
	p, err := Parse(StarterJSON())
	if err != nil {
		t.Fatalf("StarterJSON failed Parse: %v", err)
	}
	if p.Version != SupportedVersion {
		t.Fatalf("version = %q, want %q", p.Version, SupportedVersion)
	}
	if len(AllRuleIDs()) != 1 || AllRuleIDs()[0] != RulePolicy {
		t.Fatalf("AllRuleIDs = %v, want [%s]", AllRuleIDs(), RulePolicy)
	}
}

func TestParseAndValidateRejections(t *testing.T) {
	cases := []struct {
		name string
		json string
		want string
	}{
		{
			name: "empty input",
			json: "   ",
			want: "empty JSON",
		},
		{
			name: "unknown field",
			json: `{"version":"1","unknown_section":[]}`,
			want: "unknown field",
		},
		{
			name: "trailing data",
			json: `{"version":"1"} {"extra":true}`,
			want: "trailing",
		},
		{
			name: "bad version",
			json: `{"version":"99"}`,
			want: "unsupported version",
		},
		{
			name: "invalid regex",
			json: `{"version":"1","forbid_patterns":[{"id":"bad-re","regex":"[unclosed"}]}`,
			want: "invalid regex",
		},
		{
			name: "duplicate rule id",
			json: `{"version":"1","forbid_calls":[{"id":"dup","func":"panic"}],"forbid_patterns":[{"id":"dup","regex":"foo"}]}`,
			want: "duplicate rule id",
		},
		{
			name: "import rule without allow_only or forbid",
			json: `{"version":"1","import_rules":[{"id":"empty-imp"}]}`,
			want: "allow_only or forbid",
		},
		{
			name: "forbid_call missing func",
			json: `{"version":"1","forbid_calls":[{"id":"no-fn","pkg":"fmt"}]}`,
			want: "func is required",
		},
		{
			name: "file_rule without constraints",
			json: `{"version":"1","file_rules":[{"id":"empty-file"}]}`,
			want: "at least one file constraint",
		},
		{
			name: "invalid severity",
			json: `{"version":"1","forbid_calls":[{"id":"bad-sev","func":"panic","severity":"critical"}]}`,
			want: "invalid severity",
		},
		{
			name: "duplicate layer",
			json: `{"version":"1","layer_dag":{"layers":["pkg/a","pkg/a"]}}`,
			want: "duplicate layer",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.json))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestLoadDirAutoDetect(t *testing.T) {
	dir := t.TempDir()

	// Missing syubil.rules.json -> (nil, nil).
	p, err := LoadDir(dir)
	if err != nil || p != nil {
		t.Fatalf("LoadDir on empty dir = (%v, %v), want (nil, nil)", p, err)
	}

	// Present and valid.
	if err := os.WriteFile(filepath.Join(dir, DefaultFilename), StarterJSON(), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err = LoadDir(dir)
	if err != nil || p == nil {
		t.Fatalf("LoadDir with StarterJSON = (%v, %v), want valid policy", p, err)
	}

	// Malformed JSON -> error.
	if err := os.WriteFile(filepath.Join(dir, DefaultFilename), []byte(`{"version":"99"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("expected error for invalid syubil.rules.json, got nil")
	}
}

func TestImportRulesAllowOnlyAndForbid(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.24\n",
		"internal/ui/stkui/good.go": `package stkui

import (
	"fmt"
	"github.com/NullPunktsystems/santokki/stk"
)

func Good() { fmt.Println(stk.Version) }
`,
		"internal/ui/stkui/bad.go": `package stkui

import (
	"github.com/NullPunktsystems/santokki/stk"
	"github.com/NullPunktsystems/santokki/internal/renderer"
	"github.com/NullPunktsystems/santokki/stk/subpkg"
)

func Bad() { _ = stk.Version; _ = renderer.X; _ = subpkg.Y }
`,
		"internal/ui/stkui/exempt_test.go": `package stkui

import "github.com/NullPunktsystems/santokki/internal/renderer"

func TestExempt() { _ = renderer.X }
`,
		"pkg/pure/only_stdlib.go": `package pure

import (
	"math"
	"os"
)

func Calc() float64 { _ = os.Args; return math.Pi }
`,
	})

	p, err := Parse([]byte(`{
  "version": "1",
  "import_rules": [
    {
      "id": "stkui-stk-only",
      "scope_globs": ["internal/ui/stkui/**"],
      "allow_only": ["github.com/NullPunktsystems/santokki/stk"],
      "forbid": ["github.com/NullPunktsystems/santokki/**"],
      "except_globs": ["**/*_test.go"],
      "message": "stkui may only import santokki/stk",
      "severity": "error"
    },
    {
      "id": "pure-math-only",
      "scope_globs": ["pkg/pure/**"],
      "allow_only": ["math", "math/**"],
      "message": "pkg/pure may only import math packages",
      "severity": "error"
    }
  ]
}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings, err := CheckDir(dir, p)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3:\n%#v", len(findings), findings)
	}

	// Expect 2 violations in internal/ui/stkui/bad.go and 1 in pkg/pure/only_stdlib.go.
	if findings[0].File != "internal/ui/stkui/bad.go" || !strings.Contains(findings[0].Message, "internal/renderer") {
		t.Errorf("finding[0] = %+v", findings[0])
	}
	if findings[1].File != "internal/ui/stkui/bad.go" || !strings.Contains(findings[1].Message, "stk/subpkg") {
		t.Errorf("finding[1] = %+v", findings[1])
	}
	if findings[2].File != "pkg/pure/only_stdlib.go" || !strings.Contains(findings[2].Message, `"os"`) {
		t.Errorf("finding[2] = %+v", findings[2])
	}
	for _, f := range findings {
		if f.RuleID != RulePolicy || f.Status != report.StatusFailed || f.Severity != report.SeverityError {
			t.Errorf("unexpected metadata: %+v", f)
		}
	}
}

func TestForbidCallsASTVerification(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.24\n",
		"pkg/core/bad.go": `package core

import (
	f "fmt"
	"os"
)

func Bad() {
	f.Println("hi")
	os.Exit(1)
	panic("boom")
}
`,
		"pkg/core/shadow.go": `package core

import "fmt"

type printer struct{}
func (printer) Println(string) {}

func CleanShadow() {
	fmt := printer{}
	fmt.Println("shadowed local var must not trigger")
}
`,
		"pkg/core/bad_test.go": `package core

import "time"

func TestSlow() {
	time.Sleep(time.Millisecond)
	panic("allowed in test")
}
`,
		"cmd/app/main.go": `package main

import "os"

func main() {
	os.Exit(0)
}
`,
	})

	p, err := Parse([]byte(`{
  "version": "1",
  "forbid_calls": [
    {
      "id": "no-fmt-println",
      "scope_globs": ["pkg/**"],
      "pkg": "fmt",
      "func": "Println",
      "severity": "warning"
    },
    {
      "id": "no-time-sleep-tests",
      "scope_globs": ["*_test.go"],
      "pkg": "time",
      "func": "Sleep",
      "severity": "error"
    },
    {
      "id": "no-os-exit-outside-cmd",
      "scope_globs": ["**/*.go"],
      "except_globs": ["cmd/**"],
      "pkg": "os",
      "func": "Exit",
      "severity": "error"
    },
    {
      "id": "no-panic-prod",
      "scope_globs": ["**/*.go"],
      "except_globs": ["*_test.go"],
      "func": "panic",
      "severity": "error"
    }
  ]
}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings, err := CheckDir(dir, p)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 4 {
		t.Fatalf("got %d findings, want 4:\n%#v", len(findings), findings)
	}

	// Verify exact 4 catches and zero false positives on shadow.go or cmd/app/main.go.
	wantKinds := map[string]bool{
		"forbid_call:no-fmt-println":         false,
		"forbid_call:no-os-exit-outside-cmd": false,
		"forbid_call:no-panic-prod":          false,
		"forbid_call:no-time-sleep-tests":    false,
	}
	for _, f := range findings {
		if f.File == "pkg/core/shadow.go" || f.File == "cmd/app/main.go" {
			t.Errorf("unexpected false positive in %s: %+v", f.File, f)
		}
		if _, ok := wantKinds[f.Kind]; ok {
			wantKinds[f.Kind] = true
		}
	}
	for k, seen := range wantKinds {
		if !seen {
			t.Errorf("missing expected finding kind %s", k)
		}
	}
}

func TestForbidPatterns(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod":            "module example.com/app\n\ngo 1.24\n\nreplace example.com/x => ../x\n",
		"docs/README.md":    "Clean line.\nBad em-dash \u2014 here.\n",
		"docs/exempt.md":    "Allowed em-dash \u2014 in exempt file.\n",
		"docs/clean.md":     "Completely clean documentation.\n",
		"assets/binary.dat": "prefix\x00\u2014binary",
	})

	p, err := Parse([]byte(`{
  "version": "1",
  "forbid_patterns": [
    {
      "id": "no-em-dash",
      "file_globs": ["*.md", "assets/**"],
      "except_globs": ["docs/exempt.md"],
      "regex": "\u2014",
      "message": "Do not use em-dashes in docs.",
      "severity": "warning"
    },
    {
      "id": "no-replace",
      "file_globs": ["go.mod"],
      "regex": "^\\s*replace\\s+",
      "message": "No local replace directives.",
      "severity": "error"
    }
  ]
}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings, err := CheckDir(dir, p)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2:\n%#v", len(findings), findings)
	}
	if findings[0].File != "docs/README.md" || findings[0].Line != 2 {
		t.Errorf("finding[0] = %+v", findings[0])
	}
	if findings[1].File != "go.mod" || findings[1].Line != 5 {
		t.Errorf("finding[1] = %+v", findings[1])
	}
}

func TestFileRulesHeaderLimitsAndContracts(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"pkg/crit/clean.go": `//go:build linux

// SPDX-License-Identifier: Apache-2.0

package crit

//syubil:requires x > 0
func Safe(x int) int {
	return x + 1
}

func helper(x int) int {
	return x
}
`,
		"pkg/crit/clean_test.go": `// SPDX-License-Identifier: Apache-2.0

package crit

func TestSafe() {
	_ = Safe(1)
}
`,
		"pkg/crit/violations.go": `package crit

func MissingContractAndTooLong(x int) int {
	a := x + 1
	b := a + 1
	c := b + 1
	d := c + 1
	e := d + 1
	return e
}
`,
	})

	p, err := Parse([]byte(`{
  "version": "1",
  "file_rules": [
    {
      "id": "crit-standards",
      "file_globs": ["pkg/crit/**/*.go"],
      "max_lines": 8,
      "max_func_lines": 6,
      "require_header": "// SPDX-License-Identifier: Apache-2.0",
      "require_contracts_on_exported": true,
      "severity": "error"
    }
  ]
}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings, err := CheckDir(dir, p)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}

	// clean.go has 14 lines (> 8) so 1 finding there; clean_test.go has 7 lines (0 findings);
	// violations.go triggers: missing header, max_lines (10 > 8), max_func_lines (8 > 6), missing contract = 4 findings.
	var violFindings []report.Finding
	for _, f := range findings {
		if f.File == "pkg/crit/clean_test.go" {
			t.Errorf("unexpected finding in clean_test.go: %+v", f)
		}
		if f.File == "pkg/crit/violations.go" {
			violFindings = append(violFindings, f)
		}
	}
	if len(violFindings) != 4 {
		t.Fatalf("got %d findings in violations.go, want 4:\n%#v", len(violFindings), violFindings)
	}
}

func TestLayerDAGOrderAndCycles(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/dag\n\ngo 1.24\n",
		"pkg/math/vec/vec.go": `package vec

import "example.com/dag/pkg/geom"

func BadUpward() { _ = geom.Area }
`,
		"pkg/geom/geom.go": `package geom

import "example.com/dag/pkg/math/vec"

var Area = 1.0
func Use() { vec.BadUpward() }
`,
		"pkg/render/render.go": `package render

import "example.com/dag/pkg/geom"

func Draw() float64 { return geom.Area }
`,
	})

	p, err := Parse([]byte(`{
  "version": "1",
  "layer_dag": {
    "layers": ["pkg/math", "pkg/geom", "pkg/render"],
    "forbid_cycles": true,
    "severity": "error"
  }
}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	findings, err := CheckDir(dir, p)
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}

	var sawLayerOrder, sawCycle bool
	for _, f := range findings {
		switch f.Kind {
		case "layer_dag:layer_order":
			sawLayerOrder = true
		case "layer_dag:cycle":
			sawCycle = true
		}
	}
	if !sawLayerOrder {
		t.Errorf("expected layer_dag:layer_order finding, got %+v", findings)
	}
	if !sawCycle {
		t.Errorf("expected layer_dag:cycle finding, got %+v", findings)
	}
}

func TestCleanRepoZeroFalsePositivesAndConcurrentSafe(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, map[string]string{
		"go.mod": "module example.com/clean\n\ngo 1.24\n",
		"pkg/core/core.go": `// SPDX-License-Identifier: Apache-2.0

package core

//syubil:ensures res >= 0
func Abs(x int) (res int) {
	if x < 0 {
		return -x
	}
	return x
}
`,
		"pkg/service/svc.go": `// SPDX-License-Identifier: Apache-2.0

package service

import "example.com/clean/pkg/core"

//syubil:ensures res >= 0
func Run(x int) (res int) {
	return core.Abs(x)
}
`,
		"cmd/app/main.go": `// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"

	"example.com/clean/pkg/service"
)

func main() {
	if service.Run(-1) != 1 {
		os.Exit(1)
	}
}
`,
	})

	p, err := Parse(StarterJSON())
	if err != nil {
		t.Fatalf("Parse StarterJSON: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			findings, err := CheckDir(dir, p)
			if err != nil {
				t.Errorf("CheckDir error: %v", err)
				return
			}
			if len(findings) != 0 {
				t.Errorf("expected 0 findings on clean repo, got %d: %+v", len(findings), findings)
			}
		}()
	}
	wg.Wait()
}
