// SPDX-License-Identifier: Apache-2.0

package depcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoModLocalReplaceAndVersionHygiene(t *testing.T) {
	goMod := `module example.com/app

go 1.19
toolchain go1.18.10

replace example.com/local => ../local-pkg
replace example.com/oklocal => ../ok-pkg
replace example.com/remote v1.0.0 => example.com/fork v1.0.1
`
	opts := DefaultOptions()
	opts.AllowLocalReplace = []string{"example.com/oklocal"}

	findings := CheckGoMod("go.mod", []byte(goMod), opts)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (local replace, outdated go 1.19, toolchain mismatch), got %d: %+v", len(findings), findings)
	}
	kinds := map[string]bool{}
	for _, f := range findings {
		if f.RuleID != RuleDepHygiene {
			t.Errorf("expected RuleID %s, got %s", RuleDepHygiene, f.RuleID)
		}
		kinds[f.Kind] = true
	}
	for _, want := range []string{"dep_local_replace", "dep_go_version", "dep_toolchain_mismatch"} {
		if !kinds[want] {
			t.Errorf("missing expected finding kind %q in %+v", want, findings)
		}
	}
}

func TestGoSumIntegrity(t *testing.T) {
	goMod := `module example.com/app

go 1.24

require (
	example.com/a v1.2.3
	example.com/b v0.4.0
)
`
	// Missing go.sum entirely.
	missing := CheckGoSum("go.sum", []byte(goMod), nil, false, DefaultOptions())
	if len(missing) != 1 || missing[0].Kind != "dep_gosum_missing" {
		t.Fatalf("expected dep_gosum_missing, got %+v", missing)
	}

	// go.sum with one valid entry, one invalid hash, and one missing require.
	goSum := `example.com/a v1.2.3 h1:abcdef0123456789=
example.com/bad v0.1.0 md5:deadbeef
`
	findings := CheckGoSum("go.sum", []byte(goMod), []byte(goSum), true, DefaultOptions())
	if len(findings) != 2 {
		t.Fatalf("expected 2 go.sum findings (invalid hash + missing entry for b), got %d: %+v", len(findings), findings)
	}
}

func TestASTSupplyChainChecksAndAllowlists(t *testing.T) {
	files := map[string]string{
		"pkg/core/bad.go": `package core

import (
	"C"
	"io/ioutil"
	"math/rand"
	"unsafe"

	"golang.org/x/exp/slices"
)

//go:linkname fastNow runtime.nanotime
func fastNow() int64

func bad() {
	rand.Seed(42)
	_, _ = ioutil.ReadAll(nil)
	_ = unsafe.Sizeof(0)
	_ = slices.Contains([]int{1}, 1)
}
`,
		"pkg/ffi/allowed.go": `package ffi

import (
	"C"
	"unsafe"
)

//go:linkname okLink runtime.nanotime
func okLink() int64

var _ = unsafe.Sizeof(0)
`,
	}

	opts := DefaultOptions()
	opts.AllowCGO = []string{"pkg/ffi"}
	opts.AllowUnsafe = []string{"pkg/ffi"}
	opts.AllowLinkname = []string{"pkg/ffi"}

	findings, err := CheckSources(files, "", "", opts)
	if err != nil {
		t.Fatalf("CheckSources failed: %v", err)
	}
	// Expect 6 findings in pkg/core (CGO, unsafe, io/ioutil, x/exp, go:linkname, rand.Seed)
	// and 0 findings in allowlisted pkg/ffi.
	if len(findings) != 6 {
		t.Fatalf("expected 6 findings in pkg/core and 0 in pkg/ffi, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Package != "pkg/core" {
			t.Errorf("unexpected finding outside pkg/core: %+v", f)
		}
	}
}

func TestCheckDirAndDisable(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg", "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	goMod := "module example.com/clean\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	src := `package net
import "io/ioutil"
var _ = ioutil.Discard
`
	if err := os.WriteFile(filepath.Join(dir, "pkg", "net", "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := CheckDir(dir, DefaultOptions())
	if err != nil {
		t.Fatalf("CheckDir failed: %v", err)
	}
	if len(got) != 1 || !strings.Contains(got[0].Message, "io/ioutil") {
		t.Fatalf("expected 1 io/ioutil finding, got %+v", got)
	}

	disabled := DefaultOptions()
	disabled.Disabled = map[string]bool{RuleDepHygiene: true}
	gotDisabled, err := CheckDir(dir, disabled)
	if err != nil {
		t.Fatalf("CheckDir disabled failed: %v", err)
	}
	if len(gotDisabled) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(gotDisabled))
	}
}
