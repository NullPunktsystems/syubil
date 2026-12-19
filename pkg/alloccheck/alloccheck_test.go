// SPDX-License-Identifier: Apache-2.0

package alloccheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestHotLoopAllocations(t *testing.T) {
	src := `package sample

import (
	"fmt"
	"io"
	"regexp"
)

func badFmtInLoop(n int) {
	for i := 0; i < n; i++ {
		_ = fmt.Sprintf("item-%d", i)
	}
}

func badBytesStringConv(items [][]byte, strs []string) {
	for _, b := range items {
		s := string(b)
		_ = s
	}
	for _, s := range strs {
		b := []byte(s)
		_ = b
	}
}

func badUnpreallocatedSlice(in []int) []int {
	var out []int
	for _, v := range in {
		out = append(out, v*2)
	}
	return out
}

func badMakeInLoop(n int) {
	for i := 0; i < n; i++ {
		buf := make([]byte, 64)
		_ = buf
	}
}

func badRegexpInLoop(lines []string) int {
	hits := 0
	for _, line := range lines {
		re := regexp.MustCompile("[0-9]+")
		if re.MatchString(line) {
			hits++
		}
	}
	return hits
}

func badDeferInLoop(closers []io.Closer) {
	for _, c := range closers {
		defer c.Close()
	}
}

func badInterfaceBoxing(n int) {
	vals := make([]any, n)
	for i := 0; i < n; i++ {
		vals[i] = i
		_ = any(i)
		fmt.Println(i)
	}
}
`
	findings, err := CheckSources("sample", map[string]string{"hot.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	wantKinds := map[string]int{
		"hotloop_fmt_alloc":            1,
		"hotloop_bytes_string_conv":    2,
		"hotloop_unpreallocated_slice": 1,
		"hotloop_make_alloc":           1,
		"hotloop_regexp_compile":       1,
		"hotloop_defer":                1,
		"hotloop_interface_boxing":     3,
	}
	gotKinds := make(map[string]int)
	for _, f := range findings {
		if f.RuleID != RuleHotLoopAlloc {
			t.Errorf("unexpected rule ID %q", f.RuleID)
		}
		gotKinds[f.Kind]++
	}
	for k, want := range wantKinds {
		if gotKinds[k] != want {
			t.Errorf("kind %q: want %d findings, got %d (all: %+v)", k, want, gotKinds[k], findings)
		}
	}
}

func TestSafeHotLoopPatterns(t *testing.T) {
	src := `package sample

import (
	"fmt"
	"io"
)

func safeCompilerOptimizedAndPrealloc(in [][]byte, m map[string]int, closers []io.Closer) ([]int, error) {
	out := make([]int, 0, len(in))
	for _, b := range in {
		if string(b) == "skip" {
			continue
		}
		v := m[string(b)]
		out = append(out, v)
	}
	for _, c := range closers {
		func() {
			defer c.Close()
		}()
	}
	for i := 0; i < len(in); i++ {
		var err error
		if err != nil {
			return nil, fmt.Errorf("failed at %d: %w", i, err)
		}
	}
	return out, nil
}
`
	findings, err := CheckSources("sample", map[string]string{"safe.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for safe patterns, got %d: %+v", len(findings), findings)
	}
}

func TestZeroAllocContract(t *testing.T) {
	src := `package sample

import (
	"fmt"
	"strings"
)

//syubil:zero_alloc
func cleanDotProduct(a, b []float64) float64 {
	sum := 0.0
	for i := 0; i < len(a) && i < len(b); i++ {
		sum += a[i] * b[i]
	}
	return sum
}

//syubil:zero_alloc
func violatingZeroAlloc(s string) *int {
	buf := make([]byte, 16)
	buf = append(buf, 1)
	_ = fmt.Sprintf("%s", s)
	_ = strings.Split(s, ",")
	go func() {}()
	x := len(buf)
	return &x
}
`
	findings, err := CheckSources("sample", map[string]string{"zero.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 6 {
		t.Fatalf("expected 6 zero_alloc violations, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Function != "violatingZeroAlloc" {
			t.Errorf("unexpected finding in %q: %s", f.Function, f.Message)
		}
		if f.Kind != "zero_alloc_violation" {
			t.Errorf("expected kind zero_alloc_violation, got %q", f.Kind)
		}
		if f.Contract != "syubil:zero_alloc" {
			t.Errorf("expected contract syubil:zero_alloc, got %q", f.Contract)
		}
		if f.Severity != report.SeverityError || f.Status != report.StatusFailed {
			t.Errorf("expected error/FAILED, got %s/%s", f.Severity, f.Status)
		}
	}
}

func TestOptionsAndCheckDir(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "main.go")
	code := `package main
import "regexp"
func main() {
	for i := 0; i < 10; i++ {
		_ = regexp.MustCompile("abc")
	}
}
`
	if err := os.WriteFile(fp, []byte(code), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleHotLoopAlloc: true}})
	if err != nil {
		t.Fatalf("CheckDir disabled: %v", err)
	}
	if len(disabled) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(disabled))
	}

	got, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding from CheckDir, got %d: %+v", len(got), got)
	}
	if len(AllRuleIDs()) != 1 || AllRuleIDs()[0] != RuleHotLoopAlloc {
		t.Errorf("unexpected AllRuleIDs: %v", AllRuleIDs())
	}
}
