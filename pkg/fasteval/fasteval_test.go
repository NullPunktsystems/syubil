// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFastEvalPureDirectives(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package demo

import (
	"errors"
	"strings"
)

var ErrEmpty = errors.New("empty input")

//syubil:case Add(1, 2) == 3
//syubil:table Add | (1,2)->3 | (0,0)->0 | (-1,5)->4
func Add(a, b int) int {
	return a + b
}

//syubil:prop forall x in [-50..50]: Abs(x) >= 0 && Abs(x) == Abs(-x)
func Abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

//syubil:case Fib(0) == 0
//syubil:case Fib(1) == 1
//syubil:case Fib(10) == 55
func Fib(n int) int {
	if n <= 1 {
		return n
	}
	return Fib(n-1) + Fib(n-2)
}

//syubil:case ParseNonEmpty("ok") == ("ok", nil)
//syubil:error_case ParseNonEmpty("") contains "empty"
//syubil:error_case ParseNonEmpty("   ") is ErrEmpty
//syubil:table ParseNonEmpty | ("hi")->("hi", nil) | ("")->err
func ParseNonEmpty(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ErrEmpty
	}
	return s, nil
}

//syubil:roundtrip DecodeTag(EncodeTag(x)) == x
func EncodeTag(s string) string { return "tag:" + s }
func DecodeTag(s string) string { return strings.TrimPrefix(s, "tag:") }

//syubil:idempotent Normalize(Normalize(x)) == Normalize(x)
func Normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

//syubil:case SumSlice([]int{1, 2, 3, 4}) == 10
func SumSlice(xs []int) int {
	total := 0
	for _, x := range xs {
		total += x
	}
	return total
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := RunDir(dir, DefaultOptions())
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}
	if rep.Failed != 0 || rep.Fallbacks != 0 {
		for _, r := range rep.Results {
			if r.Status != StatusPass {
				t.Errorf("directive %q: status=%s msg=%q fallback=%q ce=%v",
					r.Directive.Raw, r.Status, r.Message, r.FallbackReason, r.Counterexample)
			}
		}
		t.Fatalf("expected all pass, got passed=%d failed=%d fallbacks=%d", rep.Passed, rep.Failed, rep.Fallbacks)
	}
	if rep.Passed != 13 {
		t.Fatalf("expected 13 passing directives, got %d", rep.Passed)
	}
	if rep.TotalCases < 100 {
		t.Fatalf("expected >=100 total evaluated cases (including prop range), got %d", rep.TotalCases)
	}
}

func TestFastEvalCatchesFailurePanicAndFallbacks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package edge

import "os"

//syubil:case BrokenAdd(2, 2) == 5
func BrokenAdd(a, b int) int { return a + b }

//syubil:prop forall x in [-5..5]: Div(10, x) >= -10
func Div(a, b int) int { return a / b }

//syubil:case Spin(1000000) == 0
func Spin(n int) int {
	for i := 0; i < n; i++ {
	}
	return 0
}

//syubil:case ReadOS("foo") == ""
func ReadOS(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

//syubil:state_machine NewPool -> Put,Get,Close
func NewPool() int { return 0 }
`
	if err := os.WriteFile(filepath.Join(dir, "edge.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := DefaultOptions()
	opts.Fuel = 5000
	rep, err := RunDir(dir, opts)
	if err != nil {
		t.Fatalf("RunDir: %v", err)
	}
	if rep.Failed != 2 {
		t.Errorf("expected 2 failures (BrokenAdd + Div/0 panic), got %d", rep.Failed)
	}
	if rep.Fallbacks != 3 {
		t.Errorf("expected 3 fallbacks (Spin fuel, ReadOS os.ReadFile, state_machine), got %d", rep.Fallbacks)
	}

	var sawFuel, sawOS, sawDivZero bool
	for _, r := range rep.Results {
		if r.Status == StatusFallback && strings.Contains(r.FallbackReason, "fuel") {
			sawFuel = true
		}
		if r.Status == StatusFallback && strings.Contains(r.FallbackReason, "os.ReadFile") {
			sawOS = true
		}
		if r.Status == StatusFail && strings.Contains(r.Message, "divide by zero") {
			sawDivZero = true
		}
	}
	if !sawFuel || !sawOS || !sawDivZero {
		t.Errorf("missing expected signals: fuel=%v os=%v divZero=%v; results=%+v", sawFuel, sawOS, sawDivZero, rep.Results)
	}
}
