package complexity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleAccidentalQuadratic {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleAccidentalQuadratic)
	}
	if !(Options{}).RuleEnabled(RuleAccidentalQuadratic) {
		t.Fatal("default Options should enable SYUBIL021")
	}
	if (Options{Disabled: map[string]bool{RuleAccidentalQuadratic: true}}).RuleEnabled(RuleAccidentalQuadratic) {
		t.Fatal("Disabled should disable SYUBIL021")
	}
	if (Options{Enabled: map[string]bool{RuleAccidentalQuadratic: false}}).RuleEnabled(RuleAccidentalQuadratic) {
		t.Fatal("Enabled=false should disable SYUBIL021")
	}
	if (Options{
		Enabled:  map[string]bool{RuleAccidentalQuadratic: true},
		Disabled: map[string]bool{RuleAccidentalQuadratic: true},
	}).RuleEnabled(RuleAccidentalQuadratic) {
		t.Fatal("Disabled must take precedence over Enabled")
	}
}

func TestSYUBIL021_PositiveCases(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantKind string
		wantMin  int
	}{
		{
			name: "quadratic_string_add_assign",
			src: `package p
func joinSlow(items []string) string {
	out := ""
	for _, it := range items {
		out += it + ","
	}
	return out
}`,
			wantKind: "quadratic_string_concat",
			wantMin:  1,
		},
		{
			name: "quadratic_string_assign_plus",
			src: `package p
func joinAssign(items []string) string {
	var res string
	for i := 0; i < len(items); i++ {
		res = res + items[i]
	}
	return res
}`,
			wantKind: "quadratic_string_concat",
			wantMin:  1,
		},
		{
			name: "regexp_must_compile_in_loop",
			src: `package p
import "regexp"
func matchAll(lines []string) int {
	n := 0
	for _, line := range lines {
		re := regexp.MustCompile("^[0-9]+$")
		if re.MatchString(line) {
			n++
		}
	}
	return n
}`,
			wantKind: "regexp_in_loop",
			wantMin:  1,
		},
		{
			name: "regexp_match_string_in_loop",
			src: `package p
import rx "regexp"
func countDigits(lines []string) int {
	n := 0
	for _, line := range lines {
		ok, _ := rx.MatchString("[0-9]+", line)
		if ok {
			n++
		}
	}
	return n
}`,
			wantKind: "regexp_in_loop",
			wantMin:  1,
		},
		{
			name: "fmt_sprintf_in_loop",
			src: `package p
import "fmt"
func buildKeys(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("key-%d", i))
	}
	return out
}`,
			wantKind: "hot_loop_format",
			wantMin:  1,
		},
		{
			name: "json_marshal_in_loop",
			src: `package p
import "encoding/json"
func encodeAll(items []any) [][]byte {
	var out [][]byte
	for _, it := range items {
		b, _ := json.Marshal(it)
		out = append(out, b)
	}
	return out
}`,
			wantKind: "hot_loop_format",
			wantMin:  1,
		},
		{
			name: "slices_contains_in_loop",
			src: `package p
import "slices"
func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}`,
			wantKind: "nested_linear_scan",
			wantMin:  1,
		},
		{
			name: "explicit_nested_scan_same_slice",
			src: `package p
func hasDup(items []int) bool {
	for i, x := range items {
		for j, y := range items {
			if i != j && x == y {
				return true
			}
		}
	}
	return false
}`,
			wantKind: "nested_linear_scan",
			wantMin:  1,
		},
		{
			name: "explicit_nested_scan_sibling_slice",
			src: `package p
func commonCount(a, b []string) int {
	n := 0
	for _, x := range a {
		for _, y := range b {
			if x == y {
				n++
				break
			}
		}
	}
	return n
}`,
			wantKind: "nested_linear_scan",
			wantMin:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"a.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			got := countByKind(findings, tc.wantKind)
			if got < tc.wantMin {
				t.Fatalf("got %d findings of kind %q, want >= %d; all=%+v", got, tc.wantKind, tc.wantMin, findings)
			}
			for _, f := range findings {
				if f.RuleID != RuleAccidentalQuadratic {
					t.Errorf("unexpected RuleID %q", f.RuleID)
				}
				if f.Suggestion == "" {
					t.Errorf("empty Suggestion for %+v", f)
				}
			}
		})
	}
}

func TestSYUBIL021_NegativeZeroFP(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "numeric_accumulation_in_loop",
			src: `package p
func sum(xs []int, ys []float64) (int, float64) {
	total := 0
	for _, x := range xs {
		total += x
	}
	fsum := 0.0
	for _, y := range ys {
		fsum = fsum + y
	}
	return total, fsum
}`,
		},
		{
			name: "strings_builder_in_loop",
			src: `package p
import "strings"
func joinFast(items []string) string {
	var b strings.Builder
	for _, it := range items {
		b.WriteString(it)
	}
	return b.String()
}`,
		},
		{
			name: "loop_local_string_reset_each_iter",
			src: `package p
func formatEach(items []string) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		s := "prefix:"
		s += it
		out = append(out, s)
	}
	return out
}`,
		},
		{
			name: "hoisted_regexp_reused_in_loop",
			src: `package p
import "regexp"
var reNum = regexp.MustCompile("^[0-9]+$")
func matchFast(lines []string) int {
	n := 0
	for _, line := range lines {
		if reNum.MatchString(line) {
			n++
		}
	}
	return n
}`,
		},
		{
			name: "compile_dynamic_user_patterns",
			src: `package p
import "regexp"
func compileAll(patterns []string) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, pat := range patterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, err
		}
		out = append(out, re)
	}
	return out, nil
}`,
		},
		{
			name: "sprintf_in_error_or_return_path",
			src: `package p
import "fmt"
func validate(items []int) error {
	for i, v := range items {
		if v < 0 {
			return fmt.Errorf("bad item %d", i)
		}
	}
	return nil
}`,
		},
		{
			name: "slices_contains_small_const_literal",
			src: `package p
import "slices"
func filterMethods(methods []string) []string {
	var out []string
	for _, m := range methods {
		if slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, m) {
			out = append(out, m)
		}
	}
	return out
}`,
		},
		{
			name: "2d_grid_traversal_not_quadratic",
			src: `package p
func countTarget(grid [][]int, target int) int {
	n := 0
	for _, row := range grid {
		for _, cell := range row {
			if cell == target {
				n++
			}
		}
	}
	return n
}`,
		},
		{
			name: "map_indexed_lookup_in_loop",
			src: `package p
func intersectFast(a, b []string) []string {
	seen := make(map[string]struct{}, len(b))
	for _, y := range b {
		seen[y] = struct{}{}
	}
	var out []string
	for _, x := range a {
		if _, ok := seen[x]; ok {
			out = append(out, x)
		}
	}
	return out
}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"clean.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 false positives, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSYUBIL021_SkipsTestFilesAndDisabled(t *testing.T) {
	src := `package p
import "regexp"
func bad(xs []string) {
	for _, x := range xs {
		_ = regexp.MustCompile("a").MatchString(x)
	}
}`
	findings, err := CheckSources("p", map[string]string{"a_test.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected _test.go to be skipped, got %+v", findings)
	}

	findings, err = CheckSources("p", map[string]string{"a.go": src}, Options{
		Disabled: map[string]bool{RuleAccidentalQuadratic: true},
	})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected disabled rule to return 0 findings, got %+v", findings)
	}
}

func TestSYUBIL021_CheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
func concat(xs []string) string {
	s := ""
	for _, x := range xs {
		s += x
	}
	return s
}`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir error: %v", err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "quadratic") {
		t.Fatalf("unexpected CheckDir findings: %+v", findings)
	}
}

func countByKind(findings []report.Finding, kind string) int {
	n := 0
	for _, f := range findings {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func BenchmarkCheckSources(b *testing.B) {
	src := `package bench
import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)
func hot(items, other []string) string {
	out := ""
	for _, it := range items {
		out += it
		_ = regexp.MustCompile("^[a-z]+$").MatchString(it)
		_ = fmt.Sprintf("v=%s", it)
		_, _ = json.Marshal(it)
		_ = slices.Contains(other, it)
	}
	return out
}`
	files := map[string]string{"bench.go": src}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := CheckSources("bench", files, Options{})
		if err != nil || len(findings) == 0 {
			b.Fatalf("unexpected bench result: err=%v findings=%d", err, len(findings))
		}
	}
}
