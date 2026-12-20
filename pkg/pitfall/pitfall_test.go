// SPDX-License-Identifier: Apache-2.0

package pitfall

import (
	"strings"
	"testing"
)

func TestCheckSources(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		opts      Options
		wantCount int
		wantKind  string
		wantSub   string
	}{
		{
			name: "zero-len copy into make([]int, 0, n)",
			src: `package sample
func clone(src []int) []int {
	dst := make([]int, 0, len(src))
	copy(dst, src)
	return dst
}
`,
			wantCount: 1,
			wantKind:  kindZeroLenCopy,
		},
		{
			name: "non-zero-len copy is clean",
			src: `package sample
func clone(src []int) []int {
	dst := make([]int, len(src))
	copy(dst, src)
	return dst
}
`,
			wantCount: 0,
		},
		{
			name: "strings.TrimRight cutset trap",
			src: `package sample
import "strings"
func strip(s string) string {
	return strings.TrimRight(s, ".go")
}
`,
			wantCount: 1,
			wantKind:  kindTrimCutset,
			wantSub:   "TrimSuffix",
		},
		{
			name: "strings.TrimLeft whitespace cutset allowed",
			src: `package sample
import "strings"
func strip(s string) string {
	return strings.TrimLeft(s, " \t\r\n")
}
`,
			wantCount: 0,
		},
		{
			name: "http.Error missing return",
			src: `package sample
import "net/http"
func handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "bad method", 405)
		w.Write([]byte("leaked"))
	}
}
`,
			wantCount: 1,
			wantKind:  kindHTTPMissingReturn,
		},
		{
			name: "http.Error followed by return is clean",
			src: `package sample
import "net/http"
func handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "bad method", 405)
		return
	}
}
`,
			wantCount: 0,
		},
		{
			name: "os.Exit with active defer",
			src: `package sample
import "os"
func run(f *os.File) {
	defer f.Close()
	os.Exit(1)
}
`,
			wantCount: 1,
			wantKind:  kindExitWithDefer,
		},
		{
			name: "misplaced defer recover()",
			src: `package sample
func run() {
	defer recover()
}
`,
			wantCount: 1,
			wantKind:  kindMisplacedRecover,
		},
		{
			name: "recover inside deferred closure is clean",
			src: `package sample
func run() {
	defer func() {
		if r := recover(); r != nil {
			_ = r
		}
	}()
}
`,
			wantCount: 0,
		},
		{
			name: "errors.As non-pointer target",
			src: `package sample
import "errors"
type MyErr struct{}
func (MyErr) Error() string { return "" }
func check(err error) bool {
	var target MyErr
	return errors.As(err, target)
}
`,
			wantCount: 1,
			wantKind:  kindErrorsAsTarget,
		},
		{
			name: "sort.Slice with <= comparator",
			src: `package sample
import "sort"
func order(xs []int) {
	sort.Slice(xs, func(i, j int) bool {
		return xs[i] <= xs[j]
	})
}
`,
			wantCount: 1,
			wantKind:  kindSortComparator,
		},
		{
			name: "json unexported field tag",
			src: `package sample
type User struct {
	secret string ` + "`json:\"secret\"`" + `
}
`,
			wantCount: 1,
			wantKind:  kindJSONTrap,
			wantSub:   "unexported",
		},
		{
			name: "duplicate json field tag",
			src: `package sample
type User struct {
	A string ` + "`json:\"id\"`" + `
	B string ` + "`json:\"id,omitempty\"`" + `
}
`,
			wantCount: 1,
			wantKind:  kindJSONTrap,
			wantSub:   "duplicate json tag",
		},
		{
			name: "json.Unmarshal non-pointer destination",
			src: `package sample
import "encoding/json"
type cfg struct { A int }
func load(b []byte) error {
	var c cfg
	return json.Unmarshal(b, c)
}
`,
			wantCount: 1,
			wantKind:  kindJSONTrap,
			wantSub:   "InvalidUnmarshalError",
		},
		{
			name: "append backing array alias",
			src: `package sample
func split(base []int) ([]int, []int) {
	a := append(base, 1)
	b := append(base, 2)
	return a, b
}
`,
			wantCount: 1,
			wantKind:  kindAppendAlias,
		},
		{
			name: "busy-spin select with default in tight for loop",
			src: `package sample
func spin(ch chan int) {
	for {
		select {
		case <-ch:
		default:
		}
	}
}
`,
			wantCount: 1,
			wantKind:  kindBusySpinSelect,
		},
		{
			name: "nil channel deadlock",
			src: `package sample
func dead() {
	var ch chan int
	ch <- 1
}
`,
			wantCount: 1,
			wantKind:  kindNilChanDeadlock,
		},
		{
			name: "invalid constant regexp",
			src: `package sample
import "regexp"
var badRe = regexp.MustCompile("[unclosed")
`,
			wantCount: 1,
			wantKind:  kindBadRegex,
		},
		{
			name: "fmt.Sprintf verb count mismatch",
			src: `package sample
import "fmt"
func msg(a int) string {
	return fmt.Sprintf("%d %s", a)
}
`,
			wantCount: 1,
			wantKind:  kindFmtVerbMismatch,
			wantSub:   "expects 2",
		},
		{
			name: "fmt.Sprintf indexed verb valid",
			src: `package sample
import "fmt"
func msg(a int) string {
	return fmt.Sprintf("%[1]d %[1]x %%", a)
}
`,
			wantCount: 0,
		},
		{
			name: "eager defer argument capture",
			src: `package sample
func cleanup(err error) {}
func work() error {
	var err error
	defer cleanup(err)
	err = nil
	return err
}
`,
			wantCount: 1,
			wantKind:  kindEagerDeferArg,
		},
		{
			name: "raw nanosecond duration literal",
			src: `package sample
import "time"
func wait() {
	time.Sleep(100)
}
`,
			wantCount: 1,
			wantKind:  kindRawNanosecondDuration,
		},
		{
			name: "multiplied time.Duration is clean",
			src: `package sample
import "time"
func wait() {
	time.Sleep(100 * time.Millisecond)
}
`,
			wantCount: 0,
		},
		{
			name: "non-deterministic first-key map return",
			src: `package sample
func firstKey(m map[string]int) string {
	for k := range m {
		return k
	}
	return ""
}
`,
			wantCount: 1,
			wantKind:  kindNonDetMapReturn,
		},
		{
			name: "disabled rule produces no findings",
			src: `package sample
import "regexp"
var badRe = regexp.MustCompile("[unclosed")
`,
			opts:      Options{Disabled: map[string]bool{RulePitfall: true}},
			wantCount: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			findings, err := CheckSources("sample", map[string]string{"sample.go": tt.src}, tt.opts)
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if len(findings) != tt.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), tt.wantCount, findings)
			}
			if tt.wantCount > 0 {
				f := findings[0]
				if f.RuleID != RulePitfall {
					t.Errorf("RuleID = %q, want %q", f.RuleID, RulePitfall)
				}
				if f.Kind != tt.wantKind {
					t.Errorf("Kind = %q, want %q", f.Kind, tt.wantKind)
				}
				if tt.wantSub != "" && !strings.Contains(f.Message, tt.wantSub) && !strings.Contains(f.Suggestion, tt.wantSub) {
					t.Errorf("Message %q / Suggestion %q missing %q", f.Message, f.Suggestion, tt.wantSub)
				}
			}
		})
	}
}

func TestAdversarialEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "empty file with build tag",
			src:  "//go:build unix\n\npackage empty\n",
		},
		{
			name: "case-paired cutset in TrimRight allowed",
			src: `package edge
import "strings"
func stripUnits(s string) string {
	return strings.TrimRight(s, "VvAaHhZz \t")
}
`,
		},
		{
			name: "time.Sleep(0) allowed",
			src: `package edge
import "time"
func yieldNow() { time.Sleep(0) }
`,
		},
		{
			name: "generic closure with defer recover is clean",
			src: `package edge
func safeCall[T any](fn func() T) (res T) {
	defer func() {
		if r := recover(); r != nil {
			var zero T
			res = zero
		}
	}()
	return fn()
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fnds, err := CheckSources("edge", map[string]string{"edge.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources: %v", err)
			}
			if len(fnds) != 0 {
				t.Errorf("expected 0 findings on clean edge case, got %+v", fnds)
			}
		})
	}
}
