// SPDX-License-Identifier: Apache-2.0

package stateflow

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
			name: "use before nil check",
			src: `package sample
type User struct { Name string }
func greet(u *User) string {
	n := u.Name
	if u == nil {
		return ""
	}
	return n
}
`,
			wantCount: 1,
			wantKind:  kindUseBeforeNilCheck,
			wantSub:   `"u"`,
		},
		{
			name: "nil check before deref is clean",
			src: `package sample
type User struct { Name string }
func greet(u *User) string {
	if u == nil {
		return ""
	}
	return u.Name
}
`,
			wantCount: 0,
		},
		{
			name: "overwritten unchecked error",
			src: `package sample
func a() error { return nil }
func b() error { return nil }
func run() error {
	err := a()
	err = b()
	return err
}
`,
			wantCount: 1,
			wantKind:  kindOverwrittenErr,
			wantSub:   `"err"`,
		},
		{
			name: "checked error before overwrite is clean",
			src: `package sample
func a() error { return nil }
func b() error { return nil }
func run() error {
	err := a()
	if err != nil {
		return err
	}
	err = b()
	return err
}
`,
			wantCount: 0,
		},
		{
			name: "single iteration loop with unconditional break",
			src: `package sample
func first(xs []int) int {
	out := 0
	for _, x := range xs {
		out = x
		break
	}
	return out
}
`,
			wantCount: 1,
			wantKind:  kindSingleIterLoop,
		},
		{
			name: "loop with continue and break is clean",
			src: `package sample
func find(xs []int) int {
	for _, x := range xs {
		if x < 0 {
			continue
		}
		return x
	}
	return -1
}
`,
			wantCount: 0,
		},
		{
			name: "truncating integer division cast to float64",
			src: `package sample
func ratio(a, b int) float64 {
	return float64(a / b)
}
`,
			wantCount: 1,
			wantKind:  kindTruncatingIntDiv,
		},
		{
			name: "float cast before division is clean",
			src: `package sample
func ratio(a, b int) float64 {
	return float64(a) / float64(b)
}
`,
			wantCount: 0,
		},
		{
			name: "defer shadowed named return err",
			src: `package sample
func closeIt() error { return nil }
func run() (err error) {
	defer func() {
		err := closeIt()
		_ = err
	}()
	return nil
}
`,
			wantCount: 1,
			wantKind:  kindDeferShadowedReturn,
		},
		{
			name: "loop index skip on slice shrink",
			src: `package sample
func filter(s []int) []int {
	for i := 0; i < len(s); i++ {
		if s[i] < 0 {
			s = append(s[:i], s[i+1:]...)
		}
	}
	return s
}
`,
			wantCount: 1,
			wantKind:  kindLoopIndexSliceShrink,
		},
		{
			name: "loop index shrink with i-- is clean",
			src: `package sample
func filter(s []int) []int {
	for i := 0; i < len(s); i++ {
		if s[i] < 0 {
			s = append(s[:i], s[i+1:]...)
			i--
		}
	}
	return s
}
`,
			wantCount: 0,
		},
		{
			name: "lost outer variable shadowing in if block",
			src: `package sample
func load(flag bool) int {
	total := 0
	if flag {
		total := 42
		_ = total
	}
	return total
}
`,
			wantCount: 1,
			wantKind:  kindShadowedVar,
			wantSub:   `"total"`,
		},
		{
			name: "shadowed var in early-return branch is clean",
			src: `package sample
func load(flag bool) int {
	total := 0
	if flag {
		total := 42
		return total
	}
	return total
}
`,
			wantCount: 0,
		},
		{
			name: "unchecked strings.Index -1 slice panic",
			src: `package sample
import "strings"
func beforeColon(s string) string {
	i := strings.Index(s, ":")
	return s[:i]
}
`,
			wantCount: 1,
			wantKind:  kindUncheckedIndexNeg1,
		},
		{
			name: "checked strings.Index >= 0 is clean",
			src: `package sample
import "strings"
func beforeColon(s string) string {
	i := strings.Index(s, ":")
	if i < 0 {
		return s
	}
	return s[:i]
}
`,
			wantCount: 0,
		},
		{
			name: "mismatched RLock with Unlock",
			src: `package sample
import "sync"
func read(mu *sync.RWMutex) {
	mu.RLock()
	defer mu.Unlock()
}
`,
			wantCount: 1,
			wantKind:  kindMismatchedLock,
		},
		{
			name: "mismatched muA Lock with muB Unlock",
			src: `package sample
import "sync"
func swap(muA, muB *sync.Mutex) {
	muA.Lock()
	defer muB.Unlock()
}
`,
			wantCount: 1,
			wantKind:  kindMismatchedLock,
		},
		{
			name: "disabled rule produces no findings",
			src: `package sample
func ratio(a, b int) float64 { return float64(a / b) }
`,
			opts:      Options{Disabled: map[string]bool{RuleStateflow: true}},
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
				if f.RuleID != RuleStateflow {
					t.Errorf("RuleID = %q, want %q", f.RuleID, RuleStateflow)
				}
				if f.Kind != tt.wantKind {
					t.Errorf("Kind = %q, want %q", f.Kind, tt.wantKind)
				}
				if tt.wantSub != "" && !strings.Contains(f.Message, tt.wantSub) {
					t.Errorf("Message %q missing %q", f.Message, tt.wantSub)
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
			src:  "//go:build windows\n\npackage empty\n",
		},
		{
			name: "embedded RWMutex RLock paired with RUnlock",
			src: `package edge
import "sync"
type Store[T any] struct {
	sync.RWMutex
	v T
}
func (s *Store[T]) Load() T {
	s.RLock()
	defer s.RUnlock()
	return s.v
}
`,
		},
		{
			name: "closure with own lock does not trip outer lock tracker",
			src: `package edge
import "sync"
func run(muA, muB *sync.Mutex) {
	muA.Lock()
	defer muA.Unlock()
	fn := func() {
		muB.Lock()
		muB.Unlock()
	}
	fn()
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
