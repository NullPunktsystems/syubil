// SPDX-License-Identifier: Apache-2.0

package logiccheck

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
			name: "identical if else branches",
			src: `package sample
func f(ok bool) int {
	if ok {
		return 42
	} else {
		return 42
	}
}
`,
			wantCount: 1,
			wantKind:  kindIdenticalBranches,
		},
		{
			name: "duplicate else-if condition",
			src: `package sample
func f(x int) int {
	if x > 10 {
		return 1
	} else if x > 10 {
		return 2
	}
	return 0
}
`,
			wantCount: 1,
			wantKind:  kindDuplicateCondition,
		},
		{
			name: "duplicate switch case",
			src: `package sample
func f(x int) int {
	switch x {
	case 1:
		return 10
	case 1:
		return 20
	}
	return 0
}
`,
			wantCount: 1,
			wantKind:  kindDuplicateCondition,
		},
		{
			name: "self comparison on int",
			src: `package sample
func f(x int) bool {
	return x == x
}
`,
			wantCount: 1,
			wantKind:  kindSelfOperation,
		},
		{
			name: "float NaN check allowed",
			src: `package sample
func isNaN(x float64) bool {
	return x != x
}
`,
			wantCount: 0,
		},
		{
			name: "self assignment",
			src: `package sample
func f(x int) int {
	x = x
	return x
}
`,
			wantCount: 1,
			wantKind:  kindSelfOperation,
		},
		{
			name: "contradictory boolean op",
			src: `package sample
func f(a bool) bool {
	return a && !a
}
`,
			wantCount: 1,
			wantKind:  kindSelfOperation,
		},
		{
			name: "copy paste symmetry bug",
			src: `package sample
type Pt struct { X, Y int }
func eq(a, b Pt) bool {
	return a.X == b.X && a.Y == b.X
}
`,
			wantCount: 1,
			wantKind:  kindCopyPasteSymmetry,
			wantSub:   "a.Y == b.Y",
		},
		{
			name: "impossible range check",
			src: `package sample
func f(x int) bool {
	return x < 0 && x > 10
}
`,
			wantCount: 1,
			wantKind:  kindImpossibleRange,
		},
		{
			name: "tautological range check",
			src: `package sample
func f(x int) bool {
	return x > 0 || x < 10
}
`,
			wantCount: 1,
			wantKind:  kindImpossibleRange,
		},
		{
			name: "non-exhaustive iota enum switch",
			src: `package sample
type Color int
const (
	Red Color = iota
	Green
	Blue
)
func name(c Color) string {
	switch c {
	case Red:
		return "red"
	case Green:
		return "green"
	}
	return ""
}
`,
			wantCount: 1,
			wantKind:  kindNonExhaustiveEnum,
			wantSub:   "Blue",
		},
		{
			name: "exhaustive iota enum switch with default allowed",
			src: `package sample
type Color int
const (
	Red Color = iota
	Green
	Blue
)
func name(c Color) string {
	switch c {
	case Red:
		return "red"
	case Green:
		return "green"
	default:
		return "other"
	}
}
`,
			wantCount: 0,
		},
		{
			name: "lost value receiver mutation",
			src: `package sample
type Counter struct { n int }
func (c Counter) Inc() {
	c.n++
}
`,
			wantCount: 1,
			wantKind:  kindLostReceiverMutation,
			wantSub:   "c.n",
		},
		{
			name: "builder value receiver returning receiver allowed",
			src: `package sample
type Config struct { timeout int }
func (c Config) WithTimeout(t int) Config {
	c.timeout = t
	return c
}
`,
			wantCount: 0,
		},
		{
			name: "dead struct fields unread and unwritten",
			src: `package sample
type state struct {
	used    int
	unread  int
	unwrote int
}
func run() int {
	s := state{used: 1, unread: 2}
	return s.used + s.unwrote
}
`,
			wantCount: 2,
			wantKind:  kindDeadStructField,
		},
		{
			name: "impossible bitmask AND comparison",
			src: `package sample
func f(x int) bool {
	return (x & 0x0f) == 0x10
}
`,
			wantCount: 1,
			wantKind:  kindImpossibleBitmask,
		},
		{
			name: "constant bitmask OR comparison",
			src: `package sample
func f(x int) bool {
	return (x | 0x04) == 0
}
`,
			wantCount: 1,
			wantKind:  kindImpossibleBitmask,
		},
		{
			name: "power XOR trap",
			src: `package sample
func f() int {
	return 10 ^ 6
}
`,
			wantCount: 1,
			wantKind:  kindPowerXOR,
		},
		{
			name: "invalid shift count >= 64",
			src: `package sample
func f(x uint64) uint64 {
	return x << 64
}
`,
			wantCount: 1,
			wantKind:  kindBadShift,
		},
		{
			name: "disabled rule produces no findings",
			src: `package sample
func f(x int) bool { return x == x }
`,
			opts:      Options{Disabled: map[string]bool{RuleLogicCheck: true}},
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
				if f.RuleID != RuleLogicCheck {
					t.Errorf("RuleID = %q, want %q", f.RuleID, RuleLogicCheck)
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
			src:  "//go:build darwin\n\npackage empty\n",
		},
		{
			name: "float alpha range check is not integer tautology",
			src: `package edge
func validAlpha(alpha float64) bool {
	return alpha <= 0 || alpha >= 1
}
`,
		},
		{
			name: "struct with json tag and embedded sync.Mutex has zero dead-field FPs",
			src: `package edge
import "sync"
type cfg struct {
	mu   sync.Mutex
	Name string ` + "`json:\"name\"`" + `
}
func run() {
	c := &cfg{}
	c.mu.Lock()
	_ = c.Name
	c.mu.Unlock()
}
`,
		},
		{
			name: "generic func with hex XOR and valid shift",
			src: `package edge
func mask[T ~uint64](v T) T {
	return (v ^ 0x10) << 4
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
