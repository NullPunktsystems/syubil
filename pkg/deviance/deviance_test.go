// SPDX-License-Identifier: Apache-2.0

package deviance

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
			name: "deviant unlocked field outlier",
			src: `package sample
import "sync"
type Cache struct {
	mu sync.Mutex
	items map[string]int
}
func (c *Cache) Get(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[k]
}
func (c *Cache) Set(k string, v int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[k] = v
}
func (c *Cache) Delete(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, k)
}
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
func (c *Cache) BuggyPeek(k string) int {
	return c.items[k]
}
`,
			wantCount: 1,
			wantKind:  kindLockProtection,
			wantSub:   "Cache.items",
		},
		{
			name: "locked suffix method skipped as convention",
			src: `package sample
import "sync"
type Cache struct {
	mu sync.Mutex
	items map[string]int
}
func (c *Cache) Get(k string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.items[k]
}
func (c *Cache) Set(k string, v int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[k] = v
}
func (c *Cache) Delete(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.items, k)
}
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}
func (c *Cache) peekLocked(k string) int {
	return c.items[k]
}
`,
			wantCount: 0,
		},
		{
			name: "deviant unchecked error return",
			src: `package sample
func save(x int) error { return nil }
func a() error {
	if err := save(1); err != nil { return err }
	return nil
}
func b() error {
	err := save(2)
	if err != nil { return err }
	return nil
}
func c() error {
	return save(3)
}
func d() error {
	if err := save(4); err != nil { return err }
	return nil
}
func buggy() {
	save(5)
}
`,
			wantCount: 1,
			wantKind:  kindUncheckedError,
			wantSub:   "save",
		},
		{
			name: "deviant unchecked nil return",
			src: `package sample
type User struct { Name string }
func findUser(id int) *User { return nil }
func a() string {
	u := findUser(1)
	if u == nil { return "" }
	return u.Name
}
func b() string {
	u := findUser(2)
	if u != nil { return u.Name }
	return ""
}
func c() string {
	if u := findUser(3); u != nil { return u.Name }
	return ""
}
func d() string {
	u := findUser(4)
	if u == nil { return "" }
	return u.Name
}
func buggy() string {
	u := findUser(5)
	return u.Name
}
`,
			wantCount: 1,
			wantKind:  kindUncheckedNil,
			wantSub:   "findUser",
		},
		{
			name: "deviant missing paired call",
			src: `package sample
type Tx struct{}
func (t *Tx) Begin() {}
func (t *Tx) End() {}
func f1(t *Tx) { t.Begin(); defer t.End() }
func f2(t *Tx) { t.Begin(); t.End() }
func f3(t *Tx) { t.Begin(); defer t.End() }
func f4(t *Tx) { t.Begin(); t.End() }
func buggy(t *Tx) { t.Begin() }
`,
			wantCount: 1,
			wantKind:  kindMissingPairCall,
			wantSub:   "End()",
		},
		{
			name: "deviant missing guard",
			src: `package sample
func process(xs []int) {}
func f1(xs []int) {
	if len(xs) > 0 { process(xs) }
}
func f2(xs []int) {
	if len(xs) == 0 { return }
	process(xs)
}
func f3(xs []int) {
	if len(xs) > 0 { process(xs) }
}
func f4(xs []int) {
	if len(xs) > 0 { process(xs) }
}
func buggy(xs []int) {
	process(xs)
}
`,
			wantCount: 1,
			wantKind:  kindMissingGuard,
			wantSub:   "process",
		},
		{
			name: "ignore symbols suppresses finding",
			src: `package sample
func save(x int) error { return nil }
func a() error { return save(1) }
func b() error { return save(2) }
func c() error { return save(3) }
func d() error { return save(4) }
func buggy() { save(5) }
`,
			opts:      Options{IgnoreSymbols: []string{"save"}},
			wantCount: 0,
		},
		{
			name: "argument name swap detected",
			src: `package sample
func resize(width, height int) int { return width * height }
func caller(width, height int) int {
	return resize(height, width)
}
`,
			wantCount: 1,
			wantKind:  kindArgSwap,
			wantSub:   "swapped arguments",
		},
		{
			name: "symmetric function not flagged for arg swap",
			src: `package sample
func compare(left, right int) int { return left - right }
func caller(left, right int) int {
	return compare(right, left)
}
`,
			wantCount: 0,
		},
		{
			name: "disabled rule produces no findings",
			src: `package sample
func save(x int) error { return nil }
func a() error { return save(1) }
func b() error { return save(2) }
func c() error { return save(3) }
func d() error { return save(4) }
func buggy() { save(5) }
`,
			opts:      Options{Disabled: map[string]bool{RuleDeviance: true}},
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
				if f.RuleID != RuleDeviance {
					t.Errorf("RuleID = %q, want %q", f.RuleID, RuleDeviance)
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
			src:  "//go:build linux\n\npackage empty\n",
		},
		{
			name: "generic struct with embedded mutex",
			src: `package gen
import "sync"
type Box[T any] struct {
	sync.Mutex
	val T
}
func (b *Box[T]) Get() T { b.Lock(); defer b.Unlock(); return b.val }
func (b *Box[T]) Set(v T) { b.Lock(); defer b.Unlock(); b.val = v }
func (b *Box[T]) Swap(v T) T { b.Lock(); defer b.Unlock(); old := b.val; b.val = v; return old }
`,
		},
		{
			name: "closures and generic helpers",
			src: `package gen
func Map[T, U any](xs []T, fn func(T) U) []U {
	out := make([]U, len(xs))
	for i, x := range xs {
		out[i] = fn(x)
	}
	return out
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
