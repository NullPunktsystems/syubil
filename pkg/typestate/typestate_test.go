// SPDX-License-Identifier: Apache-2.0

package typestate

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
			name: "auto-discovered resource leaked on early return",
			src: `package sample
type Handle struct{}
func NewHandle() (*Handle, error) { return &Handle{}, nil }
func (h *Handle) Release() {}
func (h *Handle) Read() error { return nil }

func leaky(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	if flag {
		return nil
	}
	h.Release()
	return nil
}
`,
			wantCount: 1,
			wantKind:  kindResourceLeak,
			wantSub:   "early return",
		},
		{
			name: "deferred release prevents leak on early return",
			src: `package sample
type Handle struct{}
func NewHandle() (*Handle, error) { return &Handle{}, nil }
func (h *Handle) Release() {}

func safe(flag bool) error {
	h, err := NewHandle()
	if err != nil {
		return err
	}
	defer h.Release()
	if flag {
		return nil
	}
	return nil
}
`,
			wantCount: 0,
		},
		{
			name: "returned resource escapes cleanly",
			src: `package sample
type Handle struct{}
func NewHandle() (*Handle, error) { return &Handle{}, nil }
func (h *Handle) Close() error { return nil }

func factory() (*Handle, error) {
	h, err := NewHandle()
	if err != nil {
		return nil, err
	}
	return h, nil
}
`,
			wantCount: 0,
		},
		{
			name: "double close detected",
			src: `package sample
type Conn struct{}
func NewConn() *Conn { return &Conn{} }
func (c *Conn) Close() {}

func bad() {
	c := NewConn()
	c.Close()
	c.Close()
}
`,
			wantCount: 1,
			wantKind:  kindDoubleRelease,
		},
		{
			name: "use after close detected",
			src: `package sample
type Conn struct{}
func NewConn() *Conn { return &Conn{} }
func (c *Conn) Close() {}
func (c *Conn) Write(p []byte) {}

func bad() {
	c := NewConn()
	c.Close()
	c.Write(nil)
}
`,
			wantCount: 1,
			wantKind:  kindUseAfterRelease,
			wantSub:   "c.Write()",
		},
		{
			name: "unbalanced Begin without Commit or Rollback",
			src: `package sample
type DB struct{}
func (d *DB) Begin() {}
func (d *DB) Commit() {}
func (d *DB) Rollback() {}

func bad(d *DB) {
	d.Begin()
}
`,
			wantCount: 1,
			wantKind:  kindUnbalancedProtocol,
			wantSub:   "d.Begin()",
		},
		{
			name: "custom typestate pair from options",
			src: `package sample
type Arena struct{}
func PinArena() *Arena { return &Arena{} }
func (a *Arena) Unpin() {}

func bad() {
	a := PinArena()
	_ = a
}
`,
			opts: Options{
				CustomPairs: []PairSpec{
					{Name: "arena", Acquire: "PinArena", Releases: []string{"Unpin"}},
				},
			},
			wantCount: 1,
			wantKind:  kindResourceLeak,
			wantSub:   "Unpin",
		},
		{
			name: "disabled rule produces no findings",
			src: `package sample
type Conn struct{}
func NewConn() *Conn { return &Conn{} }
func (c *Conn) Close() {}
func bad() {
	c := NewConn()
	c.Close()
	c.Close()
}
`,
			opts:      Options{Disabled: map[string]bool{RuleTypestate: true}},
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
				if f.RuleID != RuleTypestate {
					t.Errorf("RuleID = %q, want %q", f.RuleID, RuleTypestate)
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
			name: "idiomatic defer tx.Rollback followed by tx.Commit",
			src: `package edge
type Tx struct{}
func BeginTx() (*Tx, error) { return &Tx{}, nil }
func (t *Tx) Rollback() error { return nil }
func (t *Tx) Commit() error { return nil }
func save() error {
	tx, err := BeginTx()
	if err != nil { return err }
	defer tx.Rollback()
	return tx.Commit()
}
`,
		},
		{
			name: "deferred closure releasing generic handle",
			src: `package edge
type Handle[T any] struct{}
func NewHandle[T any]() *Handle[T] { return &Handle[T]{} }
func (h *Handle[T]) Close() {}
func run() {
	h := NewHandle[int]()
	defer func() { h.Close() }()
}
`,
		},
		{
			name: "package-level syscall.Close with fd args",
			src: `package edge
import "syscall"
func closeTwo(a, b int) {
	syscall.Close(a)
	syscall.Close(b)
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
