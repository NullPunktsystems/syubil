package lockcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSafeLockPatternsProved(t *testing.T) {
	src := `package safe

import "sync"

type Cache struct {
	mu   sync.RWMutex
	mu2  sync.Mutex
	data map[string]int
}

func (c *Cache) Get(k string) (int, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.data == nil {
		return 0, false
	}
	v, ok := c.data[k]
	return v, ok
}

func (c *Cache) SetManualUnlock(k string, v int) error {
	c.mu.Lock()
	if k == "" {
		c.mu.Unlock()
		return nil
	}
	if c.data == nil {
		c.data = make(map[string]int)
	}
	c.data[k] = v
	c.mu.Unlock()
	return nil
}

func (c *Cache) UnlockBeforeHelper(k string) int {
	c.mu.Lock()
	c.mu.Unlock()
	v, _ := c.Get(k)
	return v
}

func (c *Cache) ConsistentOrder1() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mu2.Lock()
	defer c.mu2.Unlock()
}

func (c *Cache) ConsistentOrder2() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.mu2.Lock()
	defer c.mu2.Unlock()
}

func (c *Cache) TryLockSafe() bool {
	if c.mu2.TryLock() {
		defer c.mu2.Unlock()
		return true
	}
	return false
}

func (c *Cache) TryLockNegatedSafe() bool {
	if !c.mu2.TryLock() {
		return false
	}
	defer c.mu2.Unlock()
	return true
}

func (c *Cache) SpawnGoroutineWhileLocked() {
	c.mu.Lock()
	defer c.mu.Unlock()
	go func() {
		c.mu.RLock()
		defer c.mu.RUnlock()
	}()
}
`
	rep, err := CheckSources("safe", map[string]string{"safe.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if !rep.Proved() {
		t.Fatalf("expected PROVED, got findings:\n%s", rep.String())
	}
	if rep.Functions < 8 || rep.LocksAnalyzed < 2 {
		t.Fatalf("unexpected counts: funcs=%d locks=%d", rep.Functions, rep.LocksAnalyzed)
	}
}

func TestCatchInterproceduralReentrantRLock(t *testing.T) {
	src := `package bad

import "sync"

type Store struct {
	mu sync.RWMutex
	n  int
}

func (s *Store) Outer() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.middle()
}

func (s *Store) middle() int {
	return s.inner()
}

func (s *Store) inner() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.n
}
`
	rep, err := CheckSources("bad", map[string]string{"reentrant.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if rep.Proved() {
		t.Fatalf("expected re-entrant RLock across 3-deep call chain to be caught")
	}
	found := false
	for _, f := range rep.Findings {
		if f.Kind == KindReentrantLock && strings.Contains(f.Message, "Store.mu") {
			found = true
			if len(f.Trace) < 3 {
				t.Errorf("expected multi-step call trace, got %v", f.Trace)
			}
		}
	}
	if !found {
		t.Fatalf("expected KindReentrantLock on Store.mu, got:\n%s", rep.String())
	}
}

func TestCatchDirectReentrantLock(t *testing.T) {
	src := `package bad

import "sync"

var gMu sync.Mutex

func DoubleLock() {
	gMu.Lock()
	defer gMu.Unlock()
	gMu.Lock()
}
`
	rep, err := CheckSources("bad", map[string]string{"double.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if !hasFinding(rep, KindReentrantLock) {
		t.Fatalf("expected KindReentrantLock, got:\n%s", rep.String())
	}
}

func TestCatchABBALockOrderCycleDirectAndInterprocedural(t *testing.T) {
	src := `package cycle

import "sync"

type Bank struct {
	muA sync.Mutex
	muB sync.Mutex
}

func (b *Bank) TransferAB() {
	b.muA.Lock()
	defer b.muA.Unlock()
	b.lockB()
}

func (b *Bank) lockB() {
	b.muB.Lock()
	defer b.muB.Unlock()
}

func (b *Bank) TransferBA() {
	b.muB.Lock()
	defer b.muB.Unlock()
	b.muA.Lock()
	defer b.muA.Unlock()
}
`
	rep, err := CheckSources("cycle", map[string]string{"cycle.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if !hasFinding(rep, KindLockOrderCycle) {
		t.Fatalf("expected AB/BA KindLockOrderCycle, got:\n%s", rep.String())
	}
}

func TestCatchThreeWayLockCycle(t *testing.T) {
	src := `package tri

import "sync"

var muA, muB, muC sync.Mutex

func AB() {
	muA.Lock()
	defer muA.Unlock()
	muB.Lock()
	defer muB.Unlock()
}

func BC() {
	muB.Lock()
	defer muB.Unlock()
	muC.Lock()
	defer muC.Unlock()
}

func CA() {
	muC.Lock()
	defer muC.Unlock()
	muA.Lock()
	defer muA.Unlock()
}
`
	rep, err := CheckSources("tri", map[string]string{"tri.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if !hasFinding(rep, KindLockOrderCycle) {
		t.Fatalf("expected 3-way KindLockOrderCycle, got:\n%s", rep.String())
	}
}

func TestCatchLeakedLockOnEarlyReturnAndBranch(t *testing.T) {
	src := `package leak

import "sync"

type Worker struct {
	mu sync.Mutex
}

func (w *Worker) EarlyReturnLeak(bad bool) int {
	w.mu.Lock()
	if bad {
		return -1
	}
	w.mu.Unlock()
	return 1
}

func (w *Worker) BranchLeak(flag bool) {
	w.mu.Lock()
	if flag {
		w.mu.Unlock()
	}
}
`
	rep, err := CheckSources("leak", map[string]string{"leak.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	leakCount := 0
	for _, f := range rep.Findings {
		if f.Kind == KindLeakedLock {
			leakCount++
		}
	}
	if leakCount < 2 {
		t.Fatalf("expected >= 2 KindLeakedLock findings, got %d:\n%s", leakCount, rep.String())
	}
}

func TestCatchMismatchedUnlock(t *testing.T) {
	src := `package mismatch

import "sync"

type Box struct {
	mu sync.RWMutex
}

func (b *Box) BadDefer() {
	b.mu.Lock()
	defer b.mu.RUnlock()
}
`
	rep, err := CheckSources("mismatch", map[string]string{"mismatch.go": src})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if !hasFinding(rep, KindMismatchedUnlock) {
		t.Fatalf("expected KindMismatchedUnlock, got:\n%s", rep.String())
	}
}

func TestCheckDirAndConcurrentRace(t *testing.T) {
	dir := t.TempDir()
	src := `package sample

import "sync"

type S struct{ mu sync.Mutex }

func (s *S) OK() {
	s.mu.Lock()
	defer s.mu.Unlock()
}
`
	if err := os.WriteFile(filepath.Join(dir, "sample.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := CheckDir(dir)
			if err != nil {
				t.Errorf("CheckDir error: %v", err)
				return
			}
			if !rep.Proved() {
				t.Errorf("expected PROVED, got %s", rep.String())
			}
		}()
	}
	wg.Wait()
}

func TestCheckDirRelativePathsAcrossWorktrees(t *testing.T) {
	root := t.TempDir()
	wtA := filepath.Join(root, ".worktrees", "wt-alpha")
	wtB := filepath.Join(root, ".worktrees", "wt-beta")
	src := `package sub

import "sync"

type Vault struct {
	mu sync.RWMutex
}

func (v *Vault) Outer() {
	v.mu.RLock()
	defer v.mu.RUnlock()
	v.inner()
}

func (v *Vault) inner() {
	v.mu.Lock()
	defer v.mu.Unlock()
}
`
	for _, wt := range []string{wtA, wtB} {
		subDir := filepath.Join(wt, "pkg", "sub")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", subDir, err)
		}
		if err := os.WriteFile(filepath.Join(subDir, "vault.go"), []byte(src), 0o600); err != nil {
			t.Fatalf("write vault.go: %v", err)
		}
	}

	repA, err := CheckDir(wtA)
	if err != nil {
		t.Fatalf("CheckDir(wtA): %v", err)
	}
	repB, err := CheckDir(wtB)
	if err != nil {
		t.Fatalf("CheckDir(wtB): %v", err)
	}
	if repA.Proved() || repB.Proved() {
		t.Fatalf("expected re-entrant lock finding in both worktrees")
	}

	const wantRel = "pkg/sub/vault.go"
	for name, rep := range map[string]*Report{"wtA": repA, "wtB": repB} {
		for _, f := range rep.Findings {
			if filepath.IsAbs(f.File) || strings.Contains(f.File, ".worktrees") || f.File != wantRel {
				t.Errorf("%s Finding.File = %q, want %q", name, f.File, wantRel)
			}
			for _, step := range f.Trace {
				if filepath.IsAbs(step.File) || strings.Contains(step.File, ".worktrees") || step.File != wantRel {
					t.Errorf("%s TraceStep.File = %q, want %q", name, step.File, wantRel)
				}
			}
		}
		for _, rf := range rep.ToReportFindings() {
			if filepath.IsAbs(rf.File) || strings.Contains(rf.File, ".worktrees") || rf.File != wantRel {
				t.Errorf("%s report.Finding.File = %q, want %q", name, rf.File, wantRel)
			}
			if strings.Contains(rf.Message, ".worktrees") || strings.Contains(rf.Message, root) {
				t.Errorf("%s report.Finding.Message leaked absolute worktree path: %s", name, rf.Message)
			}
		}
	}

	// Also verify RelativizePaths normalizes absolute paths produced by CheckFiles.
	absFile := filepath.Join(wtA, "pkg", "sub", "vault.go")
	fset := token.NewFileSet()
	astFile, err := parser.ParseFile(fset, absFile, src, 0)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	filesRep := CheckFiles(fset, "sub", []*ast.File{astFile}, nil)
	filesRep.RelativizePaths(wtA)
	if len(filesRep.Findings) == 0 {
		t.Fatalf("expected findings from CheckFiles")
	}
	for _, f := range filesRep.Findings {
		if f.File != wantRel {
			t.Errorf("RelativizePaths Finding.File = %q, want %q", f.File, wantRel)
		}
		for _, step := range f.Trace {
			if step.File != wantRel {
				t.Errorf("RelativizePaths TraceStep.File = %q, want %q", step.File, wantRel)
			}
		}
	}
}

func hasFinding(rep *Report, kind FindingKind) bool {
	for _, f := range rep.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

func BenchmarkLockCheck(b *testing.B) {
	src := `package bench

import "sync"

type Engine struct {
	muA sync.RWMutex
	muB sync.Mutex
}

func (e *Engine) Read() int {
	e.muA.RLock()
	defer e.muA.RUnlock()
	return 42
}

func (e *Engine) Update() {
	e.muA.Lock()
	defer e.muA.Unlock()
	e.muB.Lock()
	defer e.muB.Unlock()
}
`
	files := map[string]string{"engine.go": src}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rep, err := CheckSources("bench", files)
		if err != nil || !rep.Proved() {
			b.Fatalf("unexpected bench failure: err=%v rep=%v", err, rep)
		}
	}
}
