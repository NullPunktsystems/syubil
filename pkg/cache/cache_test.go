package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type samplePayload struct {
	FuncName string `json:"func"`
	Proved   bool   `json:"proved"`
	Checks   int    `json:"checks"`
}

func TestCachePersistenceAndInvalidation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".syubil-cache")
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	k1 := KeyForFile([]byte("package a\nfunc F() {}"), "sum1", "cfg1")
	k2 := KeyForFile([]byte("package a\nfunc F() { return }"), "sum1", "cfg1")
	k3 := KeyForFile([]byte("package a\nfunc F() {}"), "sum2", "cfg1")
	k4 := KeyForFile([]byte("package a\nfunc F() {}"), "sum1", "cfg2")
	if k1 == k2 || k1 == k3 || k1 == k4 {
		t.Fatal("cache keys must change on file, summary, or config mutation")
	}

	want := samplePayload{FuncName: "Clamp", Proved: true, Checks: 8}
	if err := st.Put(k1, want); err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Re-open fresh store to verify disk persistence.
	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	var got samplePayload
	if !st2.Get(k1, &got) {
		t.Fatal("expected cache hit on reopened store")
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if st2.Stats().Hits != 1 {
		t.Fatalf("hits = %d, want 1", st2.Stats().Hits)
	}
}

func TestCacheCorruptEntryRecoversGracefully(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := KeyForFile([]byte("corrupt"), "", "cfg")
	p := st.entryPath(key)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got samplePayload
	if st.Get(key, &got) {
		t.Fatal("corrupt JSON must return cache miss")
	}
}

func TestCacheConcurrentRaceSafety(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				key := KeyForFile([]byte(fmt.Sprintf("file-%d", i%5)), "sum", "cfg")
				val := samplePayload{FuncName: fmt.Sprintf("F%d", id), Proved: true, Checks: i}
				_ = st.Put(key, val)
				var dst samplePayload
				_ = st.Get(key, &dst)
			}
		}(g)
	}
	wg.Wait()

	removed, err := st.Prune(time.Hour)
	if err != nil || removed != 0 {
		t.Fatalf("Prune(1h) = (%d, %v), want (0, nil)", removed, err)
	}
	if err := st.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
}

func BenchmarkCacheHit(b *testing.B) {
	dir := b.TempDir()
	st, err := Open(dir)
	if err != nil {
		b.Fatal(err)
	}
	key := KeyForFile([]byte("package demo\nfunc Clamp(x, lo, hi float64) float64 { return x }"), "sum", "cfg")
	_ = st.Put(key, samplePayload{FuncName: "Clamp", Proved: true, Checks: 8})
	var dst samplePayload
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !st.Get(key, &dst) {
			b.Fatal("unexpected cache miss")
		}
	}
}
