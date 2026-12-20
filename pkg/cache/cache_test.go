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

	// Verify single compact binary index file (no per-entry JSON file storm).
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != indexFileName {
		t.Fatalf("expected single %s in cache dir, got %d entries", indexFileName, len(entries))
	}

	// Re-open fresh store to verify binary index persistence.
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

func TestStatFastPathAndSoundSHA256Fallback(t *testing.T) {
	wsDir := t.TempDir()
	cacheDir := filepath.Join(t.TempDir(), ".syubil-cache")

	fileA := filepath.Join(wsDir, "a.go")
	fileB := filepath.Join(wsDir, "b.go")
	srcA := []byte("package demo\nfunc A(x int) int { return x + 1 }\n")
	srcB := []byte("package demo\nfunc B(y int) int { return y * 2 }\n")
	if err := os.WriteFile(fileA, srcA, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, srcB, 0o644); err != nil {
		t.Fatal(err)
	}

	st, err := Open(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	relFiles := []string{"a.go", "b.go"}
	stamps, err := ComputeFileStamps(wsDir, relFiles, [][]byte{srcA, srcB})
	if err != nil {
		t.Fatalf("ComputeFileStamps: %v", err)
	}

	st.PutPackage(&PackageResult{
		PkgKey:     "example.com/demo",
		ConfigHash: "cfg-v1",
		Functions:  2,
		Findings: []CachedFinding{
			{
				RuleID:   "SYUBIL001",
				Kind:     "divzero",
				Status:   "proved",
				Severity: "note",
				Package:  "example.com/demo",
				Function: "A",
				File:     fileA,
				Line:     2,
				Col:      1,
				Message:  "proved",
			},
		},
		Files: stamps,
	})
	if err := st.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Reopen from disk and verify Tier 1 stat fast-path hit.
	st2, err := Open(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	hit := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v1")
	if !hit.Hit || !hit.FastStatHit || hit.HashHit {
		t.Fatalf("expected FastStatHit, got %+v", hit)
	}
	if hit.Result.Functions != 2 || len(hit.Result.Findings) != 1 || hit.Result.Findings[0].RuleID != "SYUBIL001" {
		t.Fatalf("unexpected cached payload: %+v", hit.Result)
	}

	// Touch mtime without changing content => Tier 2 sound SHA-256 hit!
	future := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(fileA, future, future); err != nil {
		t.Fatal(err)
	}
	hit2 := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v1")
	if !hit2.Hit || hit2.FastStatHit || !hit2.HashHit {
		t.Fatalf("expected sound SHA-256 HashHit on mtime-only change, got %+v", hit2)
	}

	// Next lookup after mtime refresh must return to Tier 1 stat fast-path.
	hit3 := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v1")
	if !hit3.Hit || !hit3.FastStatHit {
		t.Fatalf("expected FastStatHit after mtime refresh, got %+v", hit3)
	}

	// Config hash change => immediate miss.
	if missCfg := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v2"); missCfg.Hit {
		t.Fatal("expected cache miss on config hash change")
	}

	// Same-size content mutation (same byte length, different byte, different mtime) => miss.
	sameLenMut := []byte("package demo\nfunc A(x int) int { return x + 2 }\n")
	if len(sameLenMut) != len(srcA) {
		t.Fatalf("test bug: lengths differ %d vs %d", len(sameLenMut), len(srcA))
	}
	if err := os.WriteFile(fileA, sameLenMut, 0o644); err != nil {
		t.Fatal(err)
	}
	later := future.Add(2 * time.Second)
	if err := os.Chtimes(fileA, later, later); err != nil {
		t.Fatal(err)
	}
	if missSameLen := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v1"); missSameLen.Hit {
		t.Fatal("expected cache miss on same-size content mutation")
	}

	// Different-size content mutation => immediate miss without hashing.
	if err := os.WriteFile(fileA, []byte("package demo\nfunc A(x int) int { return x + 1000 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if missDiffLen := st2.LookupPackage("example.com/demo", wsDir, relFiles, "cfg-v1"); missDiffLen.Hit {
		t.Fatal("expected cache miss on size mutation")
	}
}

func TestCacheCorruptIndexRecoversGracefully(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"garbage", []byte("{not-binary-index")},
		{"bad_magic", append([]byte("BADMAGIC"), make([]byte, 32)...)},
		{"truncated", []byte(indexMagic)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, indexFileName), tc.raw, 0o644); err != nil {
				t.Fatal(err)
			}
			st, err := Open(dir)
			if err != nil {
				t.Fatalf("Open should recover from corrupt index, got err: %v", err)
			}
			var got samplePayload
			if st.Get("any-key", &got) {
				t.Fatal("corrupt index must return cache miss")
			}
			// Store must remain usable and overwrite corrupt index cleanly.
			if err := st.Put("ok", samplePayload{FuncName: "F", Proved: true, Checks: 1}); err != nil {
				t.Fatalf("Put after recovery: %v", err)
			}
			st2, err := Open(dir)
			if err != nil {
				t.Fatalf("re-Open after recovery: %v", err)
			}
			if !st2.Get("ok", &got) || got.FuncName != "F" {
				t.Fatalf("expected valid hit after recovery, got %+v", got)
			}
		})
	}

	// Also test single-bit CRC corruption on a valid index.
	t.Run("crc_bitflip", func(t *testing.T) {
		dir := t.TempDir()
		st, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Put("k", samplePayload{FuncName: "BitFlip", Proved: true, Checks: 3}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(st.IndexPath())
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-5] ^= 0x01
		if err := os.WriteFile(st.IndexPath(), raw, 0o644); err != nil {
			t.Fatal(err)
		}
		st2, err := Open(dir)
		if err != nil {
			t.Fatalf("Open after CRC flip: %v", err)
		}
		var got samplePayload
		if st2.Get("k", &got) {
			t.Fatal("CRC-corrupted index must not return cache hit")
		}
	})
}

func TestCacheConcurrentRaceSafety(t *testing.T) {
	wsDir := t.TempDir()
	cacheDir := t.TempDir()

	probes := make([]PackageProbe, 12)
	for i := range probes {
		pkgDir := filepath.Join(wsDir, fmt.Sprintf("pkg%d", i))
		if err := os.MkdirAll(pkgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(pkgDir, "f.go")
		if err := os.WriteFile(f, []byte(fmt.Sprintf("package pkg%d\nfunc F() int { return %d }\n", i, i)), 0o644); err != nil {
			t.Fatal(err)
		}
		probes[i] = PackageProbe{
			PkgKey:   fmt.Sprintf("mod/pkg%d", i),
			Dir:      pkgDir,
			RelFiles: []string{"f.go"},
		}
	}

	st, err := Open(cacheDir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				key := KeyForFile([]byte(fmt.Sprintf("file-%d", i%5)), "sum", "cfg")
				val := samplePayload{FuncName: fmt.Sprintf("F%d", id), Proved: true, Checks: i}
				_ = st.Put(key, val)
				var dst samplePayload
				_ = st.Get(key, &dst)

				p := probes[(id+i)%len(probes)]
				stamps, err := ComputeFileStamps(p.Dir, p.RelFiles, nil)
				if err == nil {
					st.PutPackage(&PackageResult{
						PkgKey:     p.PkgKey,
						ConfigHash: "cfg",
						Functions:  1,
						Files:      stamps,
					})
				}
				_ = st.LookupPackagesParallel(probes, "cfg", 4)
				_ = st.Flush()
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

func BenchmarkWarmCacheLookup(b *testing.B) {
	wsDir := b.TempDir()
	cacheDir := b.TempDir()

	const numPkgs = 40
	const filesPerPkg = 4
	probes := make([]PackageProbe, numPkgs)

	st, err := Open(cacheDir)
	if err != nil {
		b.Fatal(err)
	}

	for p := 0; p < numPkgs; p++ {
		pkgDir := filepath.Join(wsDir, fmt.Sprintf("pkg%02d", p))
		if err := os.MkdirAll(pkgDir, 0o755); err != nil {
			b.Fatal(err)
		}
		relFiles := make([]string, filesPerPkg)
		raws := make([][]byte, filesPerPkg)
		for f := 0; f < filesPerPkg; f++ {
			name := fmt.Sprintf("file_%d.go", f)
			relFiles[f] = name
			raws[f] = []byte(fmt.Sprintf("package pkg%02d\nfunc Fn%d(x int) int { return x + %d }\n", p, f, f))
			if err := os.WriteFile(filepath.Join(pkgDir, name), raws[f], 0o644); err != nil {
				b.Fatal(err)
			}
		}
		stamps, err := ComputeFileStamps(pkgDir, relFiles, raws)
		if err != nil {
			b.Fatal(err)
		}
		key := fmt.Sprintf("example.com/ws/pkg%02d", p)
		probes[p] = PackageProbe{PkgKey: key, Dir: pkgDir, RelFiles: relFiles}
		st.PutPackage(&PackageResult{
			PkgKey:     key,
			ConfigHash: "bench-cfg-v1",
			Functions:  filesPerPkg,
			Files:      stamps,
		})
	}
	if err := st.Flush(); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reopened, err := Open(cacheDir)
		if err != nil {
			b.Fatal(err)
		}
		hits := reopened.LookupPackagesParallel(probes, "bench-cfg-v1", 0)
		for _, h := range hits {
			if !h.FastStatHit {
				b.Fatalf("expected FastStatHit, got %+v", h)
			}
		}
	}
}
