package cache

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCacheV2DepGraphInvalidation(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Graph: app -> mid -> leaf; unrelated has no edge to leaf.
	st.PutPackage(&PackageResult{
		PkgKey:     "/repo/leaf",
		ConfigHash: "cfg1",
		ImportPath: "example.com/repo/leaf",
		Functions:  2,
	})
	st.PutPackage(&PackageResult{
		PkgKey:     "/repo/mid",
		ConfigHash: "cfg1",
		ImportPath: "example.com/repo/mid",
		Imports:    []string{"example.com/repo/leaf", "fmt"},
		Functions:  3,
	})
	st.PutPackage(&PackageResult{
		PkgKey:     "/repo/app",
		ConfigHash: "cfg1",
		ImportPath: "example.com/repo/app",
		Imports:    []string{"example.com/repo/mid"},
		Functions:  4,
		Findings: []CachedFinding{
			{
				RuleID:   "SYUBIL001",
				Kind:     "div_by_zero",
				Status:   "failed",
				Severity: "error",
				Package:  "example.com/repo/app",
				Function: "Run",
				File:     "app.go",
				Line:     12,
				Col:      5,
				Message:  "possible division by zero",
			},
		},
	})
	st.PutPackage(&PackageResult{
		PkgKey:     "/repo/unrelated",
		ConfigHash: "cfg1",
		ImportPath: "example.com/repo/unrelated",
		Imports:    []string{"strings"},
		Functions:  1,
	})

	if err := st.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Reload from disk and verify v2 index magic + round-trip fields.
	raw, err := os.ReadFile(filepath.Join(dir, indexFileName))
	if err != nil {
		t.Fatalf("read index.bin: %v", err)
	}
	if string(raw[:8]) != indexMagic {
		t.Fatalf("expected magic %q, got %q", indexMagic, string(raw[:8]))
	}

	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}

	// Test ExpandInvalidatedHits when leaf misses.
	probes := []PackageProbe{
		{PkgKey: "/repo/leaf"},
		{PkgKey: "/repo/mid"},
		{PkgKey: "/repo/app"},
		{PkgKey: "/repo/unrelated"},
	}
	hits := []LookupHit{
		{Hit: false}, // leaf changed
		{Hit: true, Result: st2.pkgs["/repo/mid"]},
		{Hit: true, Result: st2.pkgs["/repo/app"]},
		{Hit: true, Result: st2.pkgs["/repo/unrelated"]},
	}
	demoted := st2.ExpandInvalidatedHits(probes, hits)
	if demoted != 2 {
		t.Fatalf("expected 2 demoted hits (mid, app), got %d", demoted)
	}
	if hits[1].Hit || hits[2].Hit {
		t.Fatalf("expected mid and app to be invalidated")
	}
	if !hits[3].Hit {
		t.Fatalf("expected unrelated package to remain a cache hit")
	}

	// Test InvalidateAffected removes leaf, mid, app but keeps unrelated.
	removed := st2.InvalidateAffected([]string{"example.com/repo/leaf"})
	want := []string{"/repo/app", "/repo/leaf", "/repo/mid"}
	if !reflect.DeepEqual(removed, want) {
		t.Fatalf("InvalidateAffected = %v, want %v", removed, want)
	}
	if _, ok := st2.pkgs["/repo/unrelated"]; !ok {
		t.Fatalf("unrelated should remain cached")
	}
}
