package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestFingerprintResilientToLineShiftsAndWhitespace(t *testing.T) {
	f1 := report.Finding{
		RuleID:   "SYUBIL021",
		File:     "/repo/pkg/foo/bar.go",
		Line:     12,
		Function: "JoinAll",
		Snippet:  "\t\tout += item",
	}
	// Same finding shifted down by 40 lines with different indentation.
	f2 := report.Finding{
		RuleID:   "SYUBIL021",
		File:     "/repo/pkg/foo/bar.go",
		Line:     52,
		Function: "JoinAll",
		Snippet:  "    out   +=   item  ",
	}
	fp1 := Fingerprint("/repo", f1, "")
	fp2 := Fingerprint("/repo", f2, "")
	if fp1 != fp2 {
		t.Fatalf("expected identical fingerprint across line shift/whitespace: %s != %s", fp1, fp2)
	}
	if len(fp1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex, got %d (%q)", len(fp1), fp1)
	}

	// Different symbol must produce a different fingerprint.
	f3 := f2
	f3.Function = "OtherFunc"
	if Fingerprint("/repo", f3, "") == fp1 {
		t.Fatal("different symbol should produce distinct fingerprint")
	}
}

func TestFilterRatchetAndSummary(t *testing.T) {
	legacy1 := report.Finding{
		RuleID:   "SYUBIL021",
		Kind:     "quadratic_string_concat",
		File:     "/repo/a.go",
		Line:     10,
		Function: "Build",
		Snippet:  "s += x",
	}
	legacy2 := report.Finding{
		RuleID:   "SYUBIL022",
		Kind:     "dropped_context",
		File:     "/repo/b.go",
		Line:     20,
		Function: "Handle",
		Snippet:  "context.Background()",
	}
	base := Update("/repo", []report.Finding{legacy1, legacy2})
	if len(base.Entries) != 2 {
		t.Fatalf("expected 2 baseline entries, got %d", len(base.Entries))
	}

	// Simulate: legacy1 shifted to line 99 (still suppressed), legacy2 FIXED (resolved),
	// and a brand new SYUBIL029 finding introduced (hard fail).
	shiftedLegacy1 := legacy1
	shiftedLegacy1.Line = 99
	newFinding := report.Finding{
		RuleID:   "SYUBIL029",
		Kind:     "sql_injection",
		File:     "/repo/c.go",
		Line:     30,
		Function: "Query",
		Snippet:  `db.Query("SELECT " + id)`,
	}

	ratcheted, res := Ratchet("/repo", []report.Finding{shiftedLegacy1, newFinding}, base)
	if len(res.Suppressed) != 1 || res.Suppressed[0].RuleID != "SYUBIL021" {
		t.Fatalf("expected 1 suppressed finding (SYUBIL021), got %+v", res.Suppressed)
	}
	if len(res.NewFindings) != 1 || res.NewFindings[0].RuleID != "SYUBIL029" {
		t.Fatalf("expected 1 new finding (SYUBIL029), got %+v", res.NewFindings)
	}
	if len(res.Resolved) != 1 || res.Resolved[0].RuleID != "SYUBIL022" {
		t.Fatalf("expected 1 resolved entry (SYUBIL022), got %+v", res.Resolved)
	}
	if len(ratcheted.Entries) != 1 || ratcheted.Entries[0].RuleID != "SYUBIL021" {
		t.Fatalf("ratcheted baseline should only contain SYUBIL021, got %+v", ratcheted.Entries)
	}

	summary := res.FormatSummary()
	if !strings.Contains(summary, "FAIL") || !strings.Contains(summary, "1 new") ||
		!strings.Contains(summary, "1 suppressed") || !strings.Contains(summary, "1 resolved") {
		t.Fatalf("unexpected summary: %q", summary)
	}
}

func TestSaveLoadDeterministicRoundTrip(t *testing.T) {
	dir := t.TempDir()
	srcFile := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nfunc f() {\n\ts += x\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Finding without Snippet - Build should read line 3 from disk.
	f := report.Finding{
		RuleID:   "SYUBIL021",
		File:     srcFile,
		Line:     3,
		Function: "f",
	}
	b1 := Build(dir, []report.Finding{f})
	if len(b1.Entries) != 1 || b1.Entries[0].Snippet != "s += x" || b1.Entries[0].File != "main.go" {
		t.Fatalf("unexpected built entry: %+v", b1.Entries)
	}

	outPath := filepath.Join(dir, DefaultFilename)
	if err := Save(outPath, b1); err != nil {
		t.Fatalf("Save error: %v", err)
	}
	b2, err := Load(outPath)
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}
	m1, err := Marshal(b1)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Marshal(b2)
	if err != nil {
		t.Fatal(err)
	}
	if string(m1) != string(m2) {
		t.Fatalf("non-deterministic round-trip:\n%s\nvs\n%s", m1, m2)
	}
}

func TestDuplicateFingerprintsMatchedOneToOne(t *testing.T) {
	f1 := report.Finding{RuleID: "SYUBIL022", File: "/repo/a.go", Line: 10, Function: "F", Snippet: "defer x.Close()"}
	f2 := report.Finding{RuleID: "SYUBIL022", File: "/repo/a.go", Line: 20, Function: "F", Snippet: "defer x.Close()"}
	base := Build("/repo", []report.Finding{f1})
	res := Filter("/repo", []report.Finding{f1, f2}, base)
	if len(res.Suppressed) != 1 || len(res.NewFindings) != 1 {
		t.Fatalf("expected 1 suppressed and 1 new for duplicate fingerprint, got suppressed=%d new=%d",
			len(res.Suppressed), len(res.NewFindings))
	}
}

func BenchmarkFilter(b *testing.B) {
	findings := make([]report.Finding, 100)
	for i := range findings {
		findings[i] = report.Finding{
			RuleID:   "SYUBIL021",
			File:     "/repo/pkg/mod/file.go",
			Line:     i + 1,
			Function: "Fn",
			Snippet:  "s += item",
		}
	}
	base := Build("/repo", findings[:80])
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := Filter("/repo", findings, base)
		if len(res.NewFindings) != 20 || len(res.Suppressed) != 80 {
			b.Fatalf("unexpected counts: new=%d suppressed=%d", len(res.NewFindings), len(res.Suppressed))
		}
	}
}
