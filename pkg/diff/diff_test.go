package diff

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestParseUnifiedDiff(t *testing.T) {
	raw := `diff --git a/pkg/math/clamp.go b/pkg/math/clamp.go
index 111..222 100644
--- a/pkg/math/clamp.go
+++ b/pkg/math/clamp.go
@@ -10,0 +11,3 @@ func Clamp
+	if math.IsNaN(x) {
+		return lo
+	}
@@ -25 +28 @@ func Helper
-	return x
+	return x + 1
`
	m := ParseUnifiedDiff(raw)
	ranges := m["pkg/math/clamp.go"]
	if len(ranges) != 2 {
		t.Fatalf("expected 2 line ranges, got %+v", ranges)
	}
	if ranges[0] != (LineRange{Start: 11, End: 13}) {
		t.Errorf("unexpected range[0]: %+v", ranges[0])
	}
	if ranges[1] != (LineRange{Start: 28, End: 28}) {
		t.Errorf("unexpected range[1]: %+v", ranges[1])
	}
}

func TestComputeImpactAndFilterFindings(t *testing.T) {
	dir := t.TempDir()
	src := `package app

//syubil:requires d != 0
//syubil:no_div_zero
func leaf(a, d int) int {
	return a / d
}

func middle(x int) int {
	return leaf(x, 2)
}

func topEntry(x int) int {
	return middle(x)
}

func untouchedLegacy(x int) int {
	return x + 1
}
`
	fp := filepath.Join(dir, "app.go")
	if err := os.WriteFile(fp, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate editing line 6 inside leaf().
	changed := map[string][]LineRange{
		"app.go": {{Start: 6, End: 6}},
	}
	scope, err := ComputeImpact(dir, "origin/main", changed)
	if err != nil {
		t.Fatalf("ComputeImpact: %v", err)
	}
	if scope.TouchedFuncCount != 1 {
		t.Fatalf("expected 1 touched func, got %d", scope.TouchedFuncCount)
	}
	if scope.ContractedTouchedCount != 1 || scope.ContractCoveragePct != 100.0 {
		t.Fatalf("expected 100%% contract coverage on touched leaf, got %d (%.1f%%)",
			scope.ContractedTouchedCount, scope.ContractCoveragePct)
	}
	if scope.CallerFuncCount != 2 {
		t.Fatalf("expected 2 transitive callers (middle, topEntry), got %d (%+v)",
			scope.CallerFuncCount, scope.TransitiveCallers)
	}

	allFindings := []report.Finding{
		{RuleID: "SYUBIL001", File: fp, Line: 6, Function: "leaf"},
		{RuleID: "SYUBIL001", File: fp, Line: 10, Function: "middle"},
		{RuleID: "SYUBIL001", File: fp, Line: 14, Function: "topEntry"},
		{RuleID: "SYUBIL001", File: fp, Line: 18, Function: "untouchedLegacy"},
	}
	filtered := scope.FilterFindings(allFindings)
	if len(filtered) != 3 {
		t.Fatalf("expected 3 impacted findings (excluding untouchedLegacy), got %d: %+v", len(filtered), filtered)
	}
	for _, f := range filtered {
		if f.Function == "untouchedLegacy" {
			t.Fatalf("untouchedLegacy should have been filtered out")
		}
	}
}
