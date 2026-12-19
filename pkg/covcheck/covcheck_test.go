package covcheck

import (
	"encoding/json"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/prover"
)

func TestProofBackedAssuranceAndBadge(t *testing.T) {
	src := `package aero

import "math"

//syubil:no_nan
func SafeSqrt(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
		return 0
	}
	return math.Sqrt(x)
}

func UnprovedHelper(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
`
	proverRep, err := prover.VerifySource("aero/math.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if !proverRep.OK() {
		t.Fatalf("expected SafeSqrt to be proved, got findings: %+v", proverRep.Findings())
	}

	spans, err := ExtractFuncSpans("github.com/example/aero/math.go", "aero", src, proverRep)
	if err != nil {
		t.Fatalf("ExtractFuncSpans: %v", err)
	}

	// Coverprofile:
	// - SafeSqrt lines 7..10: 2 stmts covered, 2 stmts uncovered (edge branch) -> ALL 4 ASSURED because SafeSqrt is PROVED!
	// - UnprovedHelper lines 14..17: 2 stmts covered, 2 stmts uncovered -> 2 CRITICAL GAP stmts!
	coverOut := `mode: atomic
github.com/example/aero/math.go:6.35,7.50 2 5
github.com/example/aero/math.go:8.3,8.11 2 0
github.com/example/aero/math.go:13.30,14.12 2 3
github.com/example/aero/math.go:15.3,15.12 2 0
`
	prof, err := ParseCoverProfileString(coverOut)
	if err != nil {
		t.Fatalf("ParseCoverProfileString: %v", err)
	}

	rep := Compute(prof, proverRep, spans)
	if rep.TotalStmts != 8 {
		t.Fatalf("TotalStmts = %d, want 8", rep.TotalStmts)
	}
	if rep.CoveredStmts != 4 {
		t.Fatalf("CoveredStmts = %d, want 4", rep.CoveredStmts)
	}
	if rep.ProvedStmts != 4 {
		t.Fatalf("ProvedStmts = %d, want 4", rep.ProvedStmts)
	}
	if rep.AssuredStmts != 6 {
		t.Fatalf("AssuredStmts = %d, want 6 (4 covered + 2 proved-uncovered)", rep.AssuredStmts)
	}
	if math.Abs(rep.LineCoveragePct-50.0) > 0.01 {
		t.Fatalf("LineCoveragePct = %.2f, want 50.0", rep.LineCoveragePct)
	}
	if math.Abs(rep.AssurancePct-75.0) > 0.01 {
		t.Fatalf("AssurancePct = %.2f, want 75.0", rep.AssurancePct)
	}
	if len(rep.CriticalGaps) != 1 || rep.CriticalGaps[0].FuncName != "UnprovedHelper" {
		t.Fatalf("expected 1 critical gap on UnprovedHelper, got %+v", rep.CriticalGaps)
	}

	term := rep.FormatTerminal()
	if !strings.Contains(term, "75.0%") || !strings.Contains(term, "UnprovedHelper") {
		t.Fatalf("unexpected terminal output:\n%s", term)
	}
	rawJSON, err := rep.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil || decoded.AssuredStmts != 6 {
		t.Fatalf("JSON round-trip failed: err=%v assured=%d", err, decoded.AssuredStmts)
	}

	// Verify SVG badge generation across all 3 color bands + XML escaping.
	svgHigh := RenderBadgeSVG("syubil assurance", 96.4)
	if !strings.Contains(svgHigh, "<svg") || !strings.Contains(svgHigh, "96.4%") || !strings.Contains(svgHigh, "#2e8b57") {
		t.Fatalf("unexpected high assurance SVG:\n%s", svgHigh)
	}
	svgMid := RenderBadgeSVG("syubil & cov", 75.0)
	if !strings.Contains(svgMid, "syubil &amp; cov") || !strings.Contains(svgMid, "#c87d20") {
		t.Fatalf("unexpected mid assurance SVG:\n%s", svgMid)
	}
	svgLow := RenderBadgeSVG("", 42.0)
	if !strings.Contains(svgLow, "#c43c35") || !strings.Contains(svgLow, "42.0%") {
		t.Fatalf("unexpected low assurance SVG:\n%s", svgLow)
	}

	// Concurrent safety under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := Compute(prof, proverRep, spans)
			_ = RenderBadgeSVG("syubil", r.AssurancePct)
		}()
	}
	wg.Wait()
}
