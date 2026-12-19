package infer

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

const testSampleSrc = `package sample

import (
	"errors"
	"math"
)

type Vec2 struct{ X, Y float64 }

func SafeClamp(x, lo, hi float64) float64 {
	if math.IsNaN(x) {
		return lo
	}
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func BuggyClamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}

func SafeDiv(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

func CheckedDiv(a, b float64) (float64, error) {
	if b == 0 {
		return 0, errors.New("zero denominator")
	}
	return a / b, nil
}

func UnsafeDiv(a, b float64) float64 {
	return a / b
}

func PrandtlGlauert(mach float64) float64 {
	return 1.0 / math.Sqrt(1.0-mach*mach)
}

func SafeHypot(x, y float64) float64 {
	return math.Sqrt(x*x + y*y)
}

func SafeSum(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	total := xs[0]
	for i := 1; i < len(xs); i++ {
		total += xs[i]
	}
	return total
}

func UnsafeIndex(xs []float64, i int) float64 {
	return xs[i]
}

func SafeDeref(v *Vec2) float64 {
	if v == nil {
		return 0
	}
	return v.X
}

func UnsafeDeref(v *Vec2) float64 {
	return v.X
}

func SignBit(x float64) int {
	if x < 0 {
		return -1
	}
	return 1
}
`

func findSummary(t *testing.T, res *Result, name string) FuncSummary {
	t.Helper()
	for _, s := range res.Summaries {
		if s.Function == name {
			return s
		}
	}
	t.Fatalf("function %q not found in summaries", name)
	return FuncSummary{}
}

func hasCandidate(s FuncSummary, substr string) bool {
	for _, c := range s.Candidates {
		if strings.Contains(c.Directive, substr) {
			return true
		}
	}
	return false
}

func hasHazard(s FuncSummary, kind HazardKind) bool {
	for _, h := range s.Hazards {
		if h.Kind == kind {
			return true
		}
	}
	return false
}

func TestInferContractsAndHazards(t *testing.T) {
	res, err := AnalyzeFile("sample.go", testSampleSrc, Options{})
	if err != nil {
		t.Fatalf("AnalyzeFile error: %v", err)
	}

	// Verify EVERY inferred directive parses cleanly with pkg/contract!
	for _, s := range res.Summaries {
		for _, c := range s.Candidates {
			dir, ok, err := contract.ParseDirectiveLine(c.Directive)
			if err != nil || !ok {
				t.Fatalf("inferred directive %q for %s failed contract.ParseDirectiveLine: ok=%v err=%v",
					c.Directive, s.Function, ok, err)
			}
			if dir.Kind != c.Kind {
				t.Fatalf("directive %q kind mismatch: got %v want %v", c.Directive, dir.Kind, c.Kind)
			}
		}
	}

	// SafeClamp: finite clamp ensures, zero hazards.
	safeClamp := findSummary(t, res, "SafeClamp")
	if len(safeClamp.Hazards) != 0 {
		t.Fatalf("SafeClamp expected 0 hazards, got %+v", safeClamp.Hazards)
	}
	if !hasCandidate(safeClamp, "//syubil:ensures finite(result) && result >= lo && result <= hi") {
		t.Fatalf("SafeClamp missing finite clamp ensures: %+v", safeClamp.Candidates)
	}

	// BuggyClamp: catches NaN clamp bypass.
	buggyClamp := findSummary(t, res, "BuggyClamp")
	if !hasHazard(buggyClamp, HazardNaNClamp) {
		t.Fatalf("BuggyClamp expected HazardNaNClamp, got %+v", buggyClamp.Hazards)
	}

	// SafeDiv: infers //syubil:no_div_zero, 0 hazards.
	safeDiv := findSummary(t, res, "SafeDiv")
	if len(safeDiv.Hazards) != 0 || !hasCandidate(safeDiv, "//syubil:no_div_zero") {
		t.Fatalf("SafeDiv unexpected result: candidates=%+v hazards=%+v", safeDiv.Candidates, safeDiv.Hazards)
	}

	// CheckedDiv: infers //syubil:requires b != 0 and //syubil:no_div_zero.
	checkedDiv := findSummary(t, res, "CheckedDiv")
	if !hasCandidate(checkedDiv, "//syubil:requires b != 0") || !hasCandidate(checkedDiv, "//syubil:no_div_zero") {
		t.Fatalf("CheckedDiv missing expected candidates: %+v", checkedDiv.Candidates)
	}

	// UnsafeDiv: catches div_zero hazard.
	unsafeDiv := findSummary(t, res, "UnsafeDiv")
	if !hasHazard(unsafeDiv, HazardDivZero) {
		t.Fatalf("UnsafeDiv expected HazardDivZero, got %+v", unsafeDiv.Hazards)
	}

	// PrandtlGlauert: catches math.Sqrt domain hazard.
	pg := findSummary(t, res, "PrandtlGlauert")
	if !hasHazard(pg, HazardMathDomain) {
		t.Fatalf("PrandtlGlauert expected HazardMathDomain, got %+v", pg.Hazards)
	}

	// SafeHypot: x*x + y*y is provably >= 0 -> 0 hazards + ensures result >= 0.
	hypot := findSummary(t, res, "SafeHypot")
	if len(hypot.Hazards) != 0 || !hasCandidate(hypot, "//syubil:ensures result >= 0") {
		t.Fatalf("SafeHypot unexpected result: candidates=%+v hazards=%+v", hypot.Candidates, hypot.Hazards)
	}

	// SafeSum: 0 hazards + //syubil:no_oob.
	safeSum := findSummary(t, res, "SafeSum")
	if len(safeSum.Hazards) != 0 || !hasCandidate(safeSum, "//syubil:no_oob") {
		t.Fatalf("SafeSum unexpected result: candidates=%+v hazards=%+v", safeSum.Candidates, safeSum.Hazards)
	}

	// UnsafeIndex: catches OOB hazard.
	unsafeIdx := findSummary(t, res, "UnsafeIndex")
	if !hasHazard(unsafeIdx, HazardOOB) {
		t.Fatalf("UnsafeIndex expected HazardOOB, got %+v", unsafeIdx.Hazards)
	}

	// SafeDeref vs UnsafeDeref.
	safeDeref := findSummary(t, res, "SafeDeref")
	if len(safeDeref.Hazards) != 0 || !hasCandidate(safeDeref, "//syubil:no_nil") {
		t.Fatalf("SafeDeref unexpected result: candidates=%+v hazards=%+v", safeDeref.Candidates, safeDeref.Hazards)
	}
	unsafeDeref := findSummary(t, res, "UnsafeDeref")
	if !hasHazard(unsafeDeref, HazardNilDeref) {
		t.Fatalf("UnsafeDeref expected HazardNilDeref, got %+v", unsafeDeref.Hazards)
	}

	// SignBit: constant bounds [-1, 1].
	signBit := findSummary(t, res, "SignBit")
	if !hasCandidate(signBit, "//syubil:ensures result >= -1 && result <= 1") {
		t.Fatalf("SignBit missing constant range ensures: %+v", signBit.Candidates)
	}

	// Report & SARIF integration check.
	rep := res.ToReport("0.1.0")
	var sarifBuf bytes.Buffer
	if err := report.WriteSARIF(&sarifBuf, rep, report.SARIFOptions{Indent: false}); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	if !strings.Contains(sarifBuf.String(), "SYUBIL001") || !strings.Contains(sarifBuf.String(), "SYUBIL003") {
		t.Fatalf("SARIF missing expected rule IDs: %s", sarifBuf.String())
	}
}

func TestAnalyzeDirRecursive(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "pkg", "mathx")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "math.go"), []byte(testSampleSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzeDir(dir, Options{Workers: 2})
	if err != nil {
		t.Fatalf("AnalyzeDir error: %v", err)
	}
	if res.Files != 1 || res.Functions != 12 || res.Candidates == 0 || len(res.Hazards) == 0 {
		t.Fatalf("unexpected AnalyzeDir summary: files=%d funcs=%d candidates=%d hazards=%d",
			res.Files, res.Functions, res.Candidates, len(res.Hazards))
	}
}

func BenchmarkInferSample(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := AnalyzeFile("sample.go", testSampleSrc, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
