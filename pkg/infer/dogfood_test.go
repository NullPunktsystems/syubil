package infer

import (
	"bytes"
	"os"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// TestDogfoodLive runs automatic contract inference and hazard detection
// against a real Go repository when SYUBIL_DOGFOOD_DIR is set.
func TestDogfoodLive(t *testing.T) {
	dir := os.Getenv("SYUBIL_DOGFOOD_DIR")
	if dir == "" {
		t.Skip("set SYUBIL_DOGFOOD_DIR to run live dogfooding")
	}

	res, err := AnalyzeDir(dir, Options{Workers: 2})
	if err != nil {
		t.Fatalf("AnalyzeDir(%s): %v", dir, err)
	}

	counts := make(map[HazardKind]int)
	for _, h := range res.Hazards {
		counts[h.Kind]++
	}
	t.Logf("Scanned %s: %d packages, %d files, %d functions in %.2f ms",
		dir, res.Packages, res.Files, res.Functions, res.ElapsedMs)
	t.Logf("Inferred %d candidate contracts | Hazards: total=%d (div_zero=%d, math_domain=%d, nan_clamp=%d, oob=%d, nil_deref=%d)",
		res.Candidates, len(res.Hazards),
		counts[HazardDivZero], counts[HazardMathDomain], counts[HazardNaNClamp], counts[HazardOOB], counts[HazardNilDeref])

	// Print up to 15 high-signal hazards (prioritizing nan_clamp and math_domain).
	printed := 0
	for _, want := range []HazardKind{HazardNaNClamp, HazardMathDomain, HazardDivZero, HazardOOB, HazardNilDeref} {
		perKind := 0
		for _, h := range res.Hazards {
			if h.Kind != want {
				continue
			}
			t.Logf("  [%s] %s:%d %s: %s", h.RuleID, h.File, h.Line, h.Function, h.Message)
			printed++
			perKind++
			if perKind >= 3 || printed >= 15 {
				break
			}
		}
	}

	// Verify SARIF 2.1.0 generation succeeds on the full live report.
	rep := res.ToReport("0.1.0")
	var sarif bytes.Buffer
	if err := report.WriteSARIF(&sarif, rep, report.SARIFOptions{BaseDir: dir}); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	t.Logf("SARIF 2.1.0 payload size: %d bytes", sarif.Len())
}
