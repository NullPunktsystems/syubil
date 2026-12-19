package prover

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/cache"
)

func TestSMTMultiVariableLinearContracts(t *testing.T) {
	src := `package smtdemo

//syubil:requires finite(lo) && finite(hi) && lo <= hi
//syubil:ensures result >= lo && result <= hi
func Midpoint(lo, hi float64) float64 {
	return (lo + hi) / 2.0
}

//syubil:requires finite(x) && finite(y) && finite(maxMass) && x >= 0 && y >= 0 && x + y <= maxMass
//syubil:ensures result <= maxMass
func TotalMass(x, y, maxMass float64) float64 {
	return x + y
}

//syubil:requires offset >= 0 && n >= 0 && offset + n <= len(buf)
//syubil:no_oob
func SliceChunk(buf []byte, offset, n int) []byte {
	return buf[offset : offset+n]
}

//syubil:requires offset >= 0 && i >= 0 && offset + i < len(buf)
//syubil:no_oob
func ReadAt(buf []byte, offset, i int) byte {
	return buf[offset+i]
}

//syubil:requires finite(a) && finite(b) && finite(t) && a >= -1e6 && b <= 1e6 && a <= b && t >= 0 && t <= 1
//syubil:ensures result >= a && result <= b
func Lerp(a, b, t float64) float64 {
	return a + t*(b-a)
}
`
	rep, err := VerifySource("smtdemo.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if !rep.OK() {
		for _, f := range rep.Findings() {
			t.Errorf("unexpected SMT failure: %s", f.String())
		}
		t.Fatalf("expected all 5 SMT contracts to pass, %d failed", rep.FailedContracts)
	}
	if rep.ProvedContracts != 5 {
		t.Fatalf("ProvedContracts = %d, want 5", rep.ProvedContracts)
	}
}

func TestSMTRefutesInvalidLinearPostconditionWithCounterexample(t *testing.T) {
	src := `package smtneg

//syubil:requires finite(x) && finite(y) && x >= 0 && y >= 0 && x <= 10 && y <= 10
//syubil:ensures result <= 15
func ExceedsBudget(x, y float64) float64 {
	return x + y
}
`
	rep, err := VerifySource("smtneg.go", src)
	if err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if rep.OK() {
		t.Fatal("expected SMT to refute x+y <= 15 when x,y <= 10")
	}
	findings := rep.Findings()
	if len(findings) == 0 || findings[0].Counterexample == "" {
		t.Fatalf("expected concrete SMT counterexample, got %+v", findings)
	}
}

func TestVerifyPackagesCachedIncrementalHit(t *testing.T) {
	dir := t.TempDir()
	src := `package cachedemo
//syubil:requires finite(a) && finite(d)
//syubil:no_div_zero
func SafeDiv(a, d float64) float64 {
	if d == 0 {
		return 0
	}
	return a / d
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := cache.Open(filepath.Join(t.TempDir(), ".syubil-cache"))
	if err != nil {
		t.Fatal(err)
	}

	rep1, err := VerifyPackagesCached([]string{dir}, dir, store, "cfg-hash-1")
	if err != nil || !rep1.OK() || rep1.ProvedContracts != 1 {
		t.Fatalf("cold run failed: err=%v rep=%+v", err, rep1)
	}
	if store.Stats().Misses != 1 || store.Stats().Writes != 1 {
		t.Fatalf("expected 1 miss + 1 write on cold run, got %+v", store.Stats())
	}

	rep2, err := VerifyPackagesCached([]string{dir}, dir, store, "cfg-hash-1")
	if err != nil || !rep2.OK() || rep2.ProvedContracts != 1 {
		t.Fatalf("warm run failed: err=%v rep=%+v", err, rep2)
	}
	if store.Stats().Hits != 1 {
		t.Fatalf("expected 1 cache hit on warm run, got %+v", store.Stats())
	}
}
