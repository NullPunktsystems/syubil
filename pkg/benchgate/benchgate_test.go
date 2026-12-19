package benchgate

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

const sampleBaseline = `goos: linux
goarch: amd64
pkg: github.com/NullPunktsystems/santokki/widget/dock
BenchmarkDockLayout4Zones-8     1800000    650.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-8     1800000    655.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-8     1800000    648.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-8     1800000    652.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-8     1800000    649.0 ns/op      0 B/op    0 allocs/op
BenchmarkNoisyKernel-8           500000   1000.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-8           500000   1400.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-8           500000    700.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-8           500000   1300.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-8           500000    900.0 ns/op     16 B/op    1 allocs/op
PASS
ok  	github.com/NullPunktsystems/santokki/widget/dock	4.123s
`

func TestParseAndBaseName(t *testing.T) {
	parsed, err := ParseString(sampleBaseline)
	if err != nil {
		t.Fatalf("ParseString: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 benchmark series, got %d", len(parsed))
	}
	dock := parsed["BenchmarkDockLayout4Zones-8"]
	if dock == nil || len(dock.NsValues) != 5 {
		t.Fatalf("expected 5 samples for BenchmarkDockLayout4Zones-8, got %+v", dock)
	}
	if got := BaseName("BenchmarkDockLayout4Zones-16"); got != "BenchmarkDockLayout4Zones" {
		t.Fatalf("BaseName mismatch: %q", got)
	}
	if got := BaseName("BenchmarkNonNumeric-foo"); got != "BenchmarkNonNumeric-foo" {
		t.Fatalf("BaseName should not strip non-numeric suffix: %q", got)
	}
}

func TestZeroAllocBudgetAndWelchRegression(t *testing.T) {
	base, err := ParseString(sampleBaseline)
	if err != nil {
		t.Fatalf("ParseString baseline: %v", err)
	}

	// Current run:
	// 1. BenchmarkDockLayout4Zones-2 regresses +35% AND allocates 1 alloc/op -> MUST FAIL both!
	// 2. BenchmarkNoisyKernel-2 shifts +12% median but with huge variance (p >> 0.05) -> MUST PASS!
	currText := `
BenchmarkDockLayout4Zones-2     1200000    880.0 ns/op     32 B/op    1 allocs/op
BenchmarkDockLayout4Zones-2     1200000    885.0 ns/op     32 B/op    1 allocs/op
BenchmarkDockLayout4Zones-2     1200000    878.0 ns/op     32 B/op    1 allocs/op
BenchmarkDockLayout4Zones-2     1200000    882.0 ns/op     32 B/op    1 allocs/op
BenchmarkDockLayout4Zones-2     1200000    879.0 ns/op     32 B/op    1 allocs/op
BenchmarkNoisyKernel-2           500000   1120.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-2           500000   1500.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-2           500000    750.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-2           500000   1450.0 ns/op     16 B/op    1 allocs/op
BenchmarkNoisyKernel-2           500000    800.0 ns/op     16 B/op    1 allocs/op
`
	curr, err := ParseString(currText)
	if err != nil {
		t.Fatalf("ParseString current: %v", err)
	}

	tomlCfg := `
[benchgate]
max_regression_pct = 10.0
alpha = 0.05
ignore_cpu_suffix = true

[[benchgate.budget]]
pattern = "BenchmarkDock*"
max_allocs_per_op = 0
max_bytes_per_op = 0
`
	pol, err := ParseTOMLPolicy(tomlCfg)
	if err != nil {
		t.Fatalf("ParseTOMLPolicy: %v", err)
	}

	res := Evaluate(base, curr, pol)
	if res.Passed {
		t.Fatalf("expected gate FAIL, got PASS:\n%s", res.FormatTerminal())
	}

	seenKinds := map[string]bool{}
	for _, v := range res.Violations {
		seenKinds[v.Benchmark+":"+v.Kind] = true
	}
	for _, want := range []string{
		"BenchmarkDockLayout4Zones:alloc_budget",
		"BenchmarkDockLayout4Zones:bytes_budget",
		"BenchmarkDockLayout4Zones:regression",
	} {
		if !seenKinds[want] {
			t.Errorf("missing expected violation %q (got %+v)", want, res.Violations)
		}
	}
	if seenKinds["BenchmarkNoisyKernel:regression"] {
		t.Errorf("noisy non-significant shift should NOT fail Welch t-test")
	}

	term := res.FormatTerminal()
	if !strings.Contains(term, "FAIL") || !strings.Contains(term, "BenchmarkDockLayout4Zones") {
		t.Errorf("unexpected terminal output:\n%s", term)
	}
	rawJSON, err := res.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	var decoded Result
	if err := json.Unmarshal(rawJSON, &decoded); err != nil || decoded.Passed {
		t.Fatalf("JSON round-trip failed: err=%v passed=%v", err, decoded.Passed)
	}
}

func TestPassCleanAndConcurrentSafety(t *testing.T) {
	base, _ := ParseString(sampleBaseline)
	// Identical fast 0-alloc run -> PASS!
	currText := `
BenchmarkDockLayout4Zones-2     1900000    620.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-2     1900000    625.0 ns/op      0 B/op    0 allocs/op
BenchmarkDockLayout4Zones-2     1900000    622.0 ns/op      0 B/op    0 allocs/op
`
	curr, _ := ParseString(currText)
	zero := 0.0
	pol := DefaultPolicy()
	pol.Budgets = []Budget{{Pattern: "BenchmarkDock*", MaxAllocsPerOp: &zero}}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := Evaluate(base, curr, pol)
			if !res.Passed {
				t.Errorf("expected PASS for faster 0-alloc run, got violations: %+v", res.Violations)
			}
		}()
	}
	wg.Wait()
}
