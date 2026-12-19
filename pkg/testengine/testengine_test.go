package testengine

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/workspace"
)

func parseContractFromSource(t *testing.T, src string) *contract.FuncContract {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse source: %v", err)
	}
	specs := ExtractFuncSpecs(fset, []*ast.File{f}, "sample", false)
	if len(specs) == 0 {
		t.Fatal("expected at least one FuncSpec")
	}
	return specs[0].Contract
}

func TestGenerateBoundaryVectorsFloat64AndContractHints(t *testing.T) {
	t.Parallel()
	src := `package sample

//syubil:requires finite(x)
//syubil:requires x >= 10.5 && x <= 100.0
//syubil:no_nan
func Clamp(x float64) float64 { return x }
`
	fc := parseContractFromSource(t, src)
	vecs := GenerateBoundaryVectors(ParamSpec{Name: "x", Type: "float64"}, fc)
	if len(vecs) < 15 {
		t.Fatalf("expected >=15 float64 vectors with contract hints, got %d", len(vecs))
	}

	wantKinds := map[string]bool{
		"nan":                false,
		"pos_inf":            false,
		"neg_inf":            false,
		"neg_zero":           false,
		"smallest_nonzero":   false,
		"max_float":          false,
		"boundary_eq":        false,
		"boundary_minus_ulp": false,
		"boundary_plus_ulp":  false,
	}
	has105 := false
	has100 := false
	for _, v := range vecs {
		if _, ok := wantKinds[v.Kind]; ok {
			wantKinds[v.Kind] = true
		}
		if v.HasNumeric && !math.IsNaN(v.FloatVal) {
			if v.FloatVal == 10.5 {
				has105 = true
			}
			if v.FloatVal == 100.0 {
				has100 = true
			}
		}
	}
	for k, found := range wantKinds {
		if !found {
			t.Errorf("missing expected float64 vector kind %q", k)
		}
	}
	if !has105 || !has100 {
		t.Errorf("expected requires boundary constants 10.5 and 100.0 in vectors (got 10.5=%v, 100=%v)", has105, has100)
	}
}

func TestGenerateBoundaryVectorsIntStringSlice(t *testing.T) {
	t.Parallel()
	src := `package sample

//syubil:requires n >= 5 && len(s) >= 3 && len(buf) >= 2
func Process(n int64, s string, buf []byte, xs []float64, p *int) {}
`
	fc := parseContractFromSource(t, src)

	intVecs := GenerateBoundaryVectors(ParamSpec{Name: "n", Type: "int64"}, fc)
	seenInt := make(map[int64]bool)
	for _, v := range intVecs {
		seenInt[v.IntVal] = true
	}
	for _, want := range []int64{math.MinInt64, math.MaxInt64, 0, -1, 1, 4, 5, 6} {
		if !seenInt[want] {
			t.Errorf("missing expected int64 vector %d", want)
		}
	}

	strVecs := GenerateBoundaryVectors(ParamSpec{Name: "s", Type: "string"}, fc)
	hasInvalidUTF8 := false
	hasLen3 := false
	for _, v := range strVecs {
		if v.Kind == "invalid_utf8" {
			hasInvalidUTF8 = true
		}
		if v.Kind == "boundary_len" && len(v.StringVal) == 3 {
			hasLen3 = true
		}
	}
	if !hasInvalidUTF8 || !hasLen3 {
		t.Errorf("string vectors missing invalid_utf8=%v or boundary_len(3)=%v", hasInvalidUTF8, hasLen3)
	}

	byteVecs := GenerateBoundaryVectors(ParamSpec{Name: "buf", Type: "[]byte"}, fc)
	hasNil, hasEmpty := false, false
	for _, v := range byteVecs {
		if v.Kind == "nil_slice" && v.IsNil {
			hasNil = true
		}
		if v.Kind == "empty_slice" {
			hasEmpty = true
		}
	}
	if !hasNil || !hasEmpty {
		t.Errorf("[]byte vectors missing nil=%v or empty=%v", hasNil, hasEmpty)
	}

	sliceVecs := GenerateBoundaryVectors(ParamSpec{Name: "xs", Type: "[]float64"}, fc)
	if len(sliceVecs) < 4 {
		t.Errorf("expected >=4 []float64 vectors, got %d", len(sliceVecs))
	}

	ptrVecs := GenerateBoundaryVectors(ParamSpec{Name: "p", Type: "*int"}, fc)
	if len(ptrVecs) != 2 || !ptrVecs[0].IsNil {
		t.Errorf("expected nil + non-nil pointer vectors, got %+v", ptrVecs)
	}
}

func TestCounterexampleShrinking(t *testing.T) {
	t.Parallel()

	bestInt, steps := ShrinkInt(1_000_000, func(x int64) bool { return x >= 42 })
	if bestInt != 42 || steps == 0 {
		t.Errorf("ShrinkInt(1e6, >=42) = (%d, %d), want (42, >0)", bestInt, steps)
	}

	bestNeg, _ := ShrinkInt(-50_000, func(x int64) bool { return x <= -17 })
	if bestNeg != -17 {
		t.Errorf("ShrinkInt(-50000, <=-17) = %d, want -17", bestNeg)
	}

	bestFloat, fSteps := ShrinkFloat(1e6, func(x float64) bool { return x >= 12.5 })
	if bestFloat < 12.5 || bestFloat > 12.6 || fSteps == 0 {
		t.Errorf("ShrinkFloat(1e6, >=12.5) = (%g, %d), want ~12.5", bestFloat, fSteps)
	}

	bestStr, sSteps := ShrinkString("prefix_hello_BUG_suffix_12345", func(s string) bool {
		return strings.Contains(s, "BUG")
	})
	if bestStr != "BUG" || sSteps == 0 {
		t.Errorf("ShrinkString = (%q, %d), want (\"BUG\", >0)", bestStr, sSteps)
	}

	bestBytes, _ := ShrinkBytes([]byte{1, 2, 0xff, 3, 4, 5}, func(b []byte) bool {
		for _, c := range b {
			if c == 0xff {
				return true
			}
		}
		return false
	})
	if len(bestBytes) != 1 || bestBytes[0] != 0xff {
		t.Errorf("ShrinkBytes = %v, want [255]", bestBytes)
	}

	bestSlice, _ := ShrinkSlice([]int{1, 2, 99, 4, 5}, func(s []int) bool {
		for _, v := range s {
			if v == 99 {
				return true
			}
		}
		return false
	})
	if len(bestSlice) != 1 || bestSlice[0] != 99 {
		t.Errorf("ShrinkSlice = %v, want [99]", bestSlice)
	}
}

func TestGenerateAndRunPropTests(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/proptestdemo\n\ngo 1.24\n")
	writeFile(t, filepath.Join(dir, "mathops.go"), `package proptestdemo

import "math"

//syubil:requires finite(x)
//syubil:ensures result >= 0 && result <= 1
//syubil:no_nan
func Clamp01(x float64) float64 {
	if x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

//syubil:requires x >= -1
//syubil:no_nan
func BuggySqrt(x float64) float64 {
	return math.Sqrt(x)
}
`)

	res, _, err := RunGeneratedPropTests(context.Background(), dir, DefaultPropTestOptions(), false)
	if err != nil {
		t.Fatalf("RunGeneratedPropTests: %v", err)
	}
	if res.Total < 2 {
		t.Fatalf("expected >=2 generated prop tests, got %d", res.Total)
	}

	statusByName := make(map[string]string)
	for _, tc := range res.Tests {
		statusByName[tc.Name] = tc.Status
	}
	if statusByName["TestSyubilProp_Clamp01"] != "PASS" {
		t.Errorf("expected TestSyubilProp_Clamp01 PASS, got %q", statusByName["TestSyubilProp_Clamp01"])
	}
	if statusByName["TestSyubilProp_BuggySqrt"] != "FAIL" {
		t.Errorf("expected TestSyubilProp_BuggySqrt FAIL (catching NaN at x=-1), got %q", statusByName["TestSyubilProp_BuggySqrt"])
	}

	// Ensure temporary generated test file was cleaned up.
	if _, err := os.Stat(filepath.Join(dir, "syubil_prop_syubil_gen_test.go")); !os.IsNotExist(err) {
		t.Errorf("expected generated prop test file to be cleaned up when keepFile=false")
	}
}

func TestParseGoTestJSONAndLeaderboard(t *testing.T) {
	t.Parallel()
	sample := strings.Join([]string{
		`{"Action":"run","Package":"example.com/a","Test":"TestFast"}`,
		`{"Action":"pass","Package":"example.com/a","Test":"TestFast","Elapsed":0.01}`,
		`{"Action":"run","Package":"example.com/a","Test":"TestSlow"}`,
		`{"Action":"output","Package":"example.com/a","Test":"TestSlow","Output":"boom\n"}`,
		`{"Action":"fail","Package":"example.com/a","Test":"TestSlow","Elapsed":0.75}`,
		`{"Action":"run","Package":"example.com/a","Test":"TestSkipped"}`,
		`{"Action":"skip","Package":"example.com/a","Test":"TestSkipped","Elapsed":0.0}`,
		`{"Action":"fail","Package":"example.com/a","Elapsed":0.80}`,
	}, "\n")

	var events int
	res, err := ParseGoTestJSON(strings.NewReader(sample), func(TestEvent) { events++ })
	if err != nil {
		t.Fatalf("ParseGoTestJSON: %v", err)
	}
	if events != 8 {
		t.Errorf("expected 8 streamed events, got %d", events)
	}
	if res.Total != 3 || res.Passed != 1 || res.Failed != 1 || res.Skipped != 1 {
		t.Errorf("unexpected counts: %+v", res)
	}
	if len(res.Slowest) != 3 || res.Slowest[0].Name != "TestSlow" {
		t.Errorf("expected TestSlow first on leaderboard, got %+v", res.Slowest)
	}
}

func TestRunnerStage1FailFastAndPluggableChecker(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/failfast\n\ngo 1.24\n")
	writeFile(t, filepath.Join(dir, "div.go"), `package failfast

//syubil:no_div_zero
func BadDiv(a, b int) int {
	return a / b
}
`)
	writeFile(t, filepath.Join(dir, "div_test.go"), `package failfast
import "testing"
func TestBadDiv(t *testing.T) {
	if BadDiv(4, 2) != 2 {
		t.Fatal("wrong")
	}
}
`)

	opts := DefaultRunOptions()
	opts.WorkDir = dir
	opts.Paths = []string{"."}
	opts.FailFastStatic = true
	opts.ExtraStaticCheckers = []StaticChecker{
		{
			Name: "mock-security",
			Check: func(pkg *workspace.Package) []report.Finding {
				return []report.Finding{{
					RuleID:   "SYUBIL012",
					Status:   report.StatusFailed,
					Severity: report.SeverityError,
					Package:  pkg.ImportPath,
					File:     filepath.Join(pkg.Dir, "div.go"),
					Line:     1,
					Message:  "mock security error",
				}}
			},
		},
	}

	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !res.AbortedByStage1 {
		t.Fatalf("expected Stage 1 fail-fast abort, got %+v", res)
	}
	if res.Stage1.Failed < 2 {
		t.Errorf("expected >=2 Stage 1 failures (contract + pluggable checker), got %d", res.Stage1.Failed)
	}
	if res.Stage2.Total != 0 {
		t.Errorf("expected Stage 2 skipped on fail-fast, got %d tests", res.Stage2.Total)
	}
	if res.Success() {
		t.Error("expected Success() == false")
	}
}

func TestRunnerStage2CacheAndFlakeDetectionAndOutputs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".syubil-cache")
	store, err := cache.Open(cacheDir)
	if err != nil {
		t.Fatalf("cache.Open: %v", err)
	}

	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/cleanpkg\n\ngo 1.24\n")
	writeFile(t, filepath.Join(dir, "add.go"), `package cleanpkg

//syubil:requires x >= 0 && y >= 0
//syubil:ensures result >= 0
func Add(x, y int) int { return x + y }
`)
	writeFile(t, filepath.Join(dir, "add_test.go"), `package cleanpkg
import "testing"
func TestAdd(t *testing.T) {
	if Add(2, 3) != 5 {
		t.Fatal("bad sum")
	}
}
`)

	// Cold run populates cache.
	opts := DefaultRunOptions()
	opts.WorkDir = dir
	opts.Paths = []string{"."}
	opts.CacheStore = store
	opts.ChangedOnly = true
	opts.Workers = 2

	res1, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("cold Run: %v", err)
	}
	if !res1.Success() || res1.Stage2.Passed != 1 || res1.Stage2.CachedPackages != 0 {
		t.Fatalf("unexpected cold run result: %+v", res1)
	}

	// Warm run skips unchanged passing package via cache.
	res2, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("warm Run: %v", err)
	}
	if !res2.Success() || res2.Stage2.CachedPackages != 1 || res2.Stage2.Total != 0 {
		t.Fatalf("expected 1 cached package on warm run, got %+v", res2.Stage2)
	}

	// Verify JUnit XML, Terminal, JSON, and SARIF output writers.
	var junitBuf bytes.Buffer
	if err := WriteJUnit(&junitBuf, res1); err != nil {
		t.Fatalf("WriteJUnit: %v", err)
	}
	var parsedXML junitTestSuites
	if err := xml.Unmarshal(junitBuf.Bytes(), &parsedXML); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, junitBuf.String())
	}
	if parsedXML.Tests == 0 {
		t.Errorf("expected >0 JUnit tests, got 0")
	}

	var termBuf bytes.Buffer
	if err := res1.WriteTerminal(&termBuf, dir); err != nil {
		t.Fatalf("WriteTerminal: %v", err)
	}
	if !strings.Contains(termBuf.String(), "Stage 2 (Go Tests)") {
		t.Errorf("unexpected terminal output: %s", termBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := res1.WriteJSON(&jsonBuf, true); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var decoded RunResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	var sarifBuf bytes.Buffer
	if err := res1.WriteSARIF(&sarifBuf, report.SARIFOptions{BaseDir: dir, ToolName: "Syubil", ToolVersion: "0.3.0", Indent: true}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	if !strings.Contains(sarifBuf.String(), `"version": "2.1.0"`) {
		t.Errorf("unexpected SARIF output: %s", sarifBuf.String())
	}

	// Flake detection test with Repeat=3 using a deterministic toggle counter file.
	flakyDir := t.TempDir()
	counterFile := filepath.Join(flakyDir, "counter.txt")
	writeFile(t, filepath.Join(flakyDir, "go.mod"), "module example.com/flakypkg\n\ngo 1.24\n")
	writeFile(t, filepath.Join(flakyDir, "flaky_test.go"), `package flakypkg
import (
	"os"
	"strconv"
	"strings"
	"testing"
)
func TestFlakyToggle(t *testing.T) {
	p := `+strconv.Quote(counterFile)+`
	b, _ := os.ReadFile(p)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	n++
	_ = os.WriteFile(p, []byte(strconv.Itoa(n)), 0o644)
	if n%2 == 0 {
		t.Fatalf("simulated flake on run %d", n)
	}
}
`)

	flakyOpts := DefaultRunOptions()
	flakyOpts.WorkDir = flakyDir
	flakyOpts.Paths = []string{"."}
	flakyOpts.SkipStatic = true
	flakyOpts.Repeat = 3
	flakyRes, err := Run(context.Background(), flakyOpts)
	if err != nil {
		t.Fatalf("flaky Run: %v", err)
	}
	if flakyRes.Success() {
		t.Fatalf("expected Success() == false when flaky test detected")
	}
	if len(flakyRes.Stage2.Flaky) != 1 || flakyRes.Stage2.Flaky[0].Name != "TestFlakyToggle" {
		t.Fatalf("expected 1 flaky test TestFlakyToggle, got %+v", flakyRes.Stage2.Flaky)
	}
	if flakyRes.Stage2.Flaky[0].Passes != 2 || flakyRes.Stage2.Flaky[0].Fails != 1 {
		t.Errorf("expected 2 passes / 1 fail across 3 runs, got %+v", flakyRes.Stage2.Flaky[0])
	}
}

func BenchmarkGenerateBoundaryVectors(b *testing.B) {
	fset := token.NewFileSet()
	src := `package bench
//syubil:requires finite(x) && x >= -100.0 && x <= 100.0
//syubil:requires n >= 0 && n <= 1024
func Compute(x float64, n int64, s string) float64 { return x }
`
	f, err := parser.ParseFile(fset, "bench.go", src, parser.ParseComments)
	if err != nil {
		b.Fatal(err)
	}
	specs := ExtractFuncSpecs(fset, []*ast.File{f}, "bench", true)
	fc := specs[0].Contract
	px := ParamSpec{Name: "x", Type: "float64"}
	pn := ParamSpec{Name: "n", Type: "int64"}
	ps := ParamSpec{Name: "s", Type: "string"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = GenerateBoundaryVectors(px, fc)
		_ = GenerateBoundaryVectors(pn, fc)
		_ = GenerateBoundaryVectors(ps, fc)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
