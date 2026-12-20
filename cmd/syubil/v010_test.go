// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureRun invokes run(args) while capturing stdout and stderr.
func captureRun(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, rOut)
		outCh <- buf.String()
	}()
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, rErr)
		errCh <- buf.String()
	}()

	code := run(args)

	_ = wOut.Close()
	_ = wErr.Close()
	os.Stdout, os.Stderr = origOut, origErr

	stdout := <-outCh
	stderr := <-errCh
	_ = rOut.Close()
	_ = rErr.Close()
	return code, stdout, stderr
}

func TestV010VersionAndExplain40Rules(t *testing.T) {
	code, out, _ := captureRun(t, []string{"--version"})
	if code != 0 || !strings.Contains(out, "0.10.2") {
		t.Fatalf("--version: code=%d out=%q, want 0 and 0.10.2", code, out)
	}

	code, out, stderr := captureRun(t, []string{"explain", "--list", "--json"})
	if code != 0 {
		t.Fatalf("explain --list --json: code=%d stderr=%q", code, stderr)
	}
	var docs []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &docs); err != nil {
		t.Fatalf("unmarshal explain list: %v\nout=%s", err, out)
	}
	if len(docs) != 40 {
		t.Fatalf("explain rule count = %d, want 40", len(docs))
	}
	seen := make(map[string]bool, len(docs))
	for _, d := range docs {
		seen[d.ID] = true
	}
	for _, want := range []string{"SYUBIL001", "SYUBIL036", "SYUBIL037", "SYUBIL038", "SYUBIL039", "SYUBIL040"} {
		if !seen[want] {
			t.Errorf("missing rule %s in explain --list", want)
		}
	}
}

func TestV010CheckNewRulesFlagsAndSuppress(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v010check\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package bugs

import (
	"errors"
	"net/http"
	"strings"
)

func doWork() error      { return errors.New("fail") }
func doCheckable() error { return errors.New("check") }

// SYUBIL036: 4 checked sites + 1 unchecked outlier (80% >= min_confidence)
func dev1() error {
	if err := doCheckable(); err != nil {
		return err
	}
	return nil
}
func dev2() error {
	if err := doCheckable(); err != nil {
		return err
	}
	return nil
}
func dev3() error {
	if err := doCheckable(); err != nil {
		return err
	}
	return nil
}
func dev4() error {
	if err := doCheckable(); err != nil {
		return err
	}
	return nil
}
func devOutlier() {
	doCheckable()
}

// SYUBIL037: identical branches + self-assignment
func logicBug(x int) int {
	x = x
	if x > 0 {
		return 42
	} else {
		return 42
	}
}

// SYUBIL038: leaked Close() resource
type Handle struct{}
func OpenHandle() *Handle { return &Handle{} }
func (h *Handle) Close()  {}
func leakHandle(early bool) {
	h := OpenHandle()
	if early {
		return
	}
	h.Close()
}

// SYUBIL039: TrimLeft multi-char cutset + http.Error missing return
func pitfallBug(w http.ResponseWriter, s string) string {
	if s == "" {
		http.Error(w, "empty", http.StatusBadRequest)
	}
	return strings.TrimLeft(s, "prefix_")
}

// SYUBIL040: use-before-nil-check + overwritten unchecked err
type Node struct{ Val int }
func stateflowBug(n *Node) error {
	_ = n.Val
	if n == nil {
		return nil
	}
	err := doWork()
	err = doWork()
	return err
}
`
	if err := os.WriteFile(filepath.Join(dir, "bugs.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out, stderr := captureRun(t, []string{
		"check", "--no-cache", "--format", "json", "--set", "profile=strict", dir,
	})
	if code == 2 {
		t.Fatalf("check failed with exit 2: stderr=%s", stderr)
	}
	var rep struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("unmarshal check json: %v\nout=%s", err, out)
	}
	rules := make(map[string]int)
	for _, f := range rep.Findings {
		rules[f.RuleID]++
	}
	for _, want := range []string{"SYUBIL036", "SYUBIL037", "SYUBIL038", "SYUBIL039", "SYUBIL040"} {
		if rules[want] == 0 {
			t.Errorf("expected finding for %s; got rules=%v", want, rules)
		}
	}

	// Verify --group-by rule terminal rendering works cleanly.
	gCode, gOut, gErr := captureRun(t, []string{
		"check", "--no-cache", "--group-by", "rule", "--no-color", "--set", "profile=strict", dir,
	})
	if gCode == 2 || gOut == "" {
		t.Fatalf("check --group-by rule failed: code=%d stderr=%q", gCode, gErr)
	}

	// Verify //syubil:ignore suppresses SYUBIL037 cleanly.
	supDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(supDir, "go.mod"), []byte("module example.com/sup\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	supSrc := `package sup

func selfAssign(x int) int {
	//syubil:ignore SYUBIL037 reason="intentional no-op for test"
	x = x
	return x
}
`
	if err := os.WriteFile(filepath.Join(supDir, "sup.go"), []byte(supSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	sCode, sOut, sErr := captureRun(t, []string{
		"check", "--no-cache", "--format", "json", "--set", "profile=strict", supDir,
	})
	if sCode == 2 {
		t.Fatalf("suppressed check exit 2: %s", sErr)
	}
	var supRep struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(sOut), &supRep); err != nil {
		t.Fatalf("unmarshal sup json: %v", err)
	}
	for _, f := range supRep.Findings {
		if f.RuleID == "SYUBIL037" {
			t.Errorf("expected SYUBIL037 to be suppressed by //syubil:ignore, still got finding")
		}
	}
}

func TestV010ConfigSubcommandsAndTypoHints(t *testing.T) {
	dir := t.TempDir()
	validCfg := filepath.Join(dir, "syubil.toml")
	if err := os.WriteFile(validCfg, []byte("profile = \"strict\"\nmax_workers = 4\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if code, out, stderr := captureRun(t, []string{"config", "profiles"}); code != 0 || !strings.Contains(out, "aerospace") || !strings.Contains(out, "zero-test") {
		t.Fatalf("config profiles: code=%d stderr=%q out=%q", code, stderr, out)
	}
	if code, out, stderr := captureRun(t, []string{"config", "schema"}); code != 0 || !strings.Contains(out, "2020-12") {
		t.Fatalf("config schema: code=%d stderr=%q", code, stderr)
	}
	if code, out, stderr := captureRun(t, []string{"config", "show", "--config", validCfg, "--format", "json"}); code != 0 || !strings.Contains(out, `"strict"`) {
		t.Fatalf("config show: code=%d stderr=%q out=%q", code, stderr, out)
	}
	if code, out, stderr := captureRun(t, []string{"config", "validate", "--strict", "--config", validCfg}); code != 0 || !strings.Contains(out, "VALID") {
		t.Fatalf("config validate --strict: code=%d stderr=%q out=%q", code, stderr, out)
	}
	if code, out, stderr := captureRun(t, []string{"config", "diff", "--config", validCfg, "--against", "balanced"}); code != 0 || out == "" {
		t.Fatalf("config diff: code=%d stderr=%q", code, stderr)
	}

	// Typo suggestion test.
	badCfg := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badCfg, []byte("proflie = \"strict\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := captureRun(t, []string{"config", "validate", "--strict", "--config", badCfg})
	combined := out + stderr
	if code == 0 || !strings.Contains(combined, "profile") {
		t.Fatalf("expected non-zero exit with 'profile' typo suggestion, got code=%d out=%q err=%q", code, out, stderr)
	}
}

func TestV010InlineTestAutoTestCacheAndTestAudit(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, ".cache")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v010testing\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgDir := filepath.Join(dir, "calc")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prodSrc := `package calc

import "errors"

//syubil:case Add(2, 3) == 5
//syubil:table Add | (0,0)->0 | (-1,4)->3 | (10,20)->30
//syubil:prop forall x in [-10..10]: Add(x, 0) == x
func Add(a, b int) int { return a + b }

//syubil:error_case ParsePos(-1) contains "negative"
func ParsePos(n int) (int, error) {
	if n < 0 {
		return 0, errors.New("negative input")
	}
	return n, nil
}

type Box struct{ N int }

//syubil:scenario box_inc: b := NewBox(); b.Inc(); b.Inc(); assert b.N == 2
func NewBox() *Box { return &Box{} }

//syubil:method Box{N: 4}.Plus(6) == 10
func (b Box) Plus(x int) int { return b.N + x }
func (b *Box) Inc()          { b.N++ }
`
	testSrc := `package calc

import "testing"

func TestAddSimple(t *testing.T) {
	if got := Add(1, 2); got != 3 {
		t.Fatalf("got %d want 3", got)
	}
}
`
	if err := os.WriteFile(filepath.Join(pkgDir, "calc.go"), []byte(prodSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "calc_test.go"), []byte(testSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. FastEval --inline-only (zero go test compilation).
	code, out, stderr := captureRun(t, []string{"test", "--inline-only", pkgDir})
	if code != 0 || !strings.Contains(out, "PASS inline-only") {
		t.Fatalf("test --inline-only: code=%d out=%q err=%q", code, out, stderr)
	}

	// 2. AutoTest v2 cold + warm cache hit.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	cCode, cOut, cErr := captureRun(t, []string{"auto-test", "--race=false", "--cache-dir", cacheDir, "--json", "./..."})
	if cCode != 0 {
		t.Fatalf("auto-test cold: code=%d err=%q out=%q", cCode, cErr, cOut)
	}
	var coldRep struct {
		CachedPackages int `json:"cached_packages"`
		TotalCases     int `json:"total_cases"`
	}
	if err := json.Unmarshal([]byte(cOut), &coldRep); err != nil {
		t.Fatalf("unmarshal cold auto-test: %v", err)
	}
	if coldRep.CachedPackages != 0 || coldRep.TotalCases == 0 {
		t.Fatalf("unexpected cold auto-test report: %+v", coldRep)
	}

	wCode, wOut, wErr := captureRun(t, []string{"auto-test", "--race=false", "--cache-dir", cacheDir, "--json", "./..."})
	if wCode != 0 {
		t.Fatalf("auto-test warm: code=%d err=%q", wCode, wErr)
	}
	var warmRep struct {
		CachedPackages int `json:"cached_packages"`
	}
	if err := json.Unmarshal([]byte(wOut), &warmRep); err != nil {
		t.Fatalf("unmarshal warm auto-test: %v", err)
	}
	if warmRep.CachedPackages != 1 {
		t.Fatalf("expected warm auto-test cached_packages=1, got %d", warmRep.CachedPackages)
	}

	// 3. test-audit --migrate --verify.
	aCode, aOut, aErr := captureRun(t, []string{"test-audit", "--migrate", "--verify", "--json", "./..."})
	if aCode != 0 {
		t.Fatalf("test-audit: code=%d err=%q", aCode, aErr)
	}
	var auditRep struct {
		TotalTests         int `json:"total_tests"`
		ConvertibleInline  int `json:"convertible_inline"`
		VerifiedMigrations int `json:"verified_migrations"`
		FailedMigrations   int `json:"failed_migrations"`
	}
	if err := json.Unmarshal([]byte(aOut), &auditRep); err != nil {
		t.Fatalf("unmarshal test-audit: %v", err)
	}
	if auditRep.TotalTests != 1 || auditRep.ConvertibleInline != 1 || auditRep.VerifiedMigrations != 1 || auditRep.FailedMigrations != 0 {
		t.Fatalf("unexpected test-audit report: %+v", auditRep)
	}
}

func TestV010PolicyV3(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "syubil.rules.json")

	if code, _, stderr := captureRun(t, []string{"policy", "init", "--v3", "--preset", "preset:nullpunkt", polPath}); code != 0 {
		t.Fatalf("policy init --v3: code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := captureRun(t, []string{"policy", "validate", "--file", polPath}); code != 0 {
		t.Fatalf("policy validate v3 preset: code=%d stderr=%q", code, stderr)
	}

	// Custom v3 policy with must_follow and custom_typestates.
	customPol := `{
  "version": "3",
  "must_follow": [
    {
      "id": "custom:lock-unlock",
      "message": "Acquire must be followed by Release",
      "first_func": "Acquire",
      "then_func": "Release",
      "severity": "error"
    }
  ],
  "custom_typestates": [
    {
      "id": "custom:tx-close",
      "type": "Tx",
      "acquire": "Begin",
      "release": "Commit",
      "severity": "error"
    }
  ]
}`
	customPath := filepath.Join(dir, "custom.rules.json")
	if err := os.WriteFile(customPath, []byte(customPol), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := captureRun(t, []string{"policy", "validate", "--file", customPath}); code != 0 {
		t.Fatalf("policy validate custom v3: code=%d stderr=%q", code, stderr)
	}

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/p3\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte("package p3\n\nfunc Acquire() {}\nfunc Release() {}\nfunc leaky() { Acquire() }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := captureRun(t, []string{"policy", "check", "--file", customPath, dir})
	if code == 0 || !strings.Contains(out, "custom:lock-unlock") {
		t.Fatalf("expected policy v3 must_follow failure, got code=%d out=%q", code, out)
	}
}

func TestV010FastPathEquivalenceAndBaselineScopeIsolation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/eqtest\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgA := filepath.Join(dir, "pkga")
	pkgB := filepath.Join(dir, "pkgb")
	if err := os.MkdirAll(pkgA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgB, 0o755); err != nil {
		t.Fatal(err)
	}
	// Loop-free //syubil:no_alloc function MUST still be checked by alloccheck (SYUBIL011).
	srcA := `package pkga

//syubil:no_alloc
func AllocNoLoop(n int) []byte {
	return make([]byte, n)
}
`
	srcB := `package pkgb

func SelfAssign(x int) int {
	x = x
	return x
}
`
	if err := os.WriteFile(filepath.Join(pkgA, "a.go"), []byte(srcA), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgB, "b.go"), []byte(srcB), 0o644); err != nil {
		t.Fatal(err)
	}

	// Empty baseline file to test scoped baseline cache isolation.
	basePath := filepath.Join(dir, ".syubil-baseline.json")
	if err := os.WriteFile(basePath, []byte(`{"version":"1","entries":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, ".syubil-cache")

	// 1. Check only ./pkga first (populates cache + scoped baseline entry for ./pkga).
	repA, _, _, err := executeCheckInDir(dir, []string{"./pkga"}, checkFlags{
		cacheDir:     cacheDir,
		baselinePath: basePath,
	}, nil)
	if err != nil {
		t.Fatalf("check ./pkga: %v", err)
	}
	hasSYUBIL011 := false
	for _, f := range repA.Findings {
		if f.RuleID == "SYUBIL011" {
			hasSYUBIL011 = true
		}
	}
	if !hasSYUBIL011 {
		t.Fatalf("expected SYUBIL011 on loop-free //syubil:no_alloc function, got %+v", repA.Findings)
	}

	// 2. Check ./... next with the SAME baseline & cache dir: must include pkgb's SYUBIL037,
	// proving baseline cache keys are isolated by target package scope.
	repAll, _, _, err := executeCheckInDir(dir, []string{"./..."}, checkFlags{
		cacheDir:     cacheDir,
		baselinePath: basePath,
	}, nil)
	if err != nil {
		t.Fatalf("check ./...: %v", err)
	}
	has011, has037 := false, false
	for _, f := range repAll.Findings {
		if f.RuleID == "SYUBIL011" {
			has011 = true
		}
		if f.RuleID == "SYUBIL037" {
			has037 = true
		}
	}
	if !has011 || !has037 {
		t.Fatalf("expected both SYUBIL011 and SYUBIL037 on ./..., got has011=%v has037=%v findings=%+v", has011, has037, repAll.Findings)
	}
}

func TestV0101DogfoodRegressions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/v0101reg\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1. [[arch.forbidden]] TOML support (like aperture/syubil.toml).
	tomlCfg := `
[arch]
check_cycles = true
forbid_replace = true

[[arch.forbidden]]
name = "ui-boundary"
from = ["internal/ui/**"]
import = ["internal/secret/**"]
reason = "UI must not import secret internals"
`
	tomlPath := filepath.Join(dir, "syubil.toml")
	if err := os.WriteFile(tomlPath, []byte(tomlCfg), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Zero-FP regression cases: var filter *filter, os.Exit after Close,
	//    err = fmt.Errorf inside else checked after if/else, untracked field write.
	src := `package cleanreg

import (
	"fmt"
	"os"
)

type filter struct{ id int }

func NewFilter(id int) filter { return filter{id: id} }

func CheckVarPtrDecl(items []filter) int {
	var filter *filter
	for i := range items {
		if items[i].id == 1 {
			filter = &items[i]
			break
		}
	}
	if filter == nil {
		return 0
	}
	return filter.id
}

func CloseThenExit(p string, fail bool) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	if fail {
		_ = f.Close()
		os.Exit(1)
	}
	_ = f.Close()
}

func ElseErrCheckedAfter(flag bool) error {
	var err error
	if flag {
		err = fmt.Errorf("bad a")
	} else {
		err = fmt.Errorf("bad b")
	}
	if err != nil {
		return err
	}
	return nil
}

type helperState struct {
	val int
}

func makeHelper() helperState { return helperState{} }

func UseHelper() int {
	h := makeHelper()
	h.val = 42
	return h.val
}
`
	if err := os.WriteFile(filepath.Join(dir, "clean.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Bare unknown --set key must return an error, never panic on rawKey[:dot].
	_, _, _, setErr := executeCheckInDir(dir, []string{"./..."}, checkFlags{
		configPath:   tomlPath,
		noCache:      true,
		setOverrides: []string{"bareunknownkey=1"},
	}, nil)
	if setErr == nil {
		t.Fatal("expected error for bare unknown --set key, got nil")
	}

	// Clean check with [[arch.forbidden]] config must parse cleanly and produce zero SYUBIL036..040 FPs.
	rep, cfg, _, err := executeCheckInDir(dir, []string{"./..."}, checkFlags{
		configPath: tomlPath,
		noCache:    true,
	}, nil)
	if err != nil {
		t.Fatalf("executeCheckInDir with [[arch.forbidden]]: %v", err)
	}
	if len(cfg.Arch.Forbidden) != 1 || cfg.Arch.Forbidden[0].Name != "ui-boundary" {
		t.Fatalf("expected 1 parsed [[arch.forbidden]] rule, got %+v", cfg.Arch.Forbidden)
	}
	for _, f := range rep.Findings {
		if f.RuleID == "SYUBIL036" || f.RuleID == "SYUBIL037" || f.RuleID == "SYUBIL038" || f.RuleID == "SYUBIL040" {
			t.Fatalf("unexpected false positive %s (%s) at line %d: %s", f.RuleID, f.Kind, f.Line, f.Message)
		}
	}
}
