package bullshit

import (
	"sync"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestSYUBIL006_ResourceAndGoroutineLeaks(t *testing.T) {
	badSrc := `package leak

import (
	"context"
	"time"
)

func MissingCancel(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	_ = ctx
	_ = cancel
}

func DiscardedCancel(parent context.Context) {
	ctx, _ := context.WithCancel(parent)
	_ = ctx
}

func MissingTickerStop() {
	tk := time.NewTicker(time.Second)
	_ = tk.C
}

func UnboundedGoroutine() {
	go func() {
		for {
			doWork()
		}
	}()
}

func doWork() {}
`
	findings, err := CheckSources("leak", map[string]string{"leak.go": badSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	wantKinds := map[string]int{
		"context_cancel_leak": 2,
		"ticker_leak":         1,
		"goroutine_leak":      1,
	}
	gotKinds := countKinds(findings, RuleResourceLeak)
	for k, want := range wantKinds {
		if gotKinds[k] != want {
			t.Errorf("SYUBIL006 kind %q: got %d, want %d (all=%+v)", k, gotKinds[k], want, findings)
		}
	}

	// Clean code must produce 0 SYUBIL006 findings.
	goodSrc := `package clean

import (
	"context"
	"time"
)

func Good(parent context.Context) context.CancelFunc {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()

	tk := time.NewTicker(time.Second)
	defer tk.Stop()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
			}
		}
	}()

	_, retCancel := context.WithCancel(parent)
	return retCancel
}
`
	cleanFindings, err := CheckSources("clean", map[string]string{"clean.go": goodSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources clean error: %v", err)
	}
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 findings on clean code, got %+v", cleanFindings)
	}
}

func TestSYUBIL007_UnsafeSliceAndBackingArrayAliasing(t *testing.T) {
	badSrc := `package alias

import "unsafe"

func BadUnsafe(p *byte, n int) []uint64 {
	return unsafe.Slice((*uint64)(unsafe.Pointer(p)), n)
}

func BadAppendAlias(base []int, k int) []int {
	other := append(base[:k], 99)
	return other
}

func BadReturnAlias(base []int, k int) []int {
	return append(base[:k], 42)
}
`
	findings, err := CheckSources("alias", map[string]string{"alias.go": badSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	gotKinds := countKinds(findings, RuleUnsafeAliasing)
	if gotKinds["unsafe_slice_bounds"] != 1 {
		t.Errorf("expected 1 unsafe_slice_bounds, got %d", gotKinds["unsafe_slice_bounds"])
	}
	if gotKinds["unsafe_slice_alignment"] != 1 {
		t.Errorf("expected 1 unsafe_slice_alignment, got %d", gotKinds["unsafe_slice_alignment"])
	}
	if gotKinds["backing_array_aliasing"] != 2 {
		t.Errorf("expected 2 backing_array_aliasing, got %d", gotKinds["backing_array_aliasing"])
	}

	goodSrc := `package goodalias

import (
	"math"
	"unsafe"
)

func GoodUnsafe(p *byte, n int) []uint64 {
	if n < 0 || n > math.MaxInt/int(unsafe.Sizeof(uint64(0))) {
		return nil
	}
	if uintptr(unsafe.Pointer(p))%unsafe.Alignof(uint64(0)) != 0 {
		return nil
	}
	return unsafe.Slice((*uint64)(unsafe.Pointer(p)), n)
}

func GoodAppendCap(base []int, k int) []int {
	other := append(base[:k:k], 99)
	base = append(base[:k], 1) // in-place reassignment is safe
	return other
}
`
	cleanFindings, err := CheckSources("goodalias", map[string]string{"good.go": goodSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 findings on safe code, got %+v", cleanFindings)
	}
}

func TestSYUBIL008_FlakyWallClockTests(t *testing.T) {
	badTest := `package flaky

import (
	"testing"
	"time"
)

func TestFlakyTiming(t *testing.T) {
	start := time.Now()
	time.Sleep(10 * time.Millisecond)
	elapsed := time.Since(start)
	if elapsed > 20*time.Millisecond {
		t.Fatal("too slow")
	}
}

func BenchmarkAllowed(b *testing.B) {
	start := time.Now()
	time.Sleep(time.Millisecond)
	_ = time.Since(start) < time.Second
}
`
	findings, err := CheckSources("flaky", map[string]string{"flaky_test.go": badTest}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	gotKinds := countKinds(findings, RuleFlakyClockTest)
	if gotKinds["flaky_time_sleep"] != 1 {
		t.Errorf("expected 1 flaky_time_sleep (only in Test*, not Benchmark*), got %d", gotKinds["flaky_time_sleep"])
	}
	if gotKinds["flaky_wall_clock_assertion"] != 1 {
		t.Errorf("expected 1 flaky_wall_clock_assertion, got %d", gotKinds["flaky_wall_clock_assertion"])
	}
}

func TestSYUBIL009_AllocOverflowAndZipBomb(t *testing.T) {
	badSrc := `package oom

import (
	"compress/gzip"
	"io"
	"net/http"
)

func UncheckedImageAlloc(w, h int) []byte {
	return make([]byte, w*h*4)
}

func UnboundedHTTP(resp *http.Response) ([]byte, error) {
	return io.ReadAll(resp.Body)
}

func UnboundedGzip(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	return io.ReadAll(gz)
}
`
	findings, err := CheckSources("oom", map[string]string{"oom.go": badSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	gotKinds := countKinds(findings, RuleAllocOverflow)
	if gotKinds["unchecked_mul_alloc"] != 1 {
		t.Errorf("expected 1 unchecked_mul_alloc, got %d", gotKinds["unchecked_mul_alloc"])
	}
	if gotKinds["unbounded_read_all"] != 2 {
		t.Errorf("expected 2 unbounded_read_all, got %d", gotKinds["unbounded_read_all"])
	}

	goodSrc := `package safeoom

import (
	"compress/gzip"
	"io"
	"net/http"
)

func SafeImageAlloc(w, h int) []byte {
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return nil
	}
	return make([]byte, w*h*4)
}

func SafeHTTP(resp *http.Response) ([]byte, error) {
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func SafeGzip(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	lr := io.LimitReader(gz, 1<<20)
	return io.ReadAll(lr)
}
`
	cleanFindings, err := CheckSources("safeoom", map[string]string{"safe.go": goodSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 findings on safe code, got %+v", cleanFindings)
	}
}

func TestSYUBIL010_PanicProne(t *testing.T) {
	badSrc := `package panics

import "os"

func BadAssert(v any) int {
	return v.(int)
}

func BadNilMap() {
	var m map[string]int
	m["k"] = 1
}

func BadWritableFile(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	f.WriteString("hello")
	return nil
}
`
	findings, err := CheckSources("panics", map[string]string{"panics.go": badSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	gotKinds := countKinds(findings, RulePanicProne)
	if gotKinds["unchecked_type_assert"] != 1 {
		t.Errorf("expected 1 unchecked_type_assert, got %d", gotKinds["unchecked_type_assert"])
	}
	if gotKinds["nil_map_write"] != 1 {
		t.Errorf("expected 1 nil_map_write, got %d", gotKinds["nil_map_write"])
	}
	if gotKinds["ignored_file_error"] != 1 || gotKinds["ignored_file_close_error"] != 1 {
		t.Errorf("expected ignored_file_error=1 and ignored_file_close_error=1, got %+v", gotKinds)
	}

	goodSrc := `package safepanics

import "os"

func GoodAssert(v any) (int, bool) {
	n, ok := v.(int)
	return n, ok
}

func GoodTypeSwitch(v any) int {
	switch x := v.(type) {
	case int:
		return x
	default:
		return 0
	}
}

func GoodMap() {
	var m map[string]int
	m = make(map[string]int)
	m["k"] = 1
}

func GoodReadOnlyFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return nil
}
`
	cleanFindings, err := CheckSources("safepanics", map[string]string{"safe.go": goodSrc}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(cleanFindings) != 0 {
		t.Fatalf("expected 0 findings on safe code, got %+v", cleanFindings)
	}
}

func TestSYUBIL011_NoAllocDirective(t *testing.T) {
	src := `package hot

import "fmt"

//syubil:no_alloc
func BadHotPath(buf []byte, n int) string {
	tmp := make([]byte, n)
	tmp = append(tmp, 'a')
	s := fmt.Sprintf("%d", n)
	for i := 0; i < n; i++ {
		s += "x"
	}
	_ = tmp
	return string(buf)
}

//syubil:no_alloc
func GoodHotPath(dst, src []byte) int {
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i]
	}
	return n
}

func UnannotatedAllowed(n int) []byte {
	return make([]byte, n)
}
`
	findings, err := CheckSources("hot", map[string]string{"hot.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	gotKinds := countKinds(findings, RuleNoAlloc)
	for _, k := range []string{"no_alloc_make", "no_alloc_append", "no_alloc_stdlib", "no_alloc_string_concat", "no_alloc_conversion"} {
		if gotKinds[k] < 1 {
			t.Errorf("expected SYUBIL011 kind %q >= 1, got %d (all=%+v)", k, gotKinds[k], findings)
		}
	}
	for _, f := range findings {
		if f.Function == "GoodHotPath" || f.Function == "UnannotatedAllowed" {
			t.Errorf("unexpected finding on %s: %+v", f.Function, f)
		}
	}
}

func TestOptionsRuleFilteringAndConcurrentRace(t *testing.T) {
	src := `package opt
func Bad(v any) int { return v.(int) }
`
	f, err := CheckSources("opt", map[string]string{"opt.go": src}, Options{
		Disabled: map[string]bool{RulePanicProne: true},
	})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(f) != 0 {
		t.Fatalf("expected 0 findings when SYUBIL010 disabled, got %+v", f)
	}

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := CheckSources("opt", map[string]string{"opt.go": src}, Options{})
			if err != nil || len(got) != 1 {
				t.Errorf("concurrent CheckSources mismatch: err=%v len=%d", err, len(got))
			}
		}()
	}
	wg.Wait()
}

func countKinds(findings []report.Finding, ruleID string) map[string]int {
	m := make(map[string]int)
	for _, f := range findings {
		if f.RuleID == ruleID {
			m[f.Kind]++
		}
	}
	return m
}

func BenchmarkBullshitCheck(b *testing.B) {
	src := `package bench

import (
	"context"
	"time"
)

func CleanWorker(parent context.Context, dst []byte) int {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	_ = ctx
	return len(dst)
}
`
	files := map[string]string{"worker.go": src}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		f, err := CheckSources("bench", files, Options{})
		if err != nil || len(f) != 0 {
			b.Fatalf("unexpected bench result: err=%v len=%d", err, len(f))
		}
	}
}
