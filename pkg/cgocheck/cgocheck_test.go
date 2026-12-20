// SPDX-License-Identifier: Apache-2.0

package cgocheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllRuleIDs(t *testing.T) {
	t.Parallel()
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleCGOPin || RuleCGOPin != "SYUBIL030" {
		t.Fatalf("unexpected rule IDs: %v", ids)
	}
}

func TestCGOPointerPinningPositive(t *testing.T) {
	t.Parallel()
	src := `package demo

import "C"
import "unsafe"

func badStringData(s string) {
	p := unsafe.StringData(s)
	C.fn(&p)
}

func badSliceData(b []byte) {
	p := unsafe.SliceData(b)
	C.fn(unsafe.Pointer(&p))
}

func badStringAddr(s string) {
	C.fn(unsafe.Pointer(&s))
}

func badStructLit(s string) {
	C.fn(&C.Req{ptr: unsafe.StringData(s)})
}
`
	findings, err := CheckSources("demo", map[string]string{"bad.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 4 {
		t.Fatalf("want 4 unpinned pointer findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleCGOPin || f.Kind != kindUnpinnedPtr {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestCGOPointerPinningNegativeZeroFP(t *testing.T) {
	t.Parallel()
	src := `package demo

import "C"
import (
	"runtime"
	"unsafe"
)

func goodPinned(s string) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	p := unsafe.StringData(s)
	pinner.Pin(p)
	C.fn(&p)
}

func goodCString(s string) {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	C.fn(&cs)
}

func goodPlainInt() {
	var n C.int = 42
	C.fn(&n)
}
`
	findings, err := CheckSources("demo", map[string]string{"good.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("want 0 findings for safe CGO code, got %d: %+v", len(findings), findings)
	}
}

func TestCMemoryLeakPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

import "C"
import "unsafe"

func leakCString(s string) {
	cs := C.CString(s)
	C.use(cs)
}

func leakCBytes(b []byte) {
	cb := C.CBytes(b)
	C.use(cb)
}

func leakMalloc() {
	mem := C.malloc(64)
	C.use(mem)
}

func leakInline(s string) {
	C.use(C.CString(s))
}

func okFreed(s string) {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	C.use(cs)
}

func okReturned(s string) *C.char {
	cs := C.CString(s)
	return cs
}
`
	findings, err := CheckSources("demo", map[string]string{"mem.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 4 {
		t.Fatalf("want 4 memory leak findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindCMemLeak {
			t.Errorf("want kind %s, got %+v", kindCMemLeak, f)
		}
	}
}

func TestPinnerLeakPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

import "runtime"

func missingUnpin(b []byte) {
	var p runtime.Pinner
	p.Pin(&b[0])
}

func earlyReturnWithoutDefer(b []byte, fail bool) {
	var p runtime.Pinner
	p.Pin(&b[0])
	if fail {
		return
	}
	p.Unpin()
}

func okDeferred(b []byte, fail bool) {
	var p runtime.Pinner
	defer p.Unpin()
	p.Pin(&b[0])
	if fail {
		return
	}
}

func okStraightLine(b []byte) {
	var p runtime.Pinner
	p.Pin(&b[0])
	p.Unpin()
}
`
	findings, err := CheckSources("demo", map[string]string{"pin.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 pinner leak findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindPinnerLeak {
			t.Errorf("want kind %s, got %+v", kindPinnerLeak, f)
		}
	}
}

func TestInvalidUintptrConversion(t *testing.T) {
	t.Parallel()
	src := `package demo

import "unsafe"

func badStoredUintptr(x *int) unsafe.Pointer {
	u := uintptr(unsafe.Pointer(x))
	u += 8
	return unsafe.Pointer(u)
}

func badUintptrParam(addr uintptr) unsafe.Pointer {
	return unsafe.Pointer(addr)
}

func badNonZeroConst() unsafe.Pointer {
	return unsafe.Pointer(uintptr(0x1234))
}

func okSingleExpr(x *int) unsafe.Pointer {
	return unsafe.Pointer(uintptr(unsafe.Pointer(x)) + 8)
}

func okZeroNull() unsafe.Pointer {
	return unsafe.Pointer(uintptr(0))
}
`
	findings, err := CheckSources("demo", map[string]string{"uptr.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("want 3 invalid uintptr findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindBadUintptr {
			t.Errorf("want kind %s, got %+v", kindBadUintptr, f)
		}
	}
}

func TestOptionsDisabledAndCheckDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package demo
import "C"
import "unsafe"
func bad(s string) {
	p := unsafe.StringData(s)
	C.fn(&p)
}
`
	if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad_test.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	findings, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 1 || !strings.HasSuffix(findings[0].File, "bad.go") {
		t.Fatalf("want 1 finding from bad.go (skipping _test.go), got %+v", findings)
	}

	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleCGOPin: true}})
	if err != nil {
		t.Fatalf("CheckDir disabled: %v", err)
	}
	if len(disabled) != 0 {
		t.Fatalf("want 0 findings when disabled, got %+v", disabled)
	}
}
