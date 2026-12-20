// SPDX-License-Identifier: Apache-2.0

package nilflow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllRuleIDs(t *testing.T) {
	t.Parallel()
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleNilFlow || RuleNilFlow != "SYUBIL033" {
		t.Fatalf("unexpected rule IDs: %v", ids)
	}
}

func TestTypedNilInterfacePositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

type MyErr struct{ msg string }
func (e *MyErr) Error() string { return e.msg }

func badUninit(fail bool) error {
	var err *MyErr
	if fail {
		err = &MyErr{msg: "boom"}
	}
	return err
}

func badDirectNil() error {
	return (*MyErr)(nil)
}

func okGuarded(fail bool) error {
	var err *MyErr
	if fail {
		err = &MyErr{msg: "boom"}
	}
	if err != nil {
		return err
	}
	return nil
}

func okConcreteReturn() *MyErr {
	var err *MyErr
	return err
}

func okAlwaysAssigned() error {
	var err *MyErr
	err = &MyErr{msg: "always"}
	return err
}
`
	findings, err := CheckSources("demo", map[string]string{"typednil.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 typed-nil findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleNilFlow || f.Kind != kindTypedNilInterface {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestDerefAfterNilCheckPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

import "log"

type Item struct{ Name string }

func badMissingReturn(x *Item) string {
	if x == nil {
		log.Println("x is nil")
	}
	return x.Name
}

func okReturns(x *Item) string {
	if x == nil {
		log.Println("x is nil")
		return ""
	}
	return x.Name
}

func okReassigns(x *Item) string {
	if x == nil {
		x = &Item{Name: "default"}
	}
	return x.Name
}

func okElseBranch(x *Item) string {
	if x == nil {
		log.Println("x is nil")
		return ""
	} else {
		return x.Name
	}
}

func okFatal(x *Item) string {
	if x == nil {
		log.Fatal("nil item")
	}
	return x.Name
}
`
	findings, err := CheckSources("demo", map[string]string{"deref.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 || findings[0].Kind != kindDerefAfterNil {
		t.Fatalf("want 1 deref-after-nil finding, got %d: %+v", len(findings), findings)
	}
}

func TestNilMapWritePositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

func badWrite() {
	var m map[string]int
	m["a"] = 1
}

func badInc() {
	var m map[string]int
	m["a"]++
}

func okMake() {
	var m map[string]int
	m = make(map[string]int)
	m["a"] = 1
}

func okLazyInit() {
	var m map[string]int
	if m == nil {
		m = make(map[string]int)
	}
	m["a"] = 1
}

func okReadAndDelete() int {
	var m map[string]int
	delete(m, "a")
	return m["a"] + len(m)
}
`
	findings, err := CheckSources("demo", map[string]string{"nilmap.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("want 2 nil-map-write findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindNilMapWrite {
			t.Errorf("want kind %s, got %+v", kindNilMapWrite, f)
		}
	}
}

func TestNilContextPositiveAndNegative(t *testing.T) {
	t.Parallel()
	src := `package demo

import (
	"context"
	"net/http"
)

func doWork(ctx context.Context, id int) {}

func bad() {
	_, _ = context.WithCancel(nil)
	_, _ = http.NewRequestWithContext(nil, "GET", "https://example.com", nil)
	doWork(nil, 1)
}

func good() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, _ = http.NewRequestWithContext(ctx, "GET", "https://example.com", nil)
	doWork(context.TODO(), 1)
}
`
	findings, err := CheckSources("demo", map[string]string{"ctx.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("want 3 nil-context findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.Kind != kindNilContext {
			t.Errorf("want kind %s, got %+v", kindNilContext, f)
		}
	}
}

func TestCheckDirAndDisabled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package demo
func bad() {
	var m map[string]int
	m["k"] = 1
}
`
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %+v", findings)
	}
	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleNilFlow: true}})
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 0 {
		t.Fatalf("want 0 findings when disabled, got %+v", disabled)
	}
}
