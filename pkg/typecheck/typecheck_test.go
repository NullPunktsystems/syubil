// SPDX-License-Identifier: Apache-2.0

package typecheck

import (
	"go/ast"
	"go/types"
	"strings"
	"sync"
	"testing"
)

func TestTypecheck_GenericsAliasesPromotionAndAliases(t *testing.T) {
	src := `package typedemo

import (
	"bytes"
	"io"
)

type Box[T any] struct {
	Value T
}

func (b *Box[T]) Get() T {
	return b.Value
}

type Base struct {
	ID int
}

func (b *Base) Identify() int {
	return b.ID
}

type Derived struct {
	Base
	Label string
}

type ReaderAlias = io.Reader

func UseAll() int {
	b := Box[int]{Value: 42}
	d := &Derived{Base: Base{ID: 7}, Label: "ok"}
	p := d
	q := p
	var r ReaderAlias = &bytes.Buffer{}
	_ = r
	return b.Get() + q.Identify() + q.ID
}
`
	an := NewAnalyzer()
	tp, err := an.ResolveSources("typedemo", map[string]string{"demo.go": src})
	if err != nil {
		t.Fatalf("ResolveSources: %v", err)
	}
	if len(tp.Errors) > 0 {
		t.Fatalf("unexpected type errors: %v", tp.Errors)
	}
	if an.CacheLen() != 1 {
		t.Fatalf("expected CacheLen=1, got %d", an.CacheLen())
	}

	// Verify cache hit returns identical pointer.
	tp2 := an.ResolvePackage("typedemo", tp.Fset, tp.Files)
	if tp2 != tp {
		t.Fatalf("expected cached TypedPackage pointer on second ResolvePackage call")
	}

	// Verify generic instantiation Box[int].
	foundBoxInt := false
	for id, inst := range tp.Info.Instances {
		if id.Name == "Box" && inst.TypeArgs != nil && inst.TypeArgs.Len() == 1 {
			if inst.TypeArgs.At(0).String() == "int" {
				foundBoxInt = true
			}
		}
	}
	if !foundBoxInt {
		t.Fatalf("expected Box[int] generic instantiation in Info.Instances")
	}

	// Verify type alias unwrapping and interface check.
	readerObj := tp.Pkg.Scope().Lookup("ReaderAlias")
	if readerObj == nil {
		t.Fatal("missing ReaderAlias")
	}
	if !tp.IsInterface(readerObj.Type()) {
		t.Fatalf("expected ReaderAlias to be recognized as interface")
	}
	unaliased := tp.ConcreteType(readerObj.Type())
	if unaliased.String() != "io.Reader" {
		t.Fatalf("expected ConcreteType(ReaderAlias) == io.Reader, got %s", unaliased)
	}

	// Verify embedded struct field & method promotion on *Derived.
	derivedObj := tp.Pkg.Scope().Lookup("Derived")
	if derivedObj == nil {
		t.Fatal("missing Derived")
	}
	derivedPtr := types.NewPointer(derivedObj.Type())
	fieldObj, idx, _ := tp.LookupPromotedFieldOrMethod(derivedPtr, "ID")
	if fieldObj == nil || len(idx) != 2 {
		t.Fatalf("expected promoted field ID with index depth 2, got obj=%v idx=%v", fieldObj, idx)
	}
	methObj, mIdx, _ := tp.LookupPromotedFieldOrMethod(derivedPtr, "Identify")
	if methObj == nil || len(mIdx) != 2 {
		t.Fatalf("expected promoted method Identify with index depth 2, got obj=%v idx=%v", methObj, mIdx)
	}
	ms := tp.MethodSetOf(derivedPtr)
	foundIdentify := false
	for _, sel := range ms {
		if sel.Obj().Name() == "Identify" {
			foundIdentify = true
		}
	}
	if !foundIdentify {
		t.Fatalf("expected Identify in MethodSetOf(*Derived)")
	}

	// Verify local pointer alias sets in UseAll: d, p, q must be in the same alias set.
	var useAllFn *ast.FuncDecl
	for _, decl := range tp.Files[0].Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok && fd.Name.Name == "UseAll" {
			useAllFn = fd
		}
	}
	if useAllFn == nil {
		t.Fatal("missing UseAll")
	}
	at := tp.ComputeAliasSets(useAllFn)
	var dObj, qObj types.Object
	for id, obj := range tp.Info.Defs {
		if obj == nil {
			continue
		}
		if id.Name == "d" {
			dObj = obj
		}
		if id.Name == "q" {
			qObj = obj
		}
	}
	if !at.MayAlias(dObj, qObj) {
		t.Fatalf("expected d and q to be in the same alias set; d aliases=%v", at.AliasesOf(dObj))
	}
}

func TestTypecheck_Findings_TypedNilNilInterfaceIgnoredError(t *testing.T) {
	src := `package findingsdemo

import (
	"bytes"
	"io"
)

type ReaderAlias = io.Reader

type CustomErr struct {
	Msg string
}

func (e *CustomErr) Error() string {
	return e.Msg
}

func failCustom() *CustomErr {
	return &CustomErr{Msg: "boom"}
}

func BadTypedNilReturn() ReaderAlias {
	var buf *bytes.Buffer
	return buf
}

func SafeExplicitNilReturn() ReaderAlias {
	return nil
}

func BadNilInterfaceCall() {
	var r io.Reader
	alias := r
	var b [4]byte
	_, _ = alias.Read(b[:])
}

func BadNilInterfaceExprCall() {
	var c io.Closer
	c.Close()
}

func BadIgnoredCustomErr() {
	failCustom()
}

func SafeHandledCustomErr() error {
	if err := failCustom(); err != nil {
		return err
	}
	return nil
}
`
	an := NewAnalyzer()
	tp, err := an.ResolveSources("findingsdemo", map[string]string{"bugs.go": src})
	if err != nil {
		t.Fatalf("ResolveSources: %v", err)
	}
	findings := tp.CheckTypedFindings()

	var gotTypedNil, gotNilCall, gotNilAliasCall, gotIgnoredErr bool
	for _, f := range findings {
		switch f.Function {
		case "BadTypedNilReturn":
			if f.RuleID == "SYUBIL033" && strings.Contains(f.Message, "typed-nil") {
				gotTypedNil = true
			}
		case "BadNilInterfaceCall":
			if f.RuleID == "SYUBIL033" && strings.Contains(f.Message, "nil interface") {
				gotNilAliasCall = true
			}
		case "BadNilInterfaceExprCall":
			if f.RuleID == "SYUBIL033" && strings.Contains(f.Message, "nil interface") {
				gotNilCall = true
			}
		case "BadIgnoredCustomErr":
			if f.RuleID == "SYUBIL014" && strings.Contains(f.Message, "implementing error") {
				gotIgnoredErr = true
			}
		case "SafeExplicitNilReturn", "SafeHandledCustomErr":
			t.Errorf("unexpected false positive in %s: %+v", f.Function, f)
		}
	}
	if !gotTypedNil {
		t.Fatalf("expected typed-nil finding in BadTypedNilReturn; findings=%+v", findings)
	}
	if !gotNilAliasCall {
		t.Fatalf("expected nil-interface alias call finding in BadNilInterfaceCall; findings=%+v", findings)
	}
	if !gotNilCall {
		t.Fatalf("expected nil-interface call finding in BadNilInterfaceExprCall; findings=%+v", findings)
	}
	if !gotIgnoredErr {
		t.Fatalf("expected ignored custom error finding in BadIgnoredCustomErr; findings=%+v", findings)
	}
}

func TestTypecheck_ConcurrentCacheRace(t *testing.T) {
	src := `package racedemo
func Add(a, b int) int { return a + b }
`
	an := NewAnalyzer()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			tp, err := an.ResolveSources("racedemo", map[string]string{"a.go": src})
			if err != nil {
				t.Errorf("ResolveSources: %v", err)
				return
			}
			_ = tp.CheckTypedFindings()
			_ = an.CacheLen()
			if id%3 == 0 {
				an.Invalidate("racedemo")
			}
		}(i)
	}
	wg.Wait()
}
