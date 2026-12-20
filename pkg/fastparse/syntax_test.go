package fastparse

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractSyntaxAndFacts(t *testing.T) {
	src := `package sample

import (
	"encoding/json"
	"fmt"
	"sync"
)

type Mode int

const (
	ModeA Mode = iota
	ModeB
)

type Payload struct {
	mu   sync.Mutex
	Name string ` + "`json:\"name\"`" + `
}

//syubil:requires x > 0
func Process(x int, ys []int) (int, error) {
	p := &Payload{Name: "ok"}
	p.mu.Lock()
	defer p.mu.Unlock()
	if x == 0 {
		return 0, fmt.Errorf("zero")
	}
	go func() {
		ch := make(chan int, 1)
		select {
		case ch <- x:
		default:
		}
	}()
	dst := make([]int, len(ys))
	copy(dst, ys)
	dst = append(dst, x/2)
	for _, v := range dst {
		switch v {
		case 1:
			_ = float64(v)
		}
	}
	_ = json.Marshal
	return dst[0], nil
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sample.go", src, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	syn, facts := ExtractSyntaxAndFacts(f, "sample.go")
	wantBits := []struct {
		name string
		bit  SyntaxFlags
	}{
		{"SynLoop", SynLoop},
		{"SynDefer", SynDefer},
		{"SynGoStmt", SynGoStmt},
		{"SynSelect", SynSelect},
		{"SynChan", SynChan},
		{"SynSliceIndex", SynSliceIndex},
		{"SynFloat", SynFloat},
		{"SynDiv", SynDiv},
		{"SynStructLit", SynStructLit},
		{"SynJSONTag", SynJSONTag},
		{"SynReturnErr", SynReturnErr},
		{"SynSwitch", SynSwitch},
		{"SynClosure", SynClosure},
		{"SynCompare", SynCompare},
		{"SynCopy", SynCopy},
		{"SynAppend", SynAppend},
		{"SynSyubilSpec", SynSyubilSpec},
		{"SynIf", SynIf},
		{"SynPtr", SynPtr},
		{"SynCall", SynCall},
		{"SynStructDecl", SynStructDecl},
		{"SynIota", SynIota},
		{"SynLock", SynLock},
	}
	for _, wb := range wantBits {
		if !syn.Has(wb.bit) {
			t.Errorf("expected SyntaxFlags to have %s", wb.name)
		}
	}
	if syn.Has(SynMap) {
		t.Errorf("did not expect SynMap")
	}
	if len(facts.Imports) != 3 {
		t.Errorf("expected 3 imports, got %d", len(facts.Imports))
	}
	if len(facts.Funcs) != 1 || facts.Funcs[0].Name != "Process" || !facts.Funcs[0].ReturnsError {
		t.Errorf("unexpected Funcs: %+v", facts.Funcs)
	}
	if len(facts.Types) != 2 {
		t.Errorf("expected 2 types, got %d", len(facts.Types))
	}
	if len(facts.Consts) != 2 || !facts.Consts[0].HasIota {
		t.Errorf("unexpected Consts: %+v", facts.Consts)
	}
	if len(facts.SyubilComments) != 1 {
		t.Errorf("expected 1 syubil comment, got %d", len(facts.SyubilComments))
	}
}

func TestFilterFilesBySyntaxAndSharedWorkspace(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/test\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package test\nfunc A() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte("package test\nimport \"fmt\"\nfunc B() { for i := 0; i < 3; i++ { fmt.Println(i) } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ws, err := ParseWorkspaceShared(dir, Options{})
	if err != nil {
		t.Fatalf("ParseWorkspaceShared: %v", err)
	}
	if len(ws.Packages) != 1 {
		t.Fatalf("expected 1 package, got %d", len(ws.Packages))
	}
	pkg := ws.ByDir[dir]
	if pkg == nil {
		t.Fatalf("expected package in ByDir")
	}
	loopFiles, _ := pkg.FilterFilesBySyntax(SynLoop)
	if len(loopFiles) != 1 {
		t.Fatalf("expected 1 file with SynLoop, got %d", len(loopFiles))
	}
	if mapFiles, _ := pkg.FilterFilesBySyntax(SynMap); len(mapFiles) != 0 {
		t.Fatalf("expected 0 files with SynMap, got %d", len(mapFiles))
	}
	if len(pkg.Imports) != 1 || pkg.Imports[0] != "fmt" {
		t.Fatalf("expected package imports [fmt], got %v", pkg.Imports)
	}
}
