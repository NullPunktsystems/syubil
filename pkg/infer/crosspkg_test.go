// SPDX-License-Identifier: Apache-2.0

package infer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestInferWorkspaceSummariesCrossPackage(t *testing.T) {
	t.Parallel()

	fsetA := token.NewFileSet()
	fileA, err := parser.ParseFile(fsetA, "mathutil.go", `package mathutil
func SafeDiv(a, b int) int {
	return a / b
}
func AlwaysNonNil() *int {
	v := 42
	return &v
}
func Boom() {
	panic("boom")
}
`, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse mathutil: %v", err)
	}

	fsetB := token.NewFileSet()
	fileB, err := parser.ParseFile(fsetB, "app.go", `package app
import "example.com/repo/mathutil"

func Compute(x, y int) int {
	return mathutil.SafeDiv(x, y)
}
func GetPtr() *int {
	return mathutil.AlwaysNonNil()
}
func RunBoom() {
	mathutil.Boom()
}
`, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse app: %v", err)
	}

	tables := InferWorkspaceSummaries([]PackageFiles{
		{ImportPath: "example.com/repo/mathutil", PkgName: "mathutil", Fset: fsetA, Files: []*ast.File{fileA}},
		{ImportPath: "example.com/repo/app", PkgName: "app", Fset: fsetB, Files: []*ast.File{fileB}},
	})

	appTbl := tables["example.com/repo/app"]
	if appTbl == nil {
		t.Fatalf("missing app SummaryTable")
	}

	comp := appTbl.Lookup("app", "", "Compute")
	if comp == nil {
		t.Fatalf("missing Compute summary")
	}
	foundNonZero := false
	for _, idx := range comp.RequiresNonZeroParams {
		if idx == 1 {
			foundNonZero = true
		}
	}
	if !foundNonZero {
		t.Errorf("expected Compute.RequiresNonZeroParams to contain 1 via cross-package propagation, got %v", comp.RequiresNonZeroParams)
	}

	getPtr := appTbl.Lookup("app", "", "GetPtr")
	if getPtr == nil || len(getPtr.NonNilReturns) == 0 {
		t.Errorf("expected GetPtr.NonNilReturns to propagate from mathutil.AlwaysNonNil, got %+v", getPtr)
	}

	runBoom := appTbl.Lookup("app", "", "RunBoom")
	if runBoom == nil || !runBoom.MayPanic {
		t.Errorf("expected RunBoom.MayPanic=true via cross-package propagation, got %+v", runBoom)
	}
}
