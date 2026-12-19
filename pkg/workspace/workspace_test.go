package workspace

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMultiModuleAndCGoFallback(t *testing.T) {
	root := t.TempDir()

	// Create go.work + two nested modules (modA with CGo + build-tagged file, modB pure Go).
	modA := filepath.Join(root, "modA")
	modB := filepath.Join(root, "nested", "modB")
	vendorDir := filepath.Join(modA, "vendor", "dep")
	for _, d := range []string{modA, modB, vendorDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	write(filepath.Join(root, "go.work"), "go 1.24\n\nuse (\n\t./modA\n\t./nested/modB\n)\n")
	write(filepath.Join(modA, "go.mod"), "module example.com/modA\n\ngo 1.24\n")
	write(filepath.Join(modA, "cgo_bridge.go"), `package moda

/*
#include <nonexistent_vendor_sdk_header.h>
*/
import "C"

func Bridge(x int) int { return x + 1 }
`)
	write(filepath.Join(modA, "windows_only.go"), `//go:build windows

package moda

func WinOnly() int { return 42 }
`)
	write(filepath.Join(vendorDir, "dep.go"), "package dep\nfunc Ignored() {}\n")
	write(filepath.Join(modB, "go.mod"), "module example.com/modB\n\ngo 1.24\n")
	write(filepath.Join(modB, "calc.go"), "package modb\nfunc Add(a, b int) int { return a + b }\n")
	write(filepath.Join(modB, "calc_test.go"), "package modb\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n")

	ws, err := Load([]string{filepath.Join(root, "...")}, Options{
		GOOS:         "linux",
		GOARCH:       "amd64",
		IncludeTests: true,
		Workers:      2,
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if len(ws.Modules) != 2 {
		t.Fatalf("expected 2 modules, got %d: %+v", len(ws.Modules), ws.Modules)
	}
	if len(ws.Packages) != 2 {
		t.Fatalf("expected 2 packages (vendor skipped), got %d", len(ws.Packages))
	}

	var sawCGo, sawModB bool
	for _, pkg := range ws.Packages {
		switch pkg.ImportPath {
		case "example.com/modA":
			if !pkg.HasCGo {
				t.Fatalf("expected modA.HasCGo == true")
			}
			// windows_only.go should be skipped under GOOS=linux!
			if len(pkg.GoFiles) != 1 {
				t.Fatalf("expected 1 linux file in modA, got %v", pkg.GoFiles)
			}
			sawCGo = true
		case "example.com/modB":
			if len(pkg.GoFiles) != 1 || len(pkg.TestFiles) != 1 {
				t.Fatalf("expected 1 go + 1 test file in modB, got %v / %v", pkg.GoFiles, pkg.TestFiles)
			}
			sawModB = true
		}
	}
	if !sawCGo || !sawModB {
		t.Fatalf("missing expected packages: sawCGo=%v sawModB=%v", sawCGo, sawModB)
	}
}

func TestExcludeGlobs(t *testing.T) {
	root := t.TempDir()
	genDir := filepath.Join(root, "generated")
	if err := os.MkdirAll(genDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/ex\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "pb.go"), []byte("package generated\nfunc Gen() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ws, err := Load([]string{filepath.Join(root, "...")}, Options{
		ExcludeGlobs: []string{"generated/**"},
	})
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(ws.Packages) != 1 || ws.Packages[0].Name != "main" {
		t.Fatalf("expected only main package after exclude, got %+v", ws.Packages)
	}
}
