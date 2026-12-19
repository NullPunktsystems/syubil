// Package workspace discovers and loads Go packages across single-module repos,
// go.work workspaces, and nested multi-module directory trees with graceful
// AST-only fallback for CGo, build-constrained, or header-dependent packages.
package workspace

import (
	"go/ast"
	"go/token"
)

// Options configures workspace discovery and package loading.
type Options struct {
	IncludeTests  bool
	IncludeVendor bool
	BuildTags     []string
	ExcludeGlobs  []string
	Workers       int
	GOOS          string
	GOARCH        string
}

// Module represents a discovered Go module rooted at a go.mod file.
type Module struct {
	Dir        string
	ModulePath string
}

// Package represents a loaded Go package directory with parsed AST files.
// Packages with CGo or missing external headers still load cleanly as ASTs
// with HasCGo set so analyzers never crash on real-world repositories.
type Package struct {
	Name       string
	Dir        string
	ImportPath string
	ModuleDir  string
	ModulePath string
	Fset       *token.FileSet
	GoFiles    []string
	TestFiles  []string
	Syntax     []*ast.File
	TestSyntax []*ast.File
	HasCGo     bool
	ParseErrs  []string
}

// Workspace holds all discovered modules and loaded packages for a run.
type Workspace struct {
	Roots      []string
	Modules    []Module
	Packages   []*Package
	TotalFiles int
	TotalFuncs int
	Skipped    int
	ElapsedMs  float64
}
