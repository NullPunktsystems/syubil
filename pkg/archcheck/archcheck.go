// SPDX-License-Identifier: Apache-2.0

// Package archcheck implements SYUBIL024, a pure-Go declarative architecture
// DAG and layer-boundary enforcer.
//
// Any Go repository can replace custom internal/archcheck test boilerplate with
// declarative ArchRules (configured via Go or syubil.toml):
//   - forbidden import rules (pattern -> forbidden pattern, with exceptions)
//   - ordered layer-direction DAG rules (lower layers cannot import higher layers)
//   - headless/GUI isolation rules (only allowlisted packages may import GUI/CGO deps)
//   - internal import-graph cycle detection (deterministic cycle reporting)
//   - zero `replace` directive enforcement in go.mod
package archcheck

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleArchBoundary flags architecture DAG, layer, isolation, cycle, or go.mod replace violations.
	RuleArchBoundary = "SYUBIL024"
)

// AllRuleIDs returns all rule IDs implemented by pkg/archcheck in canonical order.
func AllRuleIDs() []string {
	return []string{RuleArchBoundary}
}

// ForbiddenRule forbids packages matching From from importing packages matching Import.
type ForbiddenRule struct {
	// Name is a short identifier for reporting (optional).
	Name string `json:"name,omitempty" toml:"name"`
	// From matches importing packages (relative to module root, or full import path).
	// Supports glob patterns such as "pkg/**", "internal/core/*", or exact paths.
	From []string `json:"from" toml:"from"`
	// Import matches forbidden target import paths (e.g., "gioui.org/**", "unsafe", "C").
	Import []string `json:"import" toml:"import"`
	// Exceptions lists importing package patterns exempted from this rule.
	Exceptions []string `json:"exceptions,omitempty" toml:"exceptions"`
	// Reason explains why the import is forbidden.
	Reason string `json:"reason,omitempty" toml:"reason"`
}

// Layer defines a named architectural layer in an ordered DAG.
// Layers are ordered from lowest (index 0, e.g. "core") to highest (e.g. "cmd").
// By default, a package in layer i may only import packages in layers <= i
// (or explicitly listed in AllowLayers).
type Layer struct {
	// Name is the layer name (e.g., "core", "domain", "ui", "cmd").
	Name string `json:"name" toml:"name"`
	// Patterns matches packages belonging to this layer (e.g., "pkg/smt", "pkg/core/**").
	Patterns []string `json:"patterns" toml:"patterns"`
	// AllowLayers optionally overrides the default downward-only rule with an explicit
	// allowlist of layer names this layer may import (in addition to itself).
	AllowLayers []string `json:"allow_layers,omitempty" toml:"allow_layers"`
}

// IsolationRule enforces headless/GUI (or similar boundary) isolation:
// only packages matching AllowedImporters may import packages matching RestrictedImports.
type IsolationRule struct {
	// Name identifies the isolation boundary (e.g., "headless-gui-isolation").
	Name string `json:"name,omitempty" toml:"name"`
	// RestrictedImports lists import patterns restricted to AllowedImporters
	// (e.g., "gioui.org/**", "C").
	RestrictedImports []string `json:"restricted_imports" toml:"restricted_imports"`
	// AllowedImporters lists package patterns permitted to import RestrictedImports
	// (e.g., "pkg/ui/**", "pkg/app", "cmd/**").
	AllowedImporters []string `json:"allowed_importers" toml:"allowed_importers"`
	// Reason explains the isolation boundary.
	Reason string `json:"reason,omitempty" toml:"reason"`
}

// ArchRules is the declarative configuration for SYUBIL024.
type ArchRules struct {
	// Forbidden defines explicit forbidden-import rules.
	Forbidden []ForbiddenRule `json:"forbidden,omitempty" toml:"forbidden"`
	// Layers defines ordered architectural layers (index 0 = lowest foundation layer).
	Layers []Layer `json:"layers,omitempty" toml:"layers"`
	// Isolation defines headless/GUI or capability isolation rules.
	Isolation []IsolationRule `json:"isolation,omitempty" toml:"isolation"`
	// CheckCycles enables internal package import-cycle detection.
	CheckCycles bool `json:"check_cycles,omitempty" toml:"check_cycles"`
	// ForbidReplace enforces zero `replace` directives in go.mod.
	ForbidReplace bool `json:"forbid_replace,omitempty" toml:"forbid_replace"`
	// AllowedReplaces optionally exempts specific module paths from ForbidReplace.
	AllowedReplaces []string `json:"allowed_replaces,omitempty" toml:"allowed_replaces"`
}

// Options configures SYUBIL024 architecture boundary verification.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool
	// Rules holds the declarative architecture rules to enforce.
	Rules ArchRules
	// IncludeTests also checks imports in *_test.go files when true (default false).
	IncludeTests bool
}

// DefaultOptions returns sensible defaults (cycle check enabled, no layer/forbidden rules).
func DefaultOptions() Options {
	return Options{
		Rules: ArchRules{
			CheckCycles: true,
		},
	}
}

// RuleEnabled reports whether ruleID should be checked under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		if v, ok := o.Enabled[ruleID]; ok {
			return v
		}
	}
	return true
}

// ImportSite records a single import statement location in a Go source file.
type ImportSite struct {
	Target string
	File   string
	Line   int
	Col    int
}

// PackageNode represents one Go package in the scanned module.
type PackageNode struct {
	// RelPath is the package directory relative to the module root (e.g., "pkg/smt", ".").
	RelPath string
	// FullPath is modulePath + "/" + RelPath (or modulePath if RelPath == ".").
	FullPath string
	// Name is the Go package name.
	Name string
	// Imports lists all import statements found in this package's files.
	Imports []ImportSite
}

// ImportGraph holds the parsed Go module import graph.
type ImportGraph struct {
	ModulePath string
	RootDir    string
	Packages   map[string]*PackageNode // keyed by RelPath
}

// CheckDir scans a Go module directory, builds its import graph, checks go.mod,
// and evaluates all configured ArchRules.
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleArchBoundary) {
		return nil, nil
	}

	graph, err := BuildImportGraph(dir, opts.IncludeTests)
	if err != nil {
		return nil, err
	}

	var findings []report.Finding
	findings = append(findings, CheckGraph(graph, opts)...)

	if opts.Rules.ForbidReplace {
		goModPath := filepath.Join(dir, "go.mod")
		if data, err := os.ReadFile(goModPath); err == nil {
			findings = append(findings, CheckGoMod(goModPath, data, opts)...)
		}
	}

	sortFindings(findings)
	return findings, nil
}

// CheckSources analyzes an in-memory Go module (map of relative file path -> Go source,
// plus optional go.mod contents) against opts.Rules.
func CheckSources(modulePath string, files map[string]string, goMod string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleArchBoundary) {
		return nil, nil
	}

	if modulePath == "" && goMod != "" {
		modulePath = parseModulePath([]byte(goMod))
	}

	graph := &ImportGraph{
		ModulePath: modulePath,
		Packages:   make(map[string]*PackageNode),
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	fset := token.NewFileSet()
	for _, name := range names {
		clean := path.Clean(filepath.ToSlash(name))
		if !strings.HasSuffix(clean, ".go") {
			continue
		}
		if !opts.IncludeTests && strings.HasSuffix(clean, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, clean, files[name], parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("archcheck: parse %s: %w", clean, err)
		}
		relDir := path.Dir(clean)
		node := graph.ensurePackage(relDir, f.Name.Name)
		collectFileImports(fset, f, node)
	}

	var findings []report.Finding
	findings = append(findings, CheckGraph(graph, opts)...)
	if opts.Rules.ForbidReplace && goMod != "" {
		findings = append(findings, CheckGoMod("go.mod", []byte(goMod), opts)...)
	}

	sortFindings(findings)
	return findings, nil
}

// BuildImportGraph walks dir and parses imports of every Go package in the module.
func BuildImportGraph(dir string, includeTests bool) (*ImportGraph, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("archcheck: abs %s: %w", dir, err)
	}

	modPath := ""
	if data, err := os.ReadFile(filepath.Join(absDir, "go.mod")); err == nil {
		modPath = parseModulePath(data)
	}

	graph := &ImportGraph{
		ModulePath: modPath,
		RootDir:    absDir,
		Packages:   make(map[string]*PackageNode),
	}

	fset := token.NewFileSet()
	err = filepath.WalkDir(absDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && p != absDir) {
				return filepath.SkipDir
			}
			// Skip nested sub-modules (directories with their own go.mod other than root).
			if p != absDir {
				if _, stErr := os.Stat(filepath.Join(p, "go.mod")); stErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		if !includeTests && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		src, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("archcheck: read %s: %w", p, err)
		}
		f, err := parser.ParseFile(fset, p, src, parser.ImportsOnly)
		if err != nil {
			// Skip unparseable files (e.g., build-constrained templates) gracefully.
			return nil
		}

		rel, err := filepath.Rel(absDir, filepath.Dir(p))
		if err != nil {
			rel = "."
		}
		rel = filepath.ToSlash(rel)
		node := graph.ensurePackage(rel, f.Name.Name)
		collectFileImports(fset, f, node)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("archcheck: walk %s: %w", dir, err)
	}

	return graph, nil
}

func (g *ImportGraph) ensurePackage(relDir, pkgName string) *PackageNode {
	if relDir == "" {
		relDir = "."
	}
	if node, ok := g.Packages[relDir]; ok {
		if node.Name == "" {
			node.Name = pkgName
		}
		return node
	}
	full := relDir
	if g.ModulePath != "" {
		if relDir == "." {
			full = g.ModulePath
		} else {
			full = g.ModulePath + "/" + relDir
		}
	}
	node := &PackageNode{
		RelPath:  relDir,
		FullPath: full,
		Name:     pkgName,
	}
	g.Packages[relDir] = node
	return node
}

func makeFinding(kind, pkgName, file string, line, col int, sev report.Severity, msg, suggestion string) report.Finding {
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     RuleArchBoundary,
		Kind:       kind,
		Status:     st,
		Severity:   sev,
		Package:    pkgName,
		File:       file,
		Line:       line,
		Col:        col,
		Message:    msg,
		Suggestion: suggestion,
	}
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}

// importPathFromSpec unquotes a Go import spec path string.
func importPathFromSpec(raw string) (string, bool) {
	s, err := strconv.Unquote(raw)
	if err != nil {
		return "", false
	}
	return s, true
}
