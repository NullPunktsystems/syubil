// SPDX-License-Identifier: Apache-2.0

// Package depcheck implements SYUBIL031, a pure-Go supply-chain and module
// hygiene prover auditing go.mod, go.sum, and Go AST imports/directives:
//   - local filesystem `replace` directives in go.mod
//   - CGO (`import "C"`) in headless / non-allowlisted packages
//   - `unsafe` imports and `//go:linkname` directives outside allowlisted packages
//   - deprecated stdlib and drifting packages (`io/ioutil`, `math/rand.Seed`,
//     `golang.org/x/exp/...`)
//   - Go version / toolchain hygiene and `go.sum` integrity verification
package depcheck

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleDepHygiene flags supply-chain, CGO, unsafe/linkname, deprecated stdlib,
	// and go.mod/go.sum hygiene violations.
	RuleDepHygiene = "SYUBIL031"
)

// AllRuleIDs returns all rule IDs implemented by pkg/depcheck in canonical order.
func AllRuleIDs() []string {
	return []string{RuleDepHygiene}
}

// Options configures SYUBIL031 supply-chain and module hygiene checks.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool

	// IncludeTests also checks *_test.go files when true (default false).
	IncludeTests bool

	// AllowCGO lists package glob patterns permitted to `import "C"`
	// (e.g., "pkg/ui/**", "cmd/desktop"). Empty means CGO is forbidden everywhere.
	AllowCGO []string

	// AllowUnsafe lists package glob patterns permitted to `import "unsafe"`.
	AllowUnsafe []string

	// AllowLinkname lists package glob patterns permitted to use `//go:linkname`.
	AllowLinkname []string

	// AllowExp lists package glob patterns permitted to import `golang.org/x/exp/...`.
	AllowExp []string

	// AllowLocalReplace lists module paths exempted from local-path replace checks.
	AllowLocalReplace []string

	// ForbidAllReplaces, when true, flags every `replace` directive in go.mod,
	// not only local filesystem path replaces.
	ForbidAllReplaces bool

	// MinGoVersion specifies the minimum acceptable Go version in go.mod (e.g. "1.21").
	// If empty, defaults to "1.21".
	MinGoVersion string

	// SkipGoSumCheck disables go.sum presence and hash-integrity checks when true.
	SkipGoSumCheck bool
}

// DefaultOptions returns recommended options for SYUBIL031.
func DefaultOptions() Options {
	return Options{
		MinGoVersion: "1.21",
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

func (o Options) effectiveMinGoVersion() string {
	if strings.TrimSpace(o.MinGoVersion) == "" {
		return "1.21"
	}
	return strings.TrimSpace(o.MinGoVersion)
}

// CheckDir recursively audits a Go module directory (go.mod, go.sum, and all Go files).
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleDepHygiene) {
		return nil, nil
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("depcheck: abs %s: %w", dir, err)
	}

	var findings []report.Finding

	goModPath := filepath.Join(absDir, "go.mod")
	var goModData []byte
	if data, err := os.ReadFile(goModPath); err == nil {
		goModData = data
		findings = append(findings, CheckGoMod(goModPath, data, opts)...)
	}

	if !opts.SkipGoSumCheck && len(goModData) > 0 {
		goSumPath := filepath.Join(absDir, "go.sum")
		goSumData, sumErr := os.ReadFile(goSumPath)
		findings = append(findings, CheckGoSum(goSumPath, goModData, goSumData, sumErr == nil, opts)...)
	}

	pkgFiles := make(map[string][]string)
	err = filepath.WalkDir(absDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && p != absDir) {
				return filepath.SkipDir
			}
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
		if !opts.IncludeTests && strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		relDir, err := filepath.Rel(absDir, filepath.Dir(p))
		if err != nil {
			relDir = "."
		}
		relDir = filepath.ToSlash(relDir)
		pkgFiles[relDir] = append(pkgFiles[relDir], p)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("depcheck: walk %s: %w", dir, err)
	}

	relDirs := make([]string, 0, len(pkgFiles))
	for d := range pkgFiles {
		relDirs = append(relDirs, d)
	}
	sort.Strings(relDirs)

	for _, relDir := range relDirs {
		fps := pkgFiles[relDir]
		sort.Strings(fps)
		fset := token.NewFileSet()
		var parsed []*ast.File
		for _, fp := range fps {
			src, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("depcheck: read %s: %w", fp, err)
			}
			f, err := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if err != nil {
				continue
			}
			parsed = append(parsed, f)
		}
		if len(parsed) == 0 {
			continue
		}
		findings = append(findings, checkASTFiles(fset, relDir, parsed, opts)...)
	}

	sortFindings(findings)
	return findings, nil
}

// CheckSources audits an in-memory Go module (relative path -> Go source, plus
// optional go.mod and go.sum contents).
func CheckSources(files map[string]string, goMod, goSum string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleDepHygiene) {
		return nil, nil
	}

	var findings []report.Finding
	if goMod != "" {
		findings = append(findings, CheckGoMod("go.mod", []byte(goMod), opts)...)
		if !opts.SkipGoSumCheck {
			findings = append(findings, CheckGoSum("go.sum", []byte(goMod), []byte(goSum), goSum != "", opts)...)
		}
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	byDir := make(map[string][]string)
	for _, name := range names {
		clean := path.Clean(filepath.ToSlash(name))
		if !strings.HasSuffix(clean, ".go") {
			continue
		}
		if !opts.IncludeTests && strings.HasSuffix(clean, "_test.go") {
			continue
		}
		dir := path.Dir(clean)
		byDir[dir] = append(byDir[dir], name)
	}

	dirs := make([]string, 0, len(byDir))
	for d := range byDir {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	for _, d := range dirs {
		fset := token.NewFileSet()
		var parsed []*ast.File
		for _, name := range byDir[d] {
			f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
			if err != nil {
				return nil, fmt.Errorf("depcheck: parse %s: %w", name, err)
			}
			parsed = append(parsed, f)
		}
		findings = append(findings, checkASTFiles(fset, d, parsed, opts)...)
	}

	sortFindings(findings)
	return findings, nil
}

func makeFinding(kind, pkgName, file string, line, col int, sev report.Severity, msg, suggestion string) report.Finding {
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     RuleDepHygiene,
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

func matchAnyPattern(target string, patterns []string) bool {
	for _, pat := range patterns {
		if matchPattern(pat, target) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, target string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == target || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/...") {
		prefix := strings.TrimSuffix(pattern, "/...")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	ok, err := path.Match(pattern, target)
	return err == nil && ok
}
