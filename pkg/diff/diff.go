// Package diff implements Syubil's git-diff-aware PR verification gate
// (`syubil diff`).
//
// It parses unified diffs since a base ref (defaulting to origin/main),
// maps changed line ranges to directly touched Go functions, expands to
// intra-package transitive callers via a reverse callgraph, filters findings
// to only impacted code (zero legacy noise), and computes contract coverage %
// across touched functions.
package diff

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

// LineRange is a 1-based inclusive line span [Start, End].
type LineRange struct {
	Start int
	End   int
}

// Contains reports whether line falls inside r.
func (r LineRange) Contains(line int) bool {
	return line >= r.Start && line <= r.End
}

// Overlaps reports whether r overlaps [start, end].
func (r LineRange) Overlaps(start, end int) bool {
	return r.Start <= end && start <= r.End
}

// ImpactScope captures all files, lines, directly touched functions, and
// transitive callers impacted by a git diff.
type ImpactScope struct {
	BaseRef                string
	RepoRoot               string
	TouchedFiles           map[string]bool
	TouchedLines           map[string][]LineRange
	TouchedFuncs           map[string]map[string]bool
	TransitiveCallers      map[string]map[string]bool
	TouchedFuncCount       int
	CallerFuncCount        int
	ContractedTouchedCount int
	ContractCoveragePct    float64
	ImpactedPkgDirs        []string
}

// ParseUnifiedDiff parses `git diff -U0` output and returns changed line ranges
// keyed by slash-separated repo-relative path.
func ParseUnifiedDiff(diffText string) map[string][]LineRange {
	out := make(map[string][]LineRange)
	curFile := ""
	for _, rawLine := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(rawLine, "+++ ") {
			p := strings.TrimSpace(strings.TrimPrefix(rawLine, "+++ "))
			if p == "/dev/null" {
				curFile = ""
				continue
			}
			p = strings.TrimPrefix(p, "b/")
			curFile = filepath.ToSlash(p)
			continue
		}
		if curFile == "" || !strings.HasPrefix(rawLine, "@@ ") {
			continue
		}
		// Parse "+start[,count]" from "@@ -a,b +c,d @@"
		plusIdx := strings.Index(rawLine, "+")
		if plusIdx < 0 {
			continue
		}
		rest := rawLine[plusIdx+1:]
		endIdx := strings.IndexAny(rest, " @")
		if endIdx >= 0 {
			rest = rest[:endIdx]
		}
		startLine, count := 0, 1
		if comma := strings.IndexByte(rest, ','); comma >= 0 {
			s, err1 := strconv.Atoi(rest[:comma])
			c, err2 := strconv.Atoi(rest[comma+1:])
			if err1 != nil || err2 != nil {
				continue
			}
			startLine, count = s, c
		} else {
			s, err := strconv.Atoi(rest)
			if err != nil {
				continue
			}
			startLine = s
		}
		if startLine <= 0 {
			continue
		}
		endLine := startLine
		if count > 1 {
			endLine = startLine + count - 1
		}
		out[curFile] = append(out[curFile], LineRange{Start: startLine, End: endLine})
	}
	return out
}

// GitChangedLines collects changed Go file line ranges relative to baseRef
// (defaulting to "origin/main"), including both committed branch changes and
// uncommitted working-tree edits.
func GitChangedLines(repoDir, baseRef string) (map[string][]LineRange, string, error) {
	if baseRef == "" {
		baseRef = "origin/main"
	}
	rootCmd := exec.Command("git", "rev-parse", "--show-toplevel")
	rootCmd.Dir = repoDir
	rootOut, err := rootCmd.Output()
	if err != nil {
		return nil, "", fmt.Errorf("diff: not a git repository (%s): %w", repoDir, err)
	}
	repoRoot := strings.TrimSpace(string(rootOut))

	merged := make(map[string][]LineRange)
	mergeInto := func(m map[string][]LineRange) {
		for k, v := range m {
			if strings.HasSuffix(k, ".go") {
				merged[k] = append(merged[k], v...)
			}
		}
	}

	// 1. Committed changes: baseRef...HEAD (fallback to baseRef if merge-base fails).
	if out, err := runGitDiff(repoRoot, baseRef+"...HEAD"); err == nil {
		mergeInto(ParseUnifiedDiff(out))
	} else if out, err2 := runGitDiff(repoRoot, baseRef); err2 == nil {
		mergeInto(ParseUnifiedDiff(out))
	} else if baseRef == "origin/main" {
		// Fallback to main or HEAD~1 if origin/main does not exist in local repo.
		if out, err3 := runGitDiff(repoRoot, "main...HEAD"); err3 == nil {
			baseRef = "main"
			mergeInto(ParseUnifiedDiff(out))
		} else if out, err4 := runGitDiff(repoRoot, "HEAD~1"); err4 == nil {
			baseRef = "HEAD~1"
			mergeInto(ParseUnifiedDiff(out))
		}
	}

	// 2. Working tree & staged changes against HEAD.
	if out, err := runGitDiff(repoRoot, "HEAD"); err == nil {
		mergeInto(ParseUnifiedDiff(out))
	}

	return merged, repoRoot, nil
}

func runGitDiff(repoRoot, spec string) (string, error) {
	cmd := exec.Command("git", "diff", "-U0", "--no-color", spec, "--", "*.go")
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

type funcInfo struct {
	key        string
	name       string
	file       string
	startLine  int
	endLine    int
	hasContract bool
	callees    []string
}

// ComputeImpact maps repo-relative changed line ranges to touched functions,
// intra-package transitive callers, and contract coverage metrics.
func ComputeImpact(repoRoot, baseRef string, changed map[string][]LineRange) (*ImpactScope, error) {
	scope := &ImpactScope{
		BaseRef:           baseRef,
		RepoRoot:          repoRoot,
		TouchedFiles:      make(map[string]bool),
		TouchedLines:      make(map[string][]LineRange),
		TouchedFuncs:      make(map[string]map[string]bool),
		TransitiveCallers: make(map[string]map[string]bool),
	}

	pkgDirsSet := make(map[string]bool)
	for rel, ranges := range changed {
		if !strings.HasSuffix(rel, ".go") {
			continue
		}
		abs := filepath.Clean(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		if _, err := os.Stat(abs); err != nil {
			continue
		}
		scope.TouchedFiles[abs] = true
		scope.TouchedLines[abs] = append(scope.TouchedLines[abs], ranges...)
		pkgDirsSet[filepath.Dir(abs)] = true
	}

	for d := range pkgDirsSet {
		scope.ImpactedPkgDirs = append(scope.ImpactedPkgDirs, d)
	}
	sort.Strings(scope.ImpactedPkgDirs)

	for _, pkgDir := range scope.ImpactedPkgDirs {
		entries, err := os.ReadDir(pkgDir)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		var funcs []*funcInfo
		byShort := make(map[string][]*funcInfo)
		byKey := make(map[string]*funcInfo)

		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			fp := filepath.Clean(filepath.Join(pkgDir, e.Name()))
			f, err := parser.ParseFile(fset, fp, nil, parser.ParseComments)
			if err != nil {
				continue
			}
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				startLine := fset.Position(fd.Pos()).Line
				endLine := fset.Position(fd.End()).Line
				fnName := formatFuncName(fd)
				fc, _ := contract.Extract(fset, fd)
				fi := &funcInfo{
					key:         fp + "::" + fnName,
					name:        fnName,
					file:        fp,
					startLine:   startLine,
					endLine:     endLine,
					hasContract: fc != nil && !fc.Empty(),
				}
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					ce, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					switch fun := ce.Fun.(type) {
					case *ast.Ident:
						fi.callees = append(fi.callees, fun.Name)
					case *ast.SelectorExpr:
						fi.callees = append(fi.callees, fun.Sel.Name)
					}
					return true
				})
				funcs = append(funcs, fi)
				byKey[fi.key] = fi
				byShort[fd.Name.Name] = append(byShort[fd.Name.Name], fi)
			}
		}

		// Build reverse callgraph: calleeKey -> []callerKey.
		reverse := make(map[string][]string)
		for _, caller := range funcs {
			for _, calleeShort := range caller.callees {
				for _, target := range byShort[calleeShort] {
					if target.key != caller.key {
						reverse[target.key] = append(reverse[target.key], caller.key)
					}
				}
			}
		}

		// Identify directly touched functions.
		var queue []string
		visited := make(map[string]bool)
		for _, fi := range funcs {
			ranges := scope.TouchedLines[fi.file]
			touched := false
			for _, r := range ranges {
				if r.Overlaps(fi.startLine, fi.endLine) {
					touched = true
					break
				}
			}
			if touched {
				if scope.TouchedFuncs[fi.file] == nil {
					scope.TouchedFuncs[fi.file] = make(map[string]bool)
				}
				scope.TouchedFuncs[fi.file][fi.name] = true
				scope.TouchedFuncCount++
				if fi.hasContract {
					scope.ContractedTouchedCount++
				}
				visited[fi.key] = true
				queue = append(queue, fi.key)
			}
		}

		// BFS to find all transitive callers of touched functions.
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, callerKey := range reverse[cur] {
				if visited[callerKey] {
					continue
				}
				visited[callerKey] = true
				caller := byKey[callerKey]
				if caller == nil {
					continue
				}
				if scope.TransitiveCallers[caller.file] == nil {
					scope.TransitiveCallers[caller.file] = make(map[string]bool)
				}
				scope.TransitiveCallers[caller.file][caller.name] = true
				scope.CallerFuncCount++
				queue = append(queue, callerKey)
			}
		}
	}

	if scope.TouchedFuncCount > 0 {
		scope.ContractCoveragePct = (float64(scope.ContractedTouchedCount) / float64(scope.TouchedFuncCount)) * 100.0
	}
	return scope, nil
}

// FilterFindings filters findings down to only those inside touched lines,
// touched functions, or their transitive callers (eliminating legacy noise).
func (s *ImpactScope) FilterFindings(findings []report.Finding) []report.Finding {
	if s == nil {
		return findings
	}
	var out []report.Finding
	for _, f := range findings {
		fp := filepath.Clean(f.File)
		if !filepath.IsAbs(fp) && s.RepoRoot != "" {
			fp = filepath.Clean(filepath.Join(s.RepoRoot, fp))
		}
		if s.TouchedFuncs[fp] != nil && s.TouchedFuncs[fp][f.Function] {
			out = append(out, f)
			continue
		}
		if s.TransitiveCallers[fp] != nil && s.TransitiveCallers[fp][f.Function] {
			out = append(out, f)
			continue
		}
		if ranges := s.TouchedLines[fp]; len(ranges) > 0 {
			for _, r := range ranges {
				if r.Contains(f.Line) {
					out = append(out, f)
					break
				}
			}
		}
	}
	return out
}

func formatFuncName(fd *ast.FuncDecl) string {
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		t := fd.Recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		if id, ok := t.(*ast.Ident); ok {
			return fmt.Sprintf("(%s).%s", id.Name, fd.Name.Name)
		}
	}
	return fd.Name.Name
}
