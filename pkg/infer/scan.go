package infer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// AnalyzePaths scans one or more Go file paths, directories, or recursive
// "./..." patterns in parallel and returns deterministically sorted results.
func AnalyzePaths(paths []string, opts Options) (*Result, error) {
	start := time.Now()
	files, err := collectGoFiles(paths, opts.IncludeTests)
	if err != nil {
		return nil, err
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
	}
	if workers > len(files) && len(files) > 0 {
		workers = len(files)
	}

	type fileOutcome struct {
		pkg       string
		funcs     int
		summaries []FuncSummary
		hazards   []Hazard
		err       error
	}

	outcomes := make([]fileOutcome, len(files))
	jobs := make(chan int, len(files))
	for i := range files {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				path := files[idx]
				res, err := analyzeOneFile(path, nil)
				if err != nil {
					outcomes[idx] = fileOutcome{err: err}
					continue
				}
				outcomes[idx] = fileOutcome{
					pkg:       res.pkg,
					funcs:     res.funcs,
					summaries: res.summaries,
					hazards:   res.hazards,
				}
			}
		}()
	}
	wg.Wait()

	out := &Result{Files: len(files)}
	pkgDirs := make(map[string]struct{})
	for i, oc := range outcomes {
		if oc.err != nil {
			// Skip unparseable files gracefully? Return error only if single explicit file.
			if len(files) == 1 {
				return nil, oc.err
			}
			continue
		}
		pkgDirs[filepath.Dir(files[i])+":"+oc.pkg] = struct{}{}
		out.Functions += oc.funcs
		out.Summaries = append(out.Summaries, oc.summaries...)
		out.Hazards = append(out.Hazards, oc.hazards...)
	}
	out.Packages = len(pkgDirs)
	sortResult(out)
	for _, s := range out.Summaries {
		out.Candidates += len(s.Candidates)
	}
	out.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return out, nil
}

// AnalyzeDir recursively scans a directory for Go files.
func AnalyzeDir(dir string, opts Options) (*Result, error) {
	return AnalyzePaths([]string{filepath.Join(dir, "...")}, opts)
}

// AnalyzeFile parses and analyzes a single Go file (or in-memory source when src != nil).
func AnalyzeFile(path string, src any, opts Options) (*Result, error) {
	start := time.Now()
	res, err := analyzeOneFile(path, src)
	if err != nil {
		return nil, err
	}
	out := &Result{
		Packages:  1,
		Files:     1,
		Functions: res.funcs,
		Summaries: res.summaries,
		Hazards:   res.hazards,
	}
	sortResult(out)
	for _, s := range out.Summaries {
		out.Candidates += len(s.Candidates)
	}
	out.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return out, nil
}

type singleFileResult struct {
	pkg       string
	funcs     int
	summaries []FuncSummary
	hazards   []Hazard
}

func analyzeOneFile(path string, src any) (singleFileResult, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
	if err != nil {
		return singleFileResult{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return analyzeASTFile(fset, file, path), nil
}

// AnalyzeParsedFile runs contract inference and hazard detection directly on
// an already-parsed Go AST without re-reading or re-parsing the source file.
func AnalyzeParsedFile(fset *token.FileSet, file *ast.File, path string) ([]FuncSummary, []Hazard) {
	res := analyzeASTFile(fset, file, path)
	return res.summaries, res.hazards
}

func collectGoFiles(paths []string, includeTests bool) ([]string, error) {
	seen := make(map[string]struct{})
	var files []string

	addFile := func(p string) {
		if !strings.HasSuffix(p, ".go") {
			return
		}
		if !includeTests && strings.HasSuffix(p, "_test.go") {
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if _, ok := seen[abs]; !ok {
			seen[abs] = struct{}{}
			files = append(files, abs)
		}
	}

	for _, raw := range paths {
		recursive := false
		p := raw
		if strings.HasSuffix(p, "/...") || p == "..." {
			recursive = true
			p = strings.TrimSuffix(p, "/...")
			if p == "..." || p == "" {
				p = "."
			}
		}

		info, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", raw, err)
		}
		if !info.IsDir() {
			addFile(p)
			continue
		}

		if !recursive {
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, fmt.Errorf("readdir %s: %w", p, err)
			}
			for _, e := range entries {
				if !e.IsDir() {
					addFile(filepath.Join(p, e.Name()))
				}
			}
			continue
		}

		err = filepath.WalkDir(p, func(cur string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if cur != p && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules") {
					return filepath.SkipDir
				}
				return nil
			}
			addFile(cur)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Strings(files)
	return files, nil
}

func sortResult(r *Result) {
	sort.SliceStable(r.Summaries, func(i, j int) bool {
		a, b := r.Summaries[i], r.Summaries[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Function < b.Function
	})
	sort.SliceStable(r.Hazards, func(i, j int) bool {
		a, b := r.Hazards[i], r.Hazards[j]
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
		return a.Message < b.Message
	})
}
