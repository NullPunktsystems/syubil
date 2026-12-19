package fuzzgen

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// DiscoveredTarget describes an existing native Go fuzz function found in a
// *_test.go file.
type DiscoveredTarget struct {
	PkgDir   string `json:"pkg_dir"`
	RelDir   string `json:"rel_dir"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	FuncName string `json:"func_name"`
}

// BurstOptions configures parallel native Go fuzz burst execution.
type BurstOptions struct {
	// FuzzTime is the -fuzztime duration passed to go test (default 2s).
	FuzzTime time.Duration
	// Workers caps the number of concurrent go test -fuzz processes.
	// Default: min(4, GOMAXPROCS).
	Workers int
	// Parallel is passed to -parallel=<n> inside each go test -fuzz invocation
	// (default 1).
	Parallel int
	// GoBinary overrides the go executable path (default "go").
	GoBinary string
	// Targets optionally supplies pre-discovered fuzz targets. If empty,
	// RunBurst discovers targets under dir automatically.
	Targets []DiscoveredTarget
	// ExtraArgs are appended to go test before the package argument ".".
	ExtraArgs []string
	// PerTargetTimeout optionally bounds each individual fuzz target execution.
	PerTargetTimeout time.Duration
}

// TargetResult holds the execution outcome and timing for one fuzz target.
type TargetResult struct {
	Target   DiscoveredTarget `json:"target"`
	Passed   bool             `json:"passed"`
	Duration time.Duration    `json:"duration"`
	Output   string           `json:"output,omitempty"`
	Error    string           `json:"error,omitempty"`
}

// BurstReport aggregates all target results from a RunBurst invocation.
type BurstReport struct {
	Dir      string         `json:"dir"`
	FuzzTime time.Duration  `json:"fuzz_time"`
	Duration time.Duration  `json:"duration"`
	Results  []TargetResult `json:"results"`
	Passed   int            `json:"passed"`
	Failed   int            `json:"failed"`
}

// OK reports whether every executed fuzz target passed.
func (r *BurstReport) OK() bool {
	return r != nil && r.Failed == 0
}

// DiscoverTargets recursively walks dir and returns all native Go fuzz targets
// matching `func Fuzz*(... *testing.F)` in `*_test.go` files.
func DiscoverTargets(dir string) ([]DiscoveredTarget, error) {
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: abs %s: %w", dir, err)
	}

	fset := token.NewFileSet()
	var targets []DiscoveredTarget

	walkErr := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != absDir {
				if strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules" {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}

		f, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return nil
		}

		testingAlias := findTestingImportAlias(f)
		pkgDir := filepath.Dir(path)
		relDir, relErr := filepath.Rel(absDir, pkgDir)
		if relErr != nil || relDir == "" {
			relDir = "."
		}
		relDir = filepath.ToSlash(relDir)

		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || !isFuzzFuncDecl(fd, testingAlias) {
				continue
			}
			targets = append(targets, DiscoveredTarget{
				PkgDir:   pkgDir,
				RelDir:   relDir,
				File:     path,
				Line:     fset.Position(fd.Pos()).Line,
				FuncName: fd.Name.Name,
			})
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("fuzzgen: discover %s: %w", absDir, walkErr)
	}

	sort.Slice(targets, func(i, j int) bool {
		if targets[i].RelDir != targets[j].RelDir {
			return targets[i].RelDir < targets[j].RelDir
		}
		if targets[i].FuncName != targets[j].FuncName {
			return targets[i].FuncName < targets[j].FuncName
		}
		if targets[i].File != targets[j].File {
			return targets[i].File < targets[j].File
		}
		return targets[i].Line < targets[j].Line
	})

	return targets, nil
}

// RunBurst discovers (or uses opts.Targets) native Go fuzz targets under dir
// and executes them concurrently with bounded worker parallelism.
func RunBurst(ctx context.Context, dir string, opts BurstOptions) (*BurstReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: abs %s: %w", dir, err)
	}

	if opts.FuzzTime <= 0 {
		opts.FuzzTime = 2 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = runtime.GOMAXPROCS(0)
		if opts.Workers < 1 {
			opts.Workers = 1
		}
		if opts.Workers > 4 {
			opts.Workers = 4
		}
	}
	if opts.Parallel <= 0 {
		opts.Parallel = 1
	}
	if opts.GoBinary == "" {
		opts.GoBinary = "go"
	}

	targets := opts.Targets
	if len(targets) == 0 {
		targets, err = DiscoverTargets(absDir)
		if err != nil {
			return nil, err
		}
	}

	overallStart := time.Now()
	rep := &BurstReport{
		Dir:      absDir,
		FuzzTime: opts.FuzzTime,
		Results:  make([]TargetResult, len(targets)),
	}
	if len(targets) == 0 {
		rep.Duration = time.Since(overallStart)
		return rep, nil
	}

	workerCount := opts.Workers
	if workerCount > len(targets) {
		workerCount = len(targets)
	}

	jobs := make(chan int, len(targets))
	for i := range targets {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				rep.Results[idx] = runSingleFuzzTarget(ctx, targets[idx], opts)
			}
		}()
	}
	wg.Wait()

	for _, res := range rep.Results {
		if res.Passed {
			rep.Passed++
		} else {
			rep.Failed++
		}
	}
	rep.Duration = time.Since(overallStart)
	return rep, nil
}

func runSingleFuzzTarget(ctx context.Context, target DiscoveredTarget, opts BurstOptions) TargetResult {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		return TargetResult{
			Target:   target,
			Passed:   false,
			Duration: time.Since(start),
			Error:    err.Error(),
		}
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if opts.PerTargetTimeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, opts.PerTargetTimeout)
		defer cancel()
	}

	args := make([]string, 0, 6+len(opts.ExtraArgs))
	args = append(args,
		"test",
		"-run=^$",
		fmt.Sprintf("-fuzz=^%s$", target.FuncName),
		fmt.Sprintf("-fuzztime=%s", opts.FuzzTime.String()),
		fmt.Sprintf("-parallel=%d", opts.Parallel),
	)
	args = append(args, opts.ExtraArgs...)
	args = append(args, ".")

	cmd := exec.CommandContext(runCtx, opts.GoBinary, args...)
	cmd.Dir = target.PkgDir
	outBytes, err := cmd.CombinedOutput()
	elapsed := time.Since(start)
	trimmed := strings.TrimSpace(string(outBytes))
	if err != nil {
		return TargetResult{
			Target:   target,
			Passed:   false,
			Duration: elapsed,
			Output:   trimmed,
			Error:    err.Error(),
		}
	}
	return TargetResult{
		Target:   target,
		Passed:   true,
		Duration: elapsed,
		Output:   trimmed,
	}
}

func findTestingImportAlias(f *ast.File) string {
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		if strings.Trim(imp.Path.Value, `"`) == "testing" {
			if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
				return imp.Name.Name
			}
			return "testing"
		}
	}
	return "testing"
}

func isFuzzFuncDecl(fd *ast.FuncDecl, testingAlias string) bool {
	if fd == nil || fd.Recv != nil || fd.Name == nil {
		return false
	}
	name := fd.Name.Name
	if !strings.HasPrefix(name, "Fuzz") {
		return false
	}
	if len(name) > len("Fuzz") {
		r, _ := utf8.DecodeRuneInString(name[len("Fuzz"):])
		if unicode.IsLower(r) {
			return false
		}
	}
	if fd.Type == nil || fd.Type.Params == nil || len(fd.Type.Params.List) != 1 {
		return false
	}
	if fd.Type.Results != nil && len(fd.Type.Results.List) > 0 {
		return false
	}
	param := fd.Type.Params.List[0]
	if len(param.Names) > 1 {
		return false
	}
	star, ok := param.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "F" {
		return false
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return ident.Name == testingAlias || ident.Name == "testing"
}
