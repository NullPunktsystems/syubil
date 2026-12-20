package prover

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/infer"
)

// VerifySource parses, type-checks (best effort), and verifies all contracted
// functions in a single Go source string.
func VerifySource(filename, src string) (*Report, error) {
	start := time.Now()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filename, err)
	}
	pkgRes := verifyParsedFiles(fset, file.Name.Name, filepath.Dir(filename), []*ast.File{file})
	rep := buildReport([]PackageResult{pkgRes}, time.Since(start))
	return rep, nil
}

// VerifyDir verifies all non-test Go files in a single directory.
func VerifyDir(dir string) (*PackageResult, error) {
	return VerifyDirCached(dir, nil, "")
}

// VerifyDirCached verifies all non-test Go files in dir, using store (when
// enabled) to return cached PackageResult entries on identical file contents.
func VerifyDirCached(dir string, store *cache.Store, configHash string) (*PackageResult, error) {
	start := time.Now()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	var goNames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		goNames = append(goNames, name)
	}
	if len(goNames) == 0 {
		return &PackageResult{PkgPath: dir, Dir: dir, Duration: time.Since(start)}, nil
	}

	var cacheKey string
	fileBytes := make(map[string][]byte, len(goNames))
	if store != nil && store.Enabled() {
		for _, name := range goNames {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", filepath.Join(dir, name), err)
			}
			fileBytes[name] = data
		}
		cacheKey = cache.KeyForPackage(fileBytes, configHash)
		var cached PackageResult
		if store.Get(cacheKey, &cached) {
			cached.Duration = time.Since(start)
			return &cached, nil
		}
	}

	fset := token.NewFileSet()
	var files []*ast.File
	pkgName := ""
	for _, name := range goNames {
		full := filepath.Join(dir, name)
		var src any
		if b, ok := fileBytes[name]; ok {
			src = b
		}
		f, err := parser.ParseFile(fset, full, src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", full, err)
		}
		if pkgName == "" {
			pkgName = f.Name.Name
		}
		if f.Name.Name == pkgName {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return &PackageResult{PkgPath: dir, Dir: dir, Duration: time.Since(start)}, nil
	}
	res := verifyParsedFiles(fset, pkgName, dir, files)
	res.Duration = time.Since(start)
	if cacheKey != "" {
		_ = store.Put(cacheKey, res)
	}
	return &res, nil
}

// VerifyPackages expands Go package patterns (such as "./...", "./pkg/...",
// directory paths, or individual ".go" files) relative to workDir and verifies
// all matched packages in parallel.
func VerifyPackages(patterns []string, workDir string) (*Report, error) {
	return VerifyPackagesCached(patterns, workDir, nil, "")
}

// VerifyPackagesCached behaves like VerifyPackages, consulting store (when
// non-nil and enabled) keyed by SHA-256 of each package's file contents +
// configHash so repeat verification skips unchanged packages.
func VerifyPackagesCached(patterns []string, workDir string, store *cache.Store, configHash string) (*Report, error) {
	start := time.Now()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	if workDir == "" {
		var err error
		workDir, err = os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("getwd: %w", err)
		}
	}

	dirs, singleFiles, err := expandPatterns(patterns, workDir)
	if err != nil {
		return nil, err
	}

	type job struct {
		dir  string
		file string
	}
	jobs := make([]job, 0, len(dirs)+len(singleFiles))
	for _, d := range dirs {
		jobs = append(jobs, job{dir: d})
	}
	for _, f := range singleFiles {
		jobs = append(jobs, job{file: f})
	}

	results := make([]PackageResult, len(jobs))
	errs := make([]error, len(jobs))

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(jobs) && len(jobs) > 0 {
		workers = len(jobs)
	}

	ch := make(chan int, len(jobs))
	for i := range jobs {
		ch <- i
	}
	close(ch)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range ch {
				j := jobs[idx]
				if j.file != "" {
					data, err := os.ReadFile(j.file)
					if err != nil {
						errs[idx] = err
						continue
					}
					rep, err := VerifySource(j.file, string(data))
					if err != nil {
						errs[idx] = err
						continue
					}
					if len(rep.Packages) > 0 {
						results[idx] = rep.Packages[0]
					}
				} else {
					res, err := VerifyDirCached(j.dir, store, configHash)
					if err != nil {
						errs[idx] = err
						continue
					}
					results[idx] = *res
				}
			}
		}()
	}
	wg.Wait()

	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}

	// Filter out packages with no contracts so output stays crisp.
	var nonEmpty []PackageResult
	for _, r := range results {
		if len(r.Functions) > 0 {
			nonEmpty = append(nonEmpty, r)
		}
	}
	sort.Slice(nonEmpty, func(i, j int) bool {
		return nonEmpty[i].Dir < nonEmpty[j].Dir
	})
	return buildReport(nonEmpty, time.Since(start)), nil
}

func expandPatterns(patterns []string, workDir string) (dirs []string, files []string, err error) {
	dirSet := make(map[string]bool)
	fileSet := make(map[string]bool)

	for _, pat := range patterns {
		if strings.HasSuffix(pat, ".go") {
			p := pat
			if !filepath.IsAbs(p) {
				p = filepath.Join(workDir, p)
			}
			p = filepath.Clean(p)
			if !fileSet[p] {
				fileSet[p] = true
				files = append(files, p)
			}
			continue
		}

		recursive := false
		base := pat
		if strings.HasSuffix(base, "/...") {
			recursive = true
			base = strings.TrimSuffix(base, "/...")
		} else if base == "..." {
			recursive = true
			base = "."
		}
		if base == "" {
			base = "."
		}
		if !filepath.IsAbs(base) {
			base = filepath.Join(workDir, base)
		}
		base = filepath.Clean(base)

		if !recursive {
			if !dirSet[base] {
				dirSet[base] = true
				dirs = append(dirs, base)
			}
			continue
		}

		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.IsDir() {
				return nil
			}
			name := d.Name()
			if path != base && (strings.HasPrefix(name, ".") || name == "vendor" || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			if hasGoFiles(path) && !dirSet[path] {
				dirSet[path] = true
				dirs = append(dirs, path)
			}
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("walk %s: %w", pat, err)
		}
	}

	sort.Strings(dirs)
	sort.Strings(files)
	return dirs, files, nil
}

func hasGoFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			return true
		}
	}
	return false
}

func verifyParsedFiles(fset *token.FileSet, pkgName, dir string, files []*ast.File) PackageResult {
	start := time.Now()

	// Best-effort go/types checking (never blocks verification if external
	// imports are unavailable in a standalone file).
	info := &types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}
	conf := types.Config{
		Importer:                 importer.Default(),
		DisableUnusedImportCheck: true,
		Error:                    func(error) {},
	}
	_, _ = conf.Check(pkgName, fset, files, info)

	// Pass 1: Extract all contracts and build inter-procedural summaries.
	inferredTable := infer.InferPackageSummaries(fset, pkgName, files)
	type workItem struct {
		fn    *ast.FuncDecl
		fc    *contract.FuncContract
		diags []contract.Diagnostic
	}
	var items []workItem
	summaries := make(map[string]*funcSummary)

	for _, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fc, diags := contract.Extract(fset, fn)
			if fc == nil && len(diags) == 0 {
				continue
			}
			items = append(items, workItem{fn: fn, fc: fc, diags: diags})
			if fc != nil && len(diags) == 0 && fn.Recv == nil {
				pNames, rNames, rKinds := extractSigInfo(fn, info)
				summaries[fn.Name.Name] = &funcSummary{
					contract:    fc,
					paramNames:  pNames,
					resultNames: rNames,
					resultKinds: rKinds,
				}
			}
		}
	}

	// Pass 2: Verify each contracted function.
	fnResults := make([]FuncResult, 0, len(items))
	for _, item := range items {
		fnStart := time.Now()
		if len(item.diags) > 0 {
			var findings []Finding
			for _, d := range item.diags {
				findings = append(findings, Finding{
					File:     d.File,
					Line:     d.Line,
					Col:      d.Col,
					FuncName: item.fn.Name.Name,
					Kind:     "syntax",
					Message:  d.Message,
				})
			}
			pos := fset.Position(item.fn.Pos())
			fnResults = append(fnResults, FuncResult{
				FuncName: item.fn.Name.Name,
				File:     pos.Filename,
				Line:     pos.Line,
				Proved:   false,
				Findings: findings,
				Duration: time.Since(fnStart),
			})
			continue
		}

		pNames, rNames, rKinds := extractSigInfo(item.fn, info)
		an := &funcAnalyzer{
			fset:        fset,
			info:        info,
			fc:          item.fc,
			fn:          item.fn,
			summaries:   summaries,
			inferred:    inferredTable,
			paramNames:  pNames,
			resultNames: rNames,
			resultKinds: rKinds,
			seenKeys:    make(map[string]bool),
		}
		res := an.analyzeFunc()
		res.Duration = time.Since(fnStart)
		fnResults = append(fnResults, res)
	}

	return PackageResult{
		PkgPath:   pkgName,
		Dir:       dir,
		Functions: fnResults,
		Duration:  time.Since(start),
	}
}

func extractSigInfo(fn *ast.FuncDecl, info *types.Info) (params []string, results []string, resKinds []valueKind) {
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			for _, name := range field.Names {
				params = append(params, name.Name)
			}
		}
	}
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			k := kindFromTypeExpr(field.Type)
			if k == valUnknown && info != nil {
				if tv, ok := info.Types[field.Type]; ok && tv.Type != nil {
					switch u := tv.Type.Underlying().(type) {
					case *types.Basic:
						if u.Info()&types.IsFloat != 0 {
							k = valFloat
						} else if u.Info()&types.IsInteger != 0 {
							k = valInt
						} else if u.Info()&types.IsBoolean != 0 {
							k = valBool
						}
					case *types.Pointer:
						k = valPtr
					case *types.Slice, *types.Array:
						k = valSlice
					}
				}
			}
			if len(field.Names) == 0 {
				results = append(results, "")
				resKinds = append(resKinds, k)
			} else {
				for _, name := range field.Names {
					results = append(results, name.Name)
					resKinds = append(resKinds, k)
				}
			}
		}
	}
	return params, results, resKinds
}

func buildReport(pkgs []PackageResult, dur time.Duration) *Report {
	rep := &Report{
		Packages: pkgs,
		Duration: dur,
	}
	for _, p := range pkgs {
		for _, fn := range p.Functions {
			rep.TotalContracts++
			if fn.Proved {
				rep.ProvedContracts++
			} else {
				rep.FailedContracts++
			}
		}
	}
	return rep
}
