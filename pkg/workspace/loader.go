package workspace

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Load discovers all Go modules and packages under paths and parses their
// build-matching Go source files in parallel. It never fails on CGo imports,
// missing system headers, or platform-specific files: unmatched build-tag files
// are skipped cleanly and parse errors are recorded per package.
func Load(paths []string, opts Options) (*Workspace, error) {
	start := time.Now()
	dirs, explicitFiles, modules, err := discoverPackageDirs(paths, opts)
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
	if workers > len(dirs) && len(dirs) > 0 {
		workers = len(dirs)
	}

	bctx := buildContext(opts)
	results := make([]*Package, len(dirs))
	skipped := make([]int, len(dirs))

	jobs := make(chan int, len(dirs))
	for i := range dirs {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				dir := dirs[idx]
				pkg, skipCount := loadPackageDir(dir, explicitFiles[dir], modules, bctx, opts)
				results[idx] = pkg
				skipped[idx] = skipCount
			}
		}()
	}
	wg.Wait()

	ws := &Workspace{
		Roots:   append([]string(nil), paths...),
		Modules: modules,
	}
	for i, pkg := range results {
		ws.Skipped += skipped[i]
		if pkg == nil || (len(pkg.Syntax) == 0 && len(pkg.TestSyntax) == 0) {
			continue
		}
		ws.Packages = append(ws.Packages, pkg)
		ws.TotalFiles += len(pkg.Syntax) + len(pkg.TestSyntax)
		for _, f := range pkg.Syntax {
			ws.TotalFuncs += countFuncDecls(f)
		}
		for _, f := range pkg.TestSyntax {
			ws.TotalFuncs += countFuncDecls(f)
		}
	}

	sort.Slice(ws.Packages, func(i, j int) bool {
		return ws.Packages[i].Dir < ws.Packages[j].Dir
	})
	ws.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return ws, nil
}

func loadPackageDir(dir string, explicit []string, modules []Module, bctx build.Context, opts Options) (*Package, int) {
	var fileNames []string
	if len(explicit) > 0 {
		for _, f := range explicit {
			fileNames = append(fileNames, filepath.Base(f))
		}
	} else {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, 0
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			if !opts.IncludeTests && strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			fileNames = append(fileNames, e.Name())
		}
	}
	sort.Strings(fileNames)

	modDir, modPath, importPath := resolveModuleInfo(dir, modules)
	pkg := &Package{
		Dir:        dir,
		ImportPath: importPath,
		ModuleDir:  modDir,
		ModulePath: modPath,
		Fset:       token.NewFileSet(),
	}

	skipped := 0
	for _, name := range fileNames {
		fullPath := filepath.Join(dir, name)
		if matchesAnyExclude(fullPath, modDir, opts.ExcludeGlobs) {
			skipped++
			continue
		}
		if len(explicit) == 0 {
			match, err := bctx.MatchFile(dir, name)
			if err != nil || !match {
				skipped++
				continue
			}
		}
		parsed, err := parser.ParseFile(pkg.Fset, fullPath, nil, parser.ParseComments)
		if err != nil {
			pkg.ParseErrs = append(pkg.ParseErrs, err.Error())
			skipped++
			continue
		}
		if importsCGo(parsed) {
			pkg.HasCGo = true
		}
		if strings.HasSuffix(name, "_test.go") {
			pkg.TestFiles = append(pkg.TestFiles, fullPath)
			pkg.TestSyntax = append(pkg.TestSyntax, parsed)
			if pkg.Name == "" && parsed.Name != nil {
				pkg.Name = strings.TrimSuffix(parsed.Name.Name, "_test")
			}
		} else {
			pkg.GoFiles = append(pkg.GoFiles, fullPath)
			pkg.Syntax = append(pkg.Syntax, parsed)
			if pkg.Name == "" && parsed.Name != nil {
				pkg.Name = parsed.Name.Name
			}
		}
	}

	if pkg.ImportPath == "" && pkg.Name != "" {
		pkg.ImportPath = pkg.Name
	}
	return pkg, skipped
}

func resolveModuleInfo(dir string, modules []Module) (modDir, modPath, importPath string) {
	for _, m := range modules {
		rel, err := filepath.Rel(m.Dir, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		modDir = m.Dir
		modPath = m.ModulePath
		if rel == "." || rel == "" {
			importPath = modPath
		} else if modPath != "" {
			importPath = modPath + "/" + filepath.ToSlash(rel)
		} else {
			importPath = filepath.ToSlash(rel)
		}
		return modDir, modPath, importPath
	}
	return "", "", filepath.ToSlash(dir)
}

func importsCGo(f *ast.File) bool {
	for _, imp := range f.Imports {
		if imp.Path != nil && imp.Path.Value == `"C"` {
			return true
		}
	}
	return false
}

func countFuncDecls(f *ast.File) int {
	n := 0
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
			n++
		}
	}
	return n
}

// AllGoFiles returns a sorted list of all loaded file paths across all packages.
func (w *Workspace) AllGoFiles() []string {
	if w == nil {
		return nil
	}
	var out []string
	for _, p := range w.Packages {
		out = append(out, p.GoFiles...)
		out = append(out, p.TestFiles...)
	}
	sort.Strings(out)
	return out
}
