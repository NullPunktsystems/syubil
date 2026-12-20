package fastparse

import (
	"bufio"
	"bytes"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Options controls workspace discovery and parallel AST parsing.
type Options struct {
	IncludeTests bool
	IncludeFacts bool // when true, populate ParsedPackage.FileFacts (Funcs, Calls, Types, Consts)
	ExcludeGlobs []string
	Workers      int
	BuildTags    []string
	GOOS         string
	GOARCH       string
	// SkipDirs names additional directory basenames to skip during WalkDir.
	SkipDirs map[string]bool
	// SkipPackage, when non-nil, is invoked per discovered package before
	// reading or parsing any of its files. Returning true skips parsing that
	// package (for example, when warm-cached).
	SkipPackage func(pkgDir string, relFiles []string) bool
}

// PackageFileList describes a discovered Go package before any source bytes
// are read or parsed.
type PackageFileList struct {
	Dir        string
	ImportPath string
	ModuleDir  string
	ModulePath string
	RelFiles   []string
}

// ParsedPackage holds the single-pass parsed ASTs, raw source bytes, and
// precomputed ImportFlags/SyntaxFlags bitmasks + FileFacts for one Go package.
type ParsedPackage struct {
	Dir        string
	Name       string
	ImportPath string
	ModuleDir  string
	ModulePath string
	Fset       *token.FileSet
	Files      []*ast.File
	FilePaths  []string
	RelPaths   []string
	RawSources [][]byte
	FileFlags  []ImportFlags
	ImportSet  ImportFlags
	FileSyntax []SyntaxFlags
	SyntaxSet  SyntaxFlags
	FileFacts  []FileFacts
	Imports    []string // deduplicated sorted package-level imports
	ParseErrs  []string
}

// FilterFilesBySyntax returns only the files in pkg whose precomputed FileSyntax
// matches any bit in mask. If the package-level SyntaxSet does not intersect mask,
// it returns (nil, nil) in ~1 ns with zero allocations.
func (p *ParsedPackage) FilterFilesBySyntax(mask SyntaxFlags) ([]*ast.File, []string) {
	if p == nil || p.SyntaxSet&mask == 0 {
		return nil, nil
	}
	allMatch := true
	for _, fl := range p.FileSyntax {
		if fl&mask == 0 {
			allMatch = false
			break
		}
	}
	if allMatch {
		return p.Files, p.FilePaths
	}
	files := make([]*ast.File, 0, len(p.Files))
	paths := make([]string, 0, len(p.FilePaths))
	for i, fl := range p.FileSyntax {
		if fl&mask != 0 {
			files = append(files, p.Files[i])
			paths = append(paths, p.FilePaths[i])
		}
	}
	return files, paths
}

// FilterFilesCombined returns files matching BOTH impMask (if non-zero) and
// synMask (if non-zero).
func (p *ParsedPackage) FilterFilesCombined(impMask ImportFlags, synMask SyntaxFlags) ([]*ast.File, []string) {
	if p == nil {
		return nil, nil
	}
	if impMask != 0 && p.ImportSet&impMask == 0 {
		return nil, nil
	}
	if synMask != 0 && p.SyntaxSet&synMask == 0 {
		return nil, nil
	}
	allMatch := true
	for i := range p.Files {
		if (impMask != 0 && p.FileFlags[i]&impMask == 0) || (synMask != 0 && p.FileSyntax[i]&synMask == 0) {
			allMatch = false
			break
		}
	}
	if allMatch {
		return p.Files, p.FilePaths
	}
	files := make([]*ast.File, 0, len(p.Files))
	paths := make([]string, 0, len(p.FilePaths))
	for i := range p.Files {
		if (impMask == 0 || p.FileFlags[i]&impMask != 0) && (synMask == 0 || p.FileSyntax[i]&synMask != 0) {
			files = append(files, p.Files[i])
			paths = append(paths, p.FilePaths[i])
		}
	}
	return files, paths
}

// FilterFiles returns only the files in pkg whose precomputed FileFlags match
// any bit in mask. If the package-level ImportSet does not intersect mask, it
// returns (nil, nil) in ~2 ns with zero allocations.
func (p *ParsedPackage) FilterFiles(mask ImportFlags) ([]*ast.File, []string) {
	if p == nil || p.ImportSet&mask == 0 {
		return nil, nil
	}
	allMatch := true
	for _, fl := range p.FileFlags {
		if fl&mask == 0 {
			allMatch = false
			break
		}
	}
	if allMatch {
		return p.Files, p.FilePaths
	}
	files := make([]*ast.File, 0, len(p.Files))
	paths := make([]string, 0, len(p.FilePaths))
	for i, fl := range p.FileFlags {
		if fl&mask != 0 {
			files = append(files, p.Files[i])
			paths = append(paths, p.FilePaths[i])
		}
	}
	return files, paths
}

type moduleInfo struct {
	dir  string
	path string
}

// DiscoverPackages walks dir in parallel using os.ReadDir to discover Go
// package directories and their candidate .go files without reading or parsing
// source contents and without redundant per-directory go.mod stat syscalls.
func DiscoverPackages(dir string, opts Options) ([]PackageFileList, error) {
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}

	var (
		mu       sync.Mutex
		modules  []moduleInfo
		modSeen  = make(map[string]struct{})
		pkgFiles = make(map[string][]string)
	)
	addMod := func(d string) {
		mu.Lock()
		if _, ok := modSeen[d]; ok {
			mu.Unlock()
			return
		}
		modSeen[d] = struct{}{}
		mu.Unlock()
		if mp := parseGoModPath(filepath.Join(d, "go.mod")); mp != "" {
			mu.Lock()
			modules = append(modules, moduleInfo{dir: d, path: mp})
			mu.Unlock()
		}
	}

	// Check enclosing go.mod above absRoot.
	cur := absRoot
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			addMod(cur)
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	if workers > 16 {
		workers = 16
	}

	// Parallel BFS directory scanner using os.ReadDir (avoids filepath.WalkDir
	// serialization and avoids extra os.Stat(go.mod) on every directory).
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	var walkDir func(d string)
	walkDir = func(d string) {
		defer wg.Done()
		entries, readErr := os.ReadDir(d)
		if readErr != nil {
			return
		}
		var goNames []string
		var subDirs []string
		hasGoMod := false
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() {
				if !shouldSkipDir(name, opts.SkipDirs) {
					subDirs = append(subDirs, filepath.Join(d, name))
				}
				continue
			}
			if name == "go.mod" {
				hasGoMod = true
				continue
			}
			if !strings.HasSuffix(name, ".go") {
				continue
			}
			if !opts.IncludeTests && strings.HasSuffix(name, "_test.go") {
				continue
			}
			if len(opts.ExcludeGlobs) > 0 && matchesExclude(filepath.Join(d, name), absRoot, opts.ExcludeGlobs) {
				continue
			}
			goNames = append(goNames, name)
		}
		if hasGoMod {
			addMod(d)
		}
		if len(goNames) > 0 {
			mu.Lock()
			pkgFiles[d] = goNames
			mu.Unlock()
		}
		for _, sub := range subDirs {
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(target string) {
					defer func() { <-sem }()
					walkDir(target)
				}(sub)
			default:
				wg.Add(1)
				walkDir(sub)
			}
		}
	}

	wg.Add(1)
	walkDir(absRoot)
	wg.Wait()

	// Sort modules longest-dir-first so nested go.mod wins.
	sort.Slice(modules, func(i, j int) bool {
		return len(modules[i].dir) > len(modules[j].dir)
	})

	dirs := make([]string, 0, len(pkgFiles))
	for d := range pkgFiles {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	out := make([]PackageFileList, 0, len(dirs))
	for _, d := range dirs {
		files := pkgFiles[d]
		sort.Strings(files)
		modDir, modPath, importPath := resolveMod(d, modules)
		out = append(out, PackageFileList{
			Dir:        d,
			ImportPath: importPath,
			ModuleDir:  modDir,
			ModulePath: modPath,
			RelFiles:   files,
		})
	}
	return out, nil
}

// ParsedWorkspace holds a reusable single-pass parsed workspace that can be
// shared across multiple verification stages (e.g. syubil verify) without
// re-walking or re-parsing files.
type ParsedWorkspace struct {
	RootDir    string
	Discovered []PackageFileList
	Packages   []*ParsedPackage
	ByDir      map[string]*ParsedPackage
}

// ParseWorkspaceShared discovers and parses dir once into a reusable ParsedWorkspace.
func ParseWorkspaceShared(dir string, opts Options) (*ParsedWorkspace, error) {
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	discovered, err := DiscoverPackages(absRoot, opts)
	if err != nil {
		return nil, err
	}
	pkgs := ParseDiscovered(discovered, opts)
	byDir := make(map[string]*ParsedPackage, len(pkgs))
	for _, p := range pkgs {
		if p != nil {
			byDir[p.Dir] = p
		}
	}
	return &ParsedWorkspace{
		RootDir:    absRoot,
		Discovered: discovered,
		Packages:   pkgs,
		ByDir:      byDir,
	}, nil
}

// ParseWorkspace discovers and parses every build-matching .go file under dir
// EXACTLY ONCE in parallel across runtime.NumCPU() workers, computing
// ImportFlags and SyntaxFlags bitmasks per file and per package in the same pass.
func ParseWorkspace(dir string, opts Options) ([]*ParsedPackage, error) {
	discovered, err := DiscoverPackages(dir, opts)
	if err != nil {
		return nil, err
	}
	return ParseDiscovered(discovered, opts), nil
}

// ParseDiscovered parses a pre-discovered slice of PackageFileList in parallel
// across file-level workers (eliminating stragglers on large packages).
func ParseDiscovered(discovered []PackageFileList, opts Options) []*ParsedPackage {
	if len(discovered) == 0 {
		return nil
	}

	type fileJob struct {
		pkgIdx  int
		fileIdx int
		dir     string
		relName string
	}
	type fileOut struct {
		astFile  *ast.File
		fullPath string
		relPath  string
		raw      []byte
		flags    ImportFlags
		syntax   SyntaxFlags
		facts    FileFacts
		parseErr string
		skipped  bool
	}

	pkgs := make([]*ParsedPackage, len(discovered))
	pkgOuts := make([][]fileOut, len(discovered))
	var jobs []fileJob

	for i, d := range discovered {
		if opts.SkipPackage != nil && opts.SkipPackage(d.Dir, d.RelFiles) {
			continue
		}
		pkgs[i] = &ParsedPackage{
			Dir:        d.Dir,
			ImportPath: d.ImportPath,
			ModuleDir:  d.ModuleDir,
			ModulePath: d.ModulePath,
			Fset:       token.NewFileSet(),
		}
		pkgOuts[i] = make([]fileOut, len(d.RelFiles))
		for j, rel := range d.RelFiles {
			jobs = append(jobs, fileJob{
				pkgIdx:  i,
				fileIdx: j,
				dir:     d.Dir,
				relName: rel,
			})
		}
	}

	if len(jobs) == 0 {
		return nil
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	baseCtx := makeBuildContext(opts)
	jobCh := make(chan fileJob, len(jobs))
	for _, jb := range jobs {
		jobCh <- jb
	}
	close(jobCh)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for jb := range jobCh {
				fullPath := filepath.Join(jb.dir, jb.relName)
				src, err := os.ReadFile(fullPath)
				if err != nil {
					pkgOuts[jb.pkgIdx][jb.fileIdx] = fileOut{
						fullPath: fullPath,
						relPath:  jb.relName,
						parseErr: err.Error(),
						skipped:  true,
					}
					continue
				}

				// Fast-path: skip expensive go/build.MatchFile when filename has no
				// platform suffix and source header has no //go:build or // +build tag.
				if needsBuildMatch(jb.relName, src) {
					bctx := baseCtx
					bctx.OpenFile = func(_ string) (io.ReadCloser, error) {
						return io.NopCloser(bytes.NewReader(src)), nil
					}
					match, err := bctx.MatchFile(jb.dir, jb.relName)
					if err != nil || !match {
						pkgOuts[jb.pkgIdx][jb.fileIdx] = fileOut{skipped: true}
						continue
					}
				}

				parsed, parseErr := parser.ParseFile(pkgs[jb.pkgIdx].Fset, fullPath, src, parser.ParseComments)
				if parseErr != nil {
					pkgOuts[jb.pkgIdx][jb.fileIdx] = fileOut{
						fullPath: fullPath,
						relPath:  jb.relName,
						parseErr: parseErr.Error(),
						skipped:  true,
					}
					continue
				}

				fl := ComputeFlags(parsed, src)
				var syn SyntaxFlags
				var facts FileFacts
				if opts.IncludeFacts {
					syn, facts = ExtractSyntaxAndFacts(parsed, fullPath)
				} else {
					syn = ExtractSyntaxFlags(parsed)
					if len(parsed.Imports) > 0 {
						facts.Imports = make([]string, 0, len(parsed.Imports))
						for _, imp := range parsed.Imports {
							if imp == nil || imp.Path == nil {
								continue
							}
							raw := imp.Path.Value
							if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '`') {
								raw = raw[1 : len(raw)-1]
							}
							facts.Imports = append(facts.Imports, raw)
						}
					}
				}
				pkgOuts[jb.pkgIdx][jb.fileIdx] = fileOut{
					astFile:  parsed,
					fullPath: fullPath,
					relPath:  jb.relName,
					raw:      src,
					flags:    fl,
					syntax:   syn,
					facts:    facts,
				}
			}
		}()
	}
	wg.Wait()

	result := make([]*ParsedPackage, 0, len(pkgs))
	for i, pkg := range pkgs {
		if pkg == nil {
			continue
		}
		outs := pkgOuts[i]
		pkg.Files = make([]*ast.File, 0, len(outs))
		pkg.FilePaths = make([]string, 0, len(outs))
		pkg.RelPaths = make([]string, 0, len(outs))
		pkg.RawSources = make([][]byte, 0, len(outs))
		pkg.FileFlags = make([]ImportFlags, 0, len(outs))
		pkg.FileSyntax = make([]SyntaxFlags, 0, len(outs))
		pkg.FileFacts = make([]FileFacts, 0, len(outs))
		impSeen := make(map[string]struct{}, 16)

		for _, fo := range outs {
			if fo.parseErr != "" {
				pkg.ParseErrs = append(pkg.ParseErrs, fo.parseErr)
			}
			if fo.skipped || fo.astFile == nil {
				continue
			}
			pkg.Files = append(pkg.Files, fo.astFile)
			pkg.FilePaths = append(pkg.FilePaths, fo.fullPath)
			pkg.RelPaths = append(pkg.RelPaths, fo.relPath)
			pkg.RawSources = append(pkg.RawSources, fo.raw)
			pkg.FileFlags = append(pkg.FileFlags, fo.flags)
			pkg.ImportSet |= fo.flags
			pkg.FileSyntax = append(pkg.FileSyntax, fo.syntax)
			pkg.SyntaxSet |= fo.syntax
			pkg.FileFacts = append(pkg.FileFacts, fo.facts)
			for _, imp := range fo.facts.Imports {
				if _, ok := impSeen[imp]; !ok {
					impSeen[imp] = struct{}{}
					pkg.Imports = append(pkg.Imports, imp)
				}
			}
			if pkg.Name == "" && fo.astFile.Name != nil {
				pkg.Name = strings.TrimSuffix(fo.astFile.Name.Name, "_test")
			}
		}
		if len(pkg.Imports) > 1 {
			sort.Strings(pkg.Imports)
		}
		if len(pkg.Files) == 0 {
			continue
		}
		if pkg.ImportPath == "" && pkg.Name != "" {
			pkg.ImportPath = pkg.Name
		}
		result = append(result, pkg)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Dir < result[j].Dir
	})
	return result
}

var (
	tokGoBuild   = []byte("//go:build")
	tokPlusBuild = []byte("// +build")
)

// needsBuildMatch reports whether a .go file might be excluded by Go build
// constraints (either via filename _GOOS/_GOARCH suffix or //go:build header).
func needsBuildMatch(name string, src []byte) bool {
	// Any filename with '_' (other than *_test.go) might carry a GOOS/GOARCH suffix.
	stem := strings.TrimSuffix(name, ".go")
	stem = strings.TrimSuffix(stem, "_test")
	if strings.IndexByte(stem, '_') >= 0 {
		return true
	}
	// Build constraints must appear before the package clause (check first 1 KiB).
	head := src
	if len(head) > 1024 {
		head = head[:1024]
	}
	return bytes.Contains(head, tokGoBuild) || bytes.Contains(head, tokPlusBuild)
}

func makeBuildContext(opts Options) build.Context {
	bctx := build.Default
	bctx.CgoEnabled = true
	if opts.GOOS != "" {
		bctx.GOOS = opts.GOOS
	}
	if opts.GOARCH != "" {
		bctx.GOARCH = opts.GOARCH
	}
	if len(opts.BuildTags) > 0 {
		bctx.BuildTags = append([]string(nil), opts.BuildTags...)
	}
	return bctx
}

func shouldSkipDir(name string, extra map[string]bool) bool {
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	switch name {
	case "vendor", "node_modules", "testdata", "dist", "build":
		return true
	}
	if extra != nil && extra[name] {
		return true
	}
	return false
}

func matchesExclude(fullPath, rootDir string, globs []string) bool {
	rel, err := filepath.Rel(rootDir, fullPath)
	if err != nil {
		rel = fullPath
	}
	relSlash := filepath.ToSlash(rel)
	base := filepath.Base(fullPath)
	for _, g := range globs {
		if ok, _ := filepath.Match(g, base); ok {
			return true
		}
		if ok, _ := filepath.Match(g, relSlash); ok {
			return true
		}
		if strings.Contains(relSlash, strings.Trim(g, "*")) && strings.Contains(g, "*") {
			trimmed := strings.Trim(g, "*")
			if trimmed != "" && strings.Contains(relSlash, trimmed) {
				return true
			}
		}
	}
	return false
}

func parseGoModPath(goModPath string) string {
	f, err := os.Open(goModPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "module ") {
			mod := strings.TrimSpace(strings.TrimPrefix(line, "module "))
			return strings.Trim(mod, `"`)
		}
	}
	return ""
}

func resolveMod(dir string, modules []moduleInfo) (modDir, modPath, importPath string) {
	for _, m := range modules {
		rel, err := filepath.Rel(m.dir, dir)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		modDir = m.dir
		modPath = m.path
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
