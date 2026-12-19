package workspace

import (
	"bufio"
	"fmt"
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// ParseGoModPath extracts the module path from a go.mod file.
func ParseGoModPath(goModPath string) string {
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
			mod = strings.Trim(mod, `"`)
			return mod
		}
	}
	return ""
}

// ParseGoWorkDirs extracts `use` directories from a go.work file.
func ParseGoWorkDirs(goWorkPath string) []string {
	f, err := os.Open(goWorkPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	baseDir := filepath.Dir(goWorkPath)
	var dirs []string
	inUseBlock := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "use (") || line == "use(" {
			inUseBlock = true
			continue
		}
		if inUseBlock {
			if strings.HasPrefix(line, ")") {
				inUseBlock = false
				continue
			}
			dir := strings.Trim(line, `"`)
			if dir != "" {
				dirs = append(dirs, filepath.Clean(filepath.Join(baseDir, dir)))
			}
			continue
		}
		if strings.HasPrefix(line, "use ") {
			dir := strings.TrimSpace(strings.TrimPrefix(line, "use "))
			dir = strings.Trim(dir, `"`)
			if dir != "" {
				dirs = append(dirs, filepath.Clean(filepath.Join(baseDir, dir)))
			}
		}
	}
	return dirs
}

// discoverPackageDirs resolves Go-style patterns ("./...", dir, file.go),
// go.work files, and nested go.mod trees into a sorted list of directories
// containing Go source files plus discovered modules.
func discoverPackageDirs(paths []string, opts Options) ([]string, map[string][]string, []Module, error) {
	if len(paths) == 0 {
		paths = []string{"./..."}
	}

	dirSet := make(map[string]struct{})
	explicitFiles := make(map[string][]string)
	modMap := make(map[string]Module)

	addModule := func(dir string) {
		goMod := filepath.Join(dir, "go.mod")
		if _, err := os.Stat(goMod); err == nil {
			absDir, err := filepath.Abs(dir)
			if err != nil {
				absDir = dir
			}
			if _, ok := modMap[absDir]; !ok {
				modMap[absDir] = Module{
					Dir:        absDir,
					ModulePath: ParseGoModPath(goMod),
				}
			}
		}
	}

	findEnclosingModule := func(startDir string) {
		cur, err := filepath.Abs(startDir)
		if err != nil {
			return
		}
		for {
			if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
				addModule(cur)
				return
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				return
			}
			cur = parent
		}
	}

	expanded := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := raw
		recursive := false
		if strings.HasSuffix(p, "/...") || p == "..." {
			recursive = true
			p = strings.TrimSuffix(p, "/...")
			if p == "..." || p == "" {
				p = "."
			}
		}
		// If directory contains go.work and recursive scan was requested, include use dirs.
		if recursive {
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				goWork := filepath.Join(p, "go.work")
				if _, err := os.Stat(goWork); err == nil {
					for _, u := range ParseGoWorkDirs(goWork) {
						expanded = append(expanded, filepath.Join(u, "..."))
					}
				}
			}
		}
		expanded = append(expanded, raw)
	}

	for _, raw := range expanded {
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
			return nil, nil, nil, fmt.Errorf("stat %s: %w", raw, err)
		}
		absP, err := filepath.Abs(p)
		if err != nil {
			absP = p
		}

		if !info.IsDir() {
			if strings.HasSuffix(absP, ".go") {
				d := filepath.Dir(absP)
				dirSet[d] = struct{}{}
				explicitFiles[d] = append(explicitFiles[d], absP)
				findEnclosingModule(d)
			}
			continue
		}

		findEnclosingModule(absP)
		if !recursive {
			addModule(absP)
			if hasGoFiles(absP, opts.IncludeTests) {
				dirSet[absP] = struct{}{}
			}
			continue
		}

		err = filepath.WalkDir(absP, func(cur string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if cur != absP {
					if shouldSkipDir(name, opts.IncludeVendor) || matchesAnyExclude(cur, absP, opts.ExcludeGlobs) {
						return filepath.SkipDir
					}
				}
				addModule(cur)
				return nil
			}
			if strings.HasSuffix(d.Name(), ".go") {
				if !opts.IncludeTests && strings.HasSuffix(d.Name(), "_test.go") {
					return nil
				}
				parent := filepath.Dir(cur)
				if !matchesAnyExclude(cur, absP, opts.ExcludeGlobs) {
					dirSet[parent] = struct{}{}
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, nil, err
		}
	}

	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	modules := make([]Module, 0, len(modMap))
	for _, m := range modMap {
		modules = append(modules, m)
	}
	// Sort longest Dir first for nearest-module lookup, then alphabetically.
	sort.Slice(modules, func(i, j int) bool {
		if len(modules[i].Dir) != len(modules[j].Dir) {
			return len(modules[i].Dir) > len(modules[j].Dir)
		}
		return modules[i].Dir < modules[j].Dir
	})

	return dirs, explicitFiles, modules, nil
}

func shouldSkipDir(name string, includeVendor bool) bool {
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	switch name {
	case "testdata", "node_modules", "dist", "build", "target":
		return true
	case "vendor":
		return !includeVendor
	}
	return false
}

func hasGoFiles(dir string, includeTests bool) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		if !includeTests && strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		return true
	}
	return false
}

// matchesAnyExclude matches a path against glob patterns (matching against
// slash-normalized relative path, full path, or base name).
func matchesAnyExclude(absPath, root string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	slashAbs := filepath.ToSlash(absPath)
	base := filepath.Base(absPath)
	rel := ""
	if root != "" {
		if r, err := filepath.Rel(root, absPath); err == nil && !strings.HasPrefix(r, "..") {
			rel = filepath.ToSlash(r)
		}
	}
	for _, pat := range patterns {
		pat = filepath.ToSlash(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if matchGlob(pat, base) || matchGlob(pat, slashAbs) || (rel != "" && matchGlob(pat, rel)) {
			return true
		}
		// Directory prefix convenience (e.g. "third_party/**" or "vendor/")
		trimmed := strings.TrimSuffix(strings.TrimSuffix(pat, "/**"), "/")
		if trimmed != "" && (rel == trimmed || strings.HasPrefix(rel, trimmed+"/") || strings.Contains(slashAbs, "/"+trimmed+"/")) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, name string) bool {
	ok, err := filepath.Match(pattern, name)
	return err == nil && ok
}

// buildContext returns a go/build.Context for matching build tags and GOOS/GOARCH
// without invoking CGo or external compilers.
func buildContext(opts Options) build.Context {
	ctx := build.Default
	ctx.CgoEnabled = true // Allow CGo files to match build constraints; we parse their Go AST safely!
	if opts.GOOS != "" {
		ctx.GOOS = opts.GOOS
	} else if ctx.GOOS == "" {
		ctx.GOOS = runtime.GOOS
	}
	if opts.GOARCH != "" {
		ctx.GOARCH = opts.GOARCH
	} else if ctx.GOARCH == "" {
		ctx.GOARCH = runtime.GOARCH
	}
	if len(opts.BuildTags) > 0 {
		ctx.BuildTags = append([]string(nil), opts.BuildTags...)
	}
	return ctx
}
