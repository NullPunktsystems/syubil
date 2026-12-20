// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bufio"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// defaultSkipDirs are directories skipped automatically during directory walks.
var defaultSkipDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"node_modules": true,
	".hg":          true,
	".svn":         true,
}

func normalizeRelPath(p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSuffix(p, "/")
	if p == "." {
		return ""
	}
	return p
}

func normalizePattern(p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	p = strings.TrimPrefix(p, "/")
	p = strings.TrimSuffix(p, "/")
	return p
}

// matchFileGlob matches a normalized relative file path against a glob pattern.
// Patterns without '/' match either the full relative path or the file basename,
// so patterns like "*_test.go", "*.md", or "go.mod" work at any nesting depth.
func matchFileGlob(pattern, relPath string) bool {
	pat := normalizePattern(pattern)
	target := normalizeRelPath(relPath)
	if pat == "" || target == "" {
		return false
	}
	if matchGlob(pat, target) {
		return true
	}
	if !strings.Contains(pat, "/") {
		return matchSegment(pat, path.Base(target))
	}
	return false
}

func matchAnyFileGlob(patterns []string, relPath string) bool {
	for _, pat := range patterns {
		if matchFileGlob(pat, relPath) {
			return true
		}
	}
	return false
}

// matchImportGlob matches a Go import path (and optionally its module-relative
// path if internal to the current module) against a glob pattern.
func matchImportGlob(pattern, importPath, relImportPath string) bool {
	pat := normalizePattern(pattern)
	if pat == "" || importPath == "" {
		return false
	}
	if matchGlob(pat, importPath) {
		return true
	}
	if relImportPath != "" && matchGlob(pat, relImportPath) {
		return true
	}
	return false
}

func matchAnyImportGlob(patterns []string, importPath, relImportPath string) bool {
	for _, pat := range patterns {
		if matchImportGlob(pat, importPath, relImportPath) {
			return true
		}
	}
	return false
}

// matchGlob matches a slash-separated path against a glob pattern supporting:
//   - "**" matching zero or more path segments
//   - "*" matching zero or more non-slash characters within a segment
//   - "?" matching a single non-slash character within a segment
func matchGlob(pattern, value string) bool {
	if pattern == "**" {
		return true
	}
	patSegs := strings.Split(pattern, "/")
	valSegs := strings.Split(value, "/")
	return matchSegments(patSegs, valSegs)
}

func matchSegments(pat, val []string) bool {
	// Iterative DP table: dp[i][j] = pat[i:] matches val[j:].
	m, n := len(pat), len(val)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[m][n] = true
	for i := m - 1; i >= 0; i-- {
		if pat[i] == "**" {
			dp[i][n] = dp[i+1][n]
		}
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if pat[i] == "**" {
				// "**" matches zero segments (dp[i+1][j]) or consumes one segment (dp[i][j+1]).
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
			} else if matchSegment(pat[i], val[j]) {
				dp[i][j] = dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

// matchSegment matches a single path segment (no '/') against a pattern with '*' and '?'.
// Runs in O(len(pat) * len(val)) worst-case time with no exponential backtracking.
func matchSegment(pat, val string) bool {
	pi, vi := 0, 0
	starIdx, matchIdx := -1, 0
	for vi < len(val) {
		if pi < len(pat) && (pat[pi] == '?' || pat[pi] == val[vi]) {
			pi++
			vi++
		} else if pi < len(pat) && pat[pi] == '*' {
			starIdx = pi
			matchIdx = vi
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			vi = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// readModulePath extracts the module path from dir/go.mod if present.
func readModulePath(dir string) string {
	f, err := os.Open(filepath.Join(dir, "go.mod"))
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
			return strings.Trim(mod, `"'`)
		}
	}
	return ""
}

// walkRepoFiles returns all regular files under dir (relative slash paths, sorted),
// skipping default VCS/vendor directories.
func walkRepoFiles(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != dir && defaultSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		norm := normalizeRelPath(rel)
		if norm != "" {
			files = append(files, norm)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}
