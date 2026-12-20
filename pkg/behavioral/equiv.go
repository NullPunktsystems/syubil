// SPDX-License-Identifier: Apache-2.0

package behavioral

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/diff"
)

// EquivStatus reports the differential equivalence verdict for a changed function.
type EquivStatus string

const (
	EquivEquivalent EquivStatus = "EQUIVALENT"
	EquivDivergent  EquivStatus = "DIVERGENT"
	EquivSkipped    EquivStatus = "SKIPPED"
)

// FuncEquivResult records the differential equivalence result for one changed function.
type FuncEquivResult struct {
	Package     string      `json:"package"`
	Function    string      `json:"function"`
	Status      EquivStatus `json:"status"`
	CasesTested int         `json:"cases_tested"`
	Input       string      `json:"input,omitempty"`
	BaseOutput  string      `json:"base_output,omitempty"`
	HeadOutput  string      `json:"head_output,omitempty"`
	Reason      string      `json:"reason,omitempty"`
}

// DiffEquivReport aggregates differential equivalence results for `syubil diff --equiv`.
type DiffEquivReport struct {
	BaseRef    string            `json:"base_ref"`
	ElapsedMs  float64           `json:"elapsed_ms"`
	Equivalent int               `json:"equivalent"`
	Divergent  int               `json:"divergent"`
	Skipped    int               `json:"skipped"`
	Results    []FuncEquivResult `json:"results"`
}

// DiffEquivOptions configures `CheckDiffEquiv`.
type DiffEquivOptions struct {
	RepoDir string
	BaseRef string
	Timeout time.Duration
}

type equivCandidate struct {
	pkgRelDir string
	pkgName   string
	funcName  string
	params    []string
	results   []string
	bounds    BoundarySet
}

// CheckDiffEquiv compares changed pure exported functions between BaseRef and
// the current working tree using an ephemeral temp module (never mutating the
// user's working tree).
func CheckDiffEquiv(opts DiffEquivOptions) (*DiffEquivReport, error) {
	start := time.Now()
	if opts.BaseRef == "" {
		opts.BaseRef = "origin/main"
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}

	changed, repoRoot, err := diff.GitChangedLines(opts.RepoDir, opts.BaseRef)
	if err != nil {
		return nil, err
	}
	scope, err := diff.ComputeImpact(repoRoot, opts.BaseRef, changed)
	if err != nil {
		return nil, err
	}

	resolvedBase := resolveGitBaseRef(repoRoot, opts.BaseRef)
	rep := &DiffEquivReport{BaseRef: resolvedBase}
	if len(scope.ImpactedPkgDirs) == 0 {
		rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
		return rep, nil
	}

	modPath := readGoModPath(repoRoot)

	for _, pkgDir := range scope.ImpactedPkgDirs {
		relPkg, err := filepath.Rel(repoRoot, pkgDir)
		if err != nil {
			continue
		}
		relPkg = filepath.ToSlash(relPkg)
		touchedMap := make(map[string]bool)
		for fpath, fns := range scope.TouchedFuncs {
			if filepath.Dir(fpath) == pkgDir {
				for fn := range fns {
					touchedMap[fn] = true
				}
			}
		}
		if len(touchedMap) == 0 {
			continue
		}

		baseFiles, err := loadBasePackageFiles(repoRoot, resolvedBase, relPkg)
		if err != nil || len(baseFiles) == 0 {
			for fn := range touchedMap {
				rep.Results = append(rep.Results, FuncEquivResult{
					Package:  relPkg,
					Function: fn,
					Status:   EquivSkipped,
					Reason:   "package not present in base ref",
				})
				rep.Skipped++
			}
			continue
		}

		headFiles, err := loadHeadPackageFiles(pkgDir)
		if err != nil || len(headFiles) == 0 {
			continue
		}

		baseSigs := extractExportedPureFuncs(baseFiles)
		headSigs := extractExportedPureFuncs(headFiles)

		var candidates []equivCandidate
		touchedNames := make([]string, 0, len(touchedMap))
		for fn := range touchedMap {
			touchedNames = append(touchedNames, fn)
		}
		sort.Strings(touchedNames)

		for _, fnName := range touchedNames {
			hs, okH := headSigs[fnName]
			bs, okB := baseSigs[fnName]
			if !okH || !okB {
				rep.Results = append(rep.Results, FuncEquivResult{
					Package:  relPkg,
					Function: fnName,
					Status:   EquivSkipped,
					Reason:   "unexported, method, or added/removed function",
				})
				rep.Skipped++
				continue
			}
			if !equalStringSlice(hs.params, bs.params) || !equalStringSlice(hs.results, bs.results) {
				rep.Results = append(rep.Results, FuncEquivResult{
					Package:  relPkg,
					Function: fnName,
					Status:   EquivSkipped,
					Reason:   "function signature changed",
				})
				rep.Skipped++
				continue
			}
			if !isEquivSupportedSig(hs.params, hs.results) {
				rep.Results = append(rep.Results, FuncEquivResult{
					Package:  relPkg,
					Function: fnName,
					Status:   EquivSkipped,
					Reason:   "unsupported parameter/return types for differential synthesis",
				})
				rep.Skipped++
				continue
			}
			mergedBounds := mergeBounds(ExtractBoundaries(bs.decl), ExtractBoundaries(hs.decl))
			candidates = append(candidates, equivCandidate{
				pkgRelDir: relPkg,
				pkgName:   hs.pkgName,
				funcName:  fnName,
				params:    hs.params,
				results:   hs.results,
				bounds:    mergedBounds,
			})
		}

		if len(candidates) == 0 {
			continue
		}

		pkgResults, err := runEquivHarness(repoRoot, modPath, baseFiles, headFiles, candidates, opts.Timeout)
		if err != nil {
			for _, c := range candidates {
				rep.Results = append(rep.Results, FuncEquivResult{
					Package:  c.pkgRelDir,
					Function: c.funcName,
					Status:   EquivSkipped,
					Reason:   err.Error(),
				})
				rep.Skipped++
			}
			continue
		}
		for _, r := range pkgResults {
			rep.Results = append(rep.Results, r)
			switch r.Status {
			case EquivEquivalent:
				rep.Equivalent++
			case EquivDivergent:
				rep.Divergent++
			default:
				rep.Skipped++
			}
		}
	}

	rep.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return rep, nil
}

type pureFuncSig struct {
	pkgName string
	params  []string
	results []string
	decl    *ast.FuncDecl
}

func extractExportedPureFuncs(files map[string][]byte) map[string]pureFuncSig {
	out := make(map[string]pureFuncSig)
	fset := token.NewFileSet()
	for name, src := range files {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil || f.Name == nil {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv != nil || !ast.IsExported(fd.Name.Name) {
				continue
			}
			out[fd.Name.Name] = pureFuncSig{
				pkgName: f.Name.Name,
				params:  flattenFieldTypes(fset, fd.Type.Params),
				results: flattenFieldTypes(fset, fd.Type.Results),
				decl:    fd,
			}
		}
	}
	return out
}

func isEquivSupportedSig(params, results []string) bool {
	if len(params) == 0 || len(params) > 3 || len(results) == 0 || len(results) > 2 {
		return false
	}
	for _, p := range params {
		if !isSupportedPrimType(p) {
			return false
		}
	}
	if len(results) == 2 && results[1] != "error" {
		return false
	}
	return isSupportedPrimType(results[0]) || results[0] == "error"
}

func isSupportedPrimType(t string) bool {
	switch t {
	case "int", "int64", "int32", "uint", "uint64", "float64", "float32", "string", "bool", "[]byte", "[]int", "[]float64", "[]string":
		return true
	default:
		return false
	}
}

func runEquivHarness(repoRoot, modPath string, baseFiles, headFiles map[string][]byte, candidates []equivCandidate, timeout time.Duration) ([]FuncEquivResult, error) {
	tmpDir, err := os.MkdirTemp("", "syubil-equiv-*")
	if err != nil {
		return nil, fmt.Errorf("create temp workspace: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	var goMod strings.Builder
	goMod.WriteString("module syubilequiv\n\ngo 1.24\n")
	if modPath != "" {
		goMod.WriteString(fmt.Sprintf("\nrequire %s v0.0.0\nreplace %s => %s\n", modPath, modPath, repoRoot))
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte(goMod.String()), 0o644); err != nil {
		return nil, err
	}

	if err := writeRewrittenPkg(filepath.Join(tmpDir, "basepkg"), "basepkg", baseFiles); err != nil {
		return nil, err
	}
	if err := writeRewrittenPkg(filepath.Join(tmpDir, "headpkg"), "headpkg", headFiles); err != nil {
		return nil, err
	}

	testSrc := generateEquivTestSource(candidates)
	if err := os.WriteFile(filepath.Join(tmpDir, "equiv_test.go"), []byte(testSrc), 0o644); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-v", "-run", "^TestSyubilEquiv$", ".")
	cmd.Dir = tmpDir
	out, err := cmd.CombinedOutput()
	results := parseEquivMarkerOutput(string(out))
	if len(results) == 0 && err != nil {
		return nil, fmt.Errorf("harness build/run failed: %s", truncateOneLine(string(out), 200))
	}
	return results, nil
}

func writeRewrittenPkg(dir, newPkgName string, files map[string][]byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for name, src := range files {
		rewritten := rewritePackageClause(src, newPkgName)
		if err := os.WriteFile(filepath.Join(dir, name), rewritten, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func rewritePackageClause(src []byte, newPkgName string) []byte {
	lines := strings.Split(string(src), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "package ") {
			lines[i] = "package " + newPkgName
			break
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func generateEquivTestSource(candidates []equivCandidate) string {
	var b strings.Builder
	b.WriteString(`package syubilequiv

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"testing"

	"syubilequiv/basepkg"
	"syubilequiv/headpkg"
)

type equivOut struct {
	Package     string ` + "`json:\"package\"`" + `
	Function    string ` + "`json:\"function\"`" + `
	Status      string ` + "`json:\"status\"`" + `
	CasesTested int    ` + "`json:\"cases_tested\"`" + `
	Input       string ` + "`json:\"input,omitempty\"`" + `
	BaseOutput  string ` + "`json:\"base_output,omitempty\"`" + `
	HeadOutput  string ` + "`json:\"head_output,omitempty\"`" + `
}

func sameVal(a, b any) bool {
	if fa, ok := a.(float64); ok {
		if fb, ok := b.(float64); ok && math.IsNaN(fa) && math.IsNaN(fb) {
			return true
		}
	}
	if fa, ok := a.(float32); ok {
		if fb, ok := b.(float32); ok && math.IsNaN(float64(fa)) && math.IsNaN(float64(fb)) {
			return true
		}
	}
	return reflect.DeepEqual(a, b)
}

func safeCall(fn func() (any, bool)) (val any, hasErr bool, panicked string) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprintf("PANIC(%v)", r)
		}
	}()
	val, hasErr = fn()
	return val, hasErr, ""
}

func TestSyubilEquiv(t *testing.T) {
	var results []equivOut
`)

	for idx, c := range candidates {
		inputs := buildParamCombos(c.params, c.bounds, 24)
		b.WriteString(fmt.Sprintf("\t// Candidate %d: %s\n\t{\n", idx, c.funcName))
		b.WriteString(fmt.Sprintf("\t\tres := equivOut{Package: %q, Function: %q, Status: %q}\n", c.pkgRelDir, c.funcName, string(EquivEquivalent)))
		for _, args := range inputs {
			argStr := strings.Join(args, ", ")
			b.WriteString("\t\tif res.Status == \"EQUIVALENT\" {\n")
			b.WriteString("\t\t\tres.CasesTested++\n")
			if len(c.results) == 2 {
				b.WriteString(fmt.Sprintf("\t\t\tbv, be, bp := safeCall(func() (any, bool) { v, err := basepkg.%s(%s); return v, err != nil })\n", c.funcName, argStr))
				b.WriteString(fmt.Sprintf("\t\t\thv, he, hp := safeCall(func() (any, bool) { v, err := headpkg.%s(%s); return v, err != nil })\n", c.funcName, argStr))
			} else if c.results[0] == "error" {
				b.WriteString(fmt.Sprintf("\t\t\tbv, be, bp := safeCall(func() (any, bool) { err := basepkg.%s(%s); return nil, err != nil })\n", c.funcName, argStr))
				b.WriteString(fmt.Sprintf("\t\t\thv, he, hp := safeCall(func() (any, bool) { err := headpkg.%s(%s); return nil, err != nil })\n", c.funcName, argStr))
			} else {
				b.WriteString(fmt.Sprintf("\t\t\tbv, be, bp := safeCall(func() (any, bool) { return basepkg.%s(%s), false })\n", c.funcName, argStr))
				b.WriteString(fmt.Sprintf("\t\t\thv, he, hp := safeCall(func() (any, bool) { return headpkg.%s(%s), false })\n", c.funcName, argStr))
			}
			b.WriteString(fmt.Sprintf(`			if bp != hp || be != he || !sameVal(bv, hv) {
				res.Status = "DIVERGENT"
				res.Input = %q
				res.BaseOutput = fmt.Sprintf("val=%%v err=%%v panic=%%s", bv, be, bp)
				res.HeadOutput = fmt.Sprintf("val=%%v err=%%v panic=%%s", hv, he, hp)
			}
		}
`, argStr))
		}
		b.WriteString("\t\tresults = append(results, res)\n\t}\n")
	}

	b.WriteString(`	raw, _ := json.Marshal(results)
	fmt.Printf("SYUBIL_EQUIV_JSON:%s\n", string(raw))
}
`)
	return b.String()
}

func buildParamCombos(params []string, bounds BoundarySet, maxCases int) [][]string {
	perParam := make([][]string, len(params))
	for i, p := range params {
		perParam[i] = literalsForType(p, bounds)
	}
	var combos [][]string
	var dfs func(idx int, cur []string)
	dfs = func(idx int, cur []string) {
		if len(combos) >= maxCases {
			return
		}
		if idx == len(perParam) {
			cp := make([]string, len(cur))
			copy(cp, cur)
			combos = append(combos, cp)
			return
		}
		for _, lit := range perParam[idx] {
			dfs(idx+1, append(cur, lit))
			if len(combos) >= maxCases {
				return
			}
		}
	}
	dfs(0, nil)
	return combos
}

func literalsForType(typ string, b BoundarySet) []string {
	switch typ {
	case "int", "int64", "int32":
		var out []string
		for _, v := range b.Ints {
			out = append(out, fmt.Sprintf("%s(%d)", typ, v))
			if len(out) >= 6 {
				break
			}
		}
		return out
	case "uint", "uint64":
		return []string{typ + "(0)", typ + "(1)", typ + "(2)", typ + "(100)"}
	case "float64":
		out := []string{"0.0", "-0.0", "1.0", "-1.0", "math.NaN()", "math.Inf(1)", "math.Inf(-1)"}
		for _, v := range b.Floats {
			if v != 0 && v != 1 && v != -1 {
				out = append(out, fmt.Sprintf("%g", v))
			}
			if len(out) >= 8 {
				break
			}
		}
		return out
	case "float32":
		return []string{"float32(0)", "float32(-1)", "float32(1)", "float32(math.NaN())", "float32(math.Inf(1))"}
	case "string":
		var out []string
		for _, s := range b.Strings {
			out = append(out, fmt.Sprintf("%q", s))
			if len(out) >= 6 {
				break
			}
		}
		return out
	case "bool":
		return []string{"false", "true"}
	case "[]byte":
		return []string{"nil", "[]byte{}", `[]byte("hello")`, `[]byte{0xff, 0x00}`}
	case "[]int":
		return []string{"nil", "[]int{}", "[]int{0}", "[]int{-1, 0, 1}"}
	case "[]float64":
		return []string{"nil", "[]float64{}", "[]float64{0, 1, -1}", "[]float64{math.NaN()}"}
	case "[]string":
		return []string{"nil", "[]string{}", `[]string{""}`, `[]string{"a", "b"}`}
	default:
		return nil
	}
}

func parseEquivMarkerOutput(out string) []FuncEquivResult {
	for _, line := range strings.Split(out, "\n") {
		idx := strings.Index(line, "SYUBIL_EQUIV_JSON:")
		if idx < 0 {
			continue
		}
		payload := strings.TrimSpace(line[idx+len("SYUBIL_EQUIV_JSON:"):])
		var res []FuncEquivResult
		if err := json.Unmarshal([]byte(payload), &res); err == nil {
			return res
		}
	}
	return nil
}

func loadBasePackageFiles(repoRoot, baseRef, relPkg string) (map[string][]byte, error) {
	treePath := relPkg
	if treePath == "." {
		treePath = ""
	}
	args := []string{"ls-tree", "--name-only", baseRef}
	if treePath != "" {
		args = append(args, treePath+"/")
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			continue
		}
		// Only direct files in this package directory.
		if treePath == "" && strings.Contains(p, "/") {
			continue
		}
		if treePath != "" && strings.Contains(strings.TrimPrefix(p, treePath+"/"), "/") {
			continue
		}
		showCmd := exec.Command("git", "show", baseRef+":"+p)
		showCmd.Dir = repoRoot
		data, err := showCmd.Output()
		if err != nil {
			continue
		}
		files[filepath.Base(p)] = data
	}
	return files, nil
}

func loadHeadPackageFiles(pkgDir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(pkgDir, e.Name()))
		if err != nil {
			continue
		}
		files[e.Name()] = data
	}
	return files, nil
}

func resolveGitBaseRef(repoRoot, baseRef string) string {
	for _, cand := range []string{baseRef, "main", "HEAD~1"} {
		if cand == "" {
			continue
		}
		cmd := exec.Command("git", "rev-parse", "--verify", "--quiet", cand)
		cmd.Dir = repoRoot
		if err := cmd.Run(); err == nil {
			return cand
		}
	}
	return baseRef
}

func readGoModPath(repoRoot string) string {
	data, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		return ""
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if strings.HasPrefix(s, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(s, "module "))
		}
	}
	return ""
}

func equalStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mergeBounds(a, b BoundarySet) BoundarySet {
	intMap := make(map[int64]bool)
	for _, v := range a.Ints {
		intMap[v] = true
	}
	for _, v := range b.Ints {
		intMap[v] = true
	}
	floatMap := make(map[float64]bool)
	for _, v := range a.Floats {
		floatMap[v] = true
	}
	for _, v := range b.Floats {
		floatMap[v] = true
	}
	strMap := make(map[string]bool)
	for _, v := range a.Strings {
		strMap[v] = true
	}
	for _, v := range b.Strings {
		strMap[v] = true
	}
	out := BoundarySet{}
	for v := range intMap {
		out.Ints = append(out.Ints, v)
	}
	sort.Slice(out.Ints, func(i, j int) bool { return out.Ints[i] < out.Ints[j] })
	for v := range floatMap {
		out.Floats = append(out.Floats, v)
	}
	sort.Float64s(out.Floats)
	for v := range strMap {
		out.Strings = append(out.Strings, v)
	}
	sort.Strings(out.Strings)
	return out
}

func truncateOneLine(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
