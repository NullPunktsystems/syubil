// Package mutation implements a pure-Go AST mutation testing engine for Syubil.
//
// It generates targeted single-site source mutants across Go packages:
//   - Relational boundaries: < <-> <=, > <-> >=
//   - Equality flips:        == <-> !=
//   - Arithmetic flips:      + <-> -
//   - Boolean logic flips:   && <-> ||
//   - Early-return guards:   if cond { return ... } -> if false { return ... }
//
// Each mutant is evaluated in an isolated temporary directory overlay (never
// modifying the user's working tree) using Syubil's static contract prover
// and/or `go test`, computing the exact Mutation Kill Score % and listing any
// surviving mutants.
package mutation

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/prover"
)

// Kind identifies the category of an AST mutation.
type Kind string

const (
	KindRelational  Kind = "relational"
	KindEquality    Kind = "equality"
	KindArithmetic  Kind = "arithmetic"
	KindLogical     Kind = "logical"
	KindEarlyReturn Kind = "early_return"
)

// Status describes the evaluation outcome of a single mutant.
type Status string

const (
	StatusKilledStatic Status = "killed_static"
	StatusKilledTest   Status = "killed_test"
	StatusSurvived     Status = "survived"
	StatusTimeout      Status = "timeout"
	StatusCompileErr   Status = "compile_error"
)

// Mutant describes one concrete single-site AST mutation.
type Mutant struct {
	ID          int    `json:"id"`
	File        string `json:"file"`
	RelFile     string `json:"rel_file"`
	Line        int    `json:"line"`
	Col         int    `json:"col"`
	Function    string `json:"function"`
	Kind        Kind   `json:"kind"`
	Original    string `json:"original"`
	Replacement string `json:"replacement"`
	StartOffset int    `json:"-"`
	EndOffset   int    `json:"-"`
}

// MutantResult pairs a Mutant with its evaluation outcome.
type MutantResult struct {
	Mutant     Mutant        `json:"mutant"`
	Status     Status        `json:"status"`
	KilledBy   string        `json:"killed_by,omitempty"`
	DurationMs float64       `json:"duration_ms"`
	Duration   time.Duration `json:"-"`
}

// Report aggregates mutation testing outcomes across a package or directory.
type Report struct {
	Dir           string         `json:"dir"`
	Total         int            `json:"total"`
	Killed        int            `json:"killed"`
	KilledStatic  int            `json:"killed_static"`
	KilledTest    int            `json:"killed_test"`
	Survived      int            `json:"survived"`
	CompileErrors int            `json:"compile_errors"`
	Timeouts      int            `json:"timeouts"`
	KillScorePct  float64        `json:"kill_score_pct"`
	DurationMs    float64        `json:"duration_ms"`
	Results       []MutantResult `json:"results"`
}

// Survivors returns all mutants that survived evaluation.
func (r *Report) Survivors() []MutantResult {
	var out []MutantResult
	for _, res := range r.Results {
		if res.Status == StatusSurvived {
			out = append(out, res)
		}
	}
	return out
}

// Options configures mutation generation and parallel evaluation.
type Options struct {
	Workers    int           // parallel workers (0 = auto)
	MaxMutants int           // cap total mutants (0 = unlimited)
	Timeout    time.Duration // per-mutant go test timeout (default 15s)
	StaticOnly bool          // evaluate using Syubil contract prover only (no go test)
	SkipTests  bool          // alias for StaticOnly
}

// DiscoverMutants parses a single Go source buffer and enumerates all
// candidate single-site AST mutations in deterministic source order.
func DiscoverMutants(filename, relFile string, src []byte) ([]Mutant, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("mutation: parse %s: %w", filename, err)
	}
	tf := fset.File(file.Pos())
	if tf == nil {
		return nil, nil
	}

	var out []Mutant
	for _, decl := range file.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		fnName := fd.Name.Name
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BinaryExpr:
				kind, repl, ok := mutateBinaryOp(node.Op)
				if !ok {
					return true
				}
				// Skip string concatenation `+` when either side is a string literal.
				if node.Op == token.ADD && (isStringLit(node.X) || isStringLit(node.Y)) {
					return true
				}
				opStart := tf.Offset(node.OpPos)
				opStr := node.Op.String()
				opEnd := opStart + len(opStr)
				if opStart < 0 || opEnd > len(src) || string(src[opStart:opEnd]) != opStr {
					return true
				}
				pos := fset.Position(node.OpPos)
				out = append(out, Mutant{
					File:        filename,
					RelFile:     relFile,
					Line:        pos.Line,
					Col:         pos.Column,
					Function:    fnName,
					Kind:        kind,
					Original:    opStr,
					Replacement: repl,
					StartOffset: opStart,
					EndOffset:   opEnd,
				})

			case *ast.IfStmt:
				// Mutate early-return guards: `if cond { return ... }` -> `if false { return ... }`
				if node.Else == nil && node.Init == nil && isSingleReturnBlock(node.Body) && node.Cond != nil {
					cStart := tf.Offset(node.Cond.Pos())
					cEnd := tf.Offset(node.Cond.End())
					if cStart < 0 || cEnd > len(src) || cStart >= cEnd {
						return true
					}
					orig := strings.TrimSpace(string(src[cStart:cEnd]))
					if orig == "false" || orig == "" {
						return true
					}
					pos := fset.Position(node.Cond.Pos())
					out = append(out, Mutant{
						File:        filename,
						RelFile:     relFile,
						Line:        pos.Line,
						Col:         pos.Column,
						Function:    fnName,
						Kind:        KindEarlyReturn,
						Original:    orig,
						Replacement: "false",
						StartOffset: cStart,
						EndOffset:   cEnd,
					})
				}
			}
			return true
		})
	}
	return out, nil
}

// ApplyMutant produces a new byte slice with mutant m applied to src.
func ApplyMutant(src []byte, m Mutant) []byte {
	out := make([]byte, 0, len(src)-(m.EndOffset-m.StartOffset)+len(m.Replacement))
	out = append(out, src[:m.StartOffset]...)
	out = append(out, m.Replacement...)
	out = append(out, src[m.EndOffset:]...)
	return out
}

// RunDir discovers all mutants in non-test Go files under dir and evaluates
// them in parallel against Syubil's static contract prover and `go test`.
func RunDir(ctx context.Context, dir string, opts Options) (*Report, error) {
	start := time.Now()
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("mutation: abs %s: %w", dir, err)
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
	}
	staticOnly := opts.StaticOnly || opts.SkipTests

	// Locate module root (for copying go.mod into isolated temp overlay when running go test).
	modRoot := findGoModRoot(absDir)

	var goFiles []string
	err = filepath.WalkDir(absDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" || name == "testdata" || (strings.HasPrefix(name, ".") && p != absDir) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			goFiles = append(goFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("mutation: walk %s: %w", absDir, err)
	}
	sort.Strings(goFiles)

	fileBytes := make(map[string][]byte, len(goFiles))
	var mutants []Mutant
	for _, fp := range goFiles {
		src, err := os.ReadFile(fp)
		if err != nil {
			return nil, fmt.Errorf("mutation: read %s: %w", fp, err)
		}
		fileBytes[fp] = src
		rel, err := filepath.Rel(absDir, fp)
		if err != nil {
			rel = filepath.Base(fp)
		}
		ms, err := DiscoverMutants(fp, filepath.ToSlash(rel), src)
		if err != nil {
			continue
		}
		mutants = append(mutants, ms...)
	}

	if opts.MaxMutants > 0 && len(mutants) > opts.MaxMutants {
		mutants = mutants[:opts.MaxMutants]
	}
	for i := range mutants {
		mutants[i].ID = i + 1
	}

	// Capture baseline static contract findings so we only count NEW static failures as kills.
	baselineStatic := make(map[string]int)
	for fp, src := range fileBytes {
		if rep, err := prover.VerifySource(fp, string(src)); err == nil && rep != nil {
			baselineStatic[fp] = rep.FailedContracts
		}
	}

	results := make([]MutantResult, len(mutants))
	jobs := make(chan int, len(mutants))
	for i := range mutants {
		jobs <- i
	}
	close(jobs)

	nWorkers := workers
	if nWorkers > len(mutants) && len(mutants) > 0 {
		nWorkers = len(mutants)
	}
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				m := mutants[idx]
				results[idx] = evalMutant(ctx, m, fileBytes[m.File], baselineStatic[m.File], modRoot, staticOnly, opts.Timeout)
			}
		}()
	}
	wg.Wait()

	rep := &Report{
		Dir:        absDir,
		Total:      len(results),
		DurationMs: float64(time.Since(start).Microseconds()) / 1000.0,
		Results:    results,
	}
	effective := 0
	for _, r := range results {
		switch r.Status {
		case StatusKilledStatic:
			rep.Killed++
			rep.KilledStatic++
			effective++
		case StatusKilledTest:
			rep.Killed++
			rep.KilledTest++
			effective++
		case StatusSurvived:
			rep.Survived++
			effective++
		case StatusTimeout:
			rep.Timeouts++
			rep.Killed++
			effective++
		case StatusCompileErr:
			rep.CompileErrors++
		}
	}
	if effective > 0 {
		rep.KillScorePct = (float64(rep.Killed) / float64(effective)) * 100.0
	} else {
		rep.KillScorePct = 100.0
	}
	return rep, nil
}

func evalMutant(ctx context.Context, m Mutant, origSrc []byte, baseStaticFails int, modRoot string, staticOnly bool, timeout time.Duration) MutantResult {
	start := time.Now()
	mutated := ApplyMutant(origSrc, m)

	// Stage 1: Instant static contract kill check (< 1 ms).
	if rep, err := prover.VerifySource(m.File, string(mutated)); err == nil && rep != nil {
		if rep.FailedContracts > baseStaticFails {
			killedBy := "syubil prover"
			if findings := rep.Findings(); len(findings) > 0 {
				killedBy = fmt.Sprintf("syubil [%s]: %s", findings[0].Kind, findings[0].Message)
			}
			d := time.Since(start)
			return MutantResult{
				Mutant:     m,
				Status:     StatusKilledStatic,
				KilledBy:   killedBy,
				Duration:   d,
				DurationMs: float64(d.Microseconds()) / 1000.0,
			}
		}
	}

	if staticOnly {
		d := time.Since(start)
		return MutantResult{
			Mutant:     m,
			Status:     StatusSurvived,
			Duration:   d,
			DurationMs: float64(d.Microseconds()) / 1000.0,
		}
	}

	// Stage 2: Isolated temp overlay + `go test` on the mutant's package.
	status, killedBy := runGoTestOverlay(ctx, m, mutated, modRoot, timeout)
	d := time.Since(start)
	return MutantResult{
		Mutant:     m,
		Status:     status,
		KilledBy:   killedBy,
		Duration:   d,
		DurationMs: float64(d.Microseconds()) / 1000.0,
	}
}

func runGoTestOverlay(ctx context.Context, m Mutant, mutated []byte, modRoot string, timeout time.Duration) (Status, string) {
	tmpDir, err := os.MkdirTemp("", "syubil-mut-*")
	if err != nil {
		return StatusCompileErr, err.Error()
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	pkgDir := filepath.Dir(m.File)
	workDir := tmpDir
	pkgRel := "."

	if modRoot != "" {
		// Copy go.mod/go.sum and the target package's files into tmpDir, using
		// go test -overlay for zero-copy isolation of the rest of the module!
		overlayFile := filepath.Join(tmpDir, "mutated.go")
		if err := os.WriteFile(overlayFile, mutated, 0o600); err != nil {
			return StatusCompileErr, err.Error()
		}
		overlayJSON := filepath.Join(tmpDir, "overlay.json")
		jsonBody := fmt.Sprintf("{\"Replace\":{%q:%q}}\n", m.File, overlayFile)
		if err := os.WriteFile(overlayJSON, []byte(jsonBody), 0o600); err != nil {
			return StatusCompileErr, err.Error()
		}
		workDir = modRoot
		if rel, err := filepath.Rel(modRoot, pkgDir); err == nil && rel != "." && rel != "" {
			pkgRel = "./" + filepath.ToSlash(rel)
		}

		tctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		cmd := exec.CommandContext(tctx, "go", "test", "-count=1", "-overlay="+overlayJSON, pkgRel)
		cmd.Dir = workDir
		out, runErr := cmd.CombinedOutput()
		if tctx.Err() == context.DeadlineExceeded {
			return StatusTimeout, "go test timeout"
		}
		if runErr == nil {
			return StatusSurvived, ""
		}
		outStr := string(out)
		if strings.Contains(outStr, "[build failed]") || strings.Contains(outStr, "[setup failed]") {
			return StatusCompileErr, "build failed"
		}
		return StatusKilledTest, extractFirstFailLine(outStr)
	}

	// Standalone package without go.mod: copy package dir to tmpDir.
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return StatusCompileErr, err.Error()
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		srcPath := filepath.Join(pkgDir, e.Name())
		dstPath := filepath.Join(tmpDir, e.Name())
		var data []byte
		if srcPath == m.File {
			data = mutated
		} else {
			data, err = os.ReadFile(srcPath)
			if err != nil {
				continue
			}
		}
		_ = os.WriteFile(dstPath, data, 0o600)
	}
	_ = os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module syubilmut\n\ngo 1.24\n"), 0o600)

	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, "go", "test", "-count=1", ".")
	cmd.Dir = tmpDir
	out, runErr := cmd.CombinedOutput()
	if tctx.Err() == context.DeadlineExceeded {
		return StatusTimeout, "go test timeout"
	}
	if runErr == nil {
		return StatusSurvived, ""
	}
	outStr := string(out)
	if strings.Contains(outStr, "[build failed]") {
		return StatusCompileErr, "build failed"
	}
	return StatusKilledTest, extractFirstFailLine(outStr)
}

func mutateBinaryOp(op token.Token) (Kind, string, bool) {
	switch op {
	case token.LSS:
		return KindRelational, "<=", true
	case token.LEQ:
		return KindRelational, "<", true
	case token.GTR:
		return KindRelational, ">=", true
	case token.GEQ:
		return KindRelational, ">", true
	case token.EQL:
		return KindEquality, "!=", true
	case token.NEQ:
		return KindEquality, "==", true
	case token.ADD:
		return KindArithmetic, "-", true
	case token.SUB:
		return KindArithmetic, "+", true
	case token.LAND:
		return KindLogical, "||", true
	case token.LOR:
		return KindLogical, "&&", true
	default:
		return "", "", false
	}
}

func isStringLit(e ast.Expr) bool {
	bl, ok := e.(*ast.BasicLit)
	return ok && bl.Kind == token.STRING
}

func isSingleReturnBlock(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) != 1 {
		return false
	}
	_, ok := b.List[0].(*ast.ReturnStmt)
	return ok
}

func findGoModRoot(dir string) string {
	cur := dir
	for {
		if _, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func extractFirstFailLine(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "--- FAIL:") || strings.HasPrefix(trim, "FAIL") {
			return trim
		}
	}
	return "go test failed"
}
