// Package covcheck implements Syubil's Unified Formal-Proof + Coverage
// Assurance Engine (`syubil cov`), combining Go coverprofiles with Syubil
// formal proof results to compute Proof-Backed Assurance %, highlight
// critical unproved+uncovered gaps, and render zero-dep SVG assurance badges.
package covcheck

import (
	"bufio"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/prover"
)

// Block represents a single statement block from a Go coverprofile.
type Block struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	StartCol  int    `json:"start_col"`
	EndLine   int    `json:"end_line"`
	EndCol    int    `json:"end_col"`
	NumStmt   int    `json:"num_stmt"`
	Count     int    `json:"count"`
}

// Profile holds all parsed blocks from a Go coverprofile.
type Profile struct {
	Mode   string  `json:"mode"`
	Blocks []Block `json:"blocks"`
}

// FuncSpan describes a Go function's line range and verification status.
type FuncSpan struct {
	File      string `json:"file"`
	Package   string `json:"package"`
	Name      string `json:"name"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Proved    bool   `json:"proved"`
	Failed    bool   `json:"failed"`
}

// CriticalGap identifies a function or file block that is both uncovered by
// tests and NOT formally proved by Syubil.
type CriticalGap struct {
	Package        string `json:"package"`
	File           string `json:"file"`
	FuncName       string `json:"func"`
	StartLine      int    `json:"start_line"`
	EndLine        int    `json:"end_line"`
	UncoveredStmts int    `json:"uncovered_stmts"`
	TotalStmts     int    `json:"total_stmts"`
	ContractFailed bool   `json:"contract_failed,omitempty"`
}

// PackageAssurance summarizes coverage and formal assurance for one package.
type PackageAssurance struct {
	Package         string  `json:"package"`
	TotalStmts      int     `json:"total_stmts"`
	CoveredStmts    int     `json:"covered_stmts"`
	ProvedStmts     int     `json:"proved_stmts"`
	AssuredStmts    int     `json:"assured_stmts"`
	LineCoveragePct float64 `json:"line_coverage_pct"`
	FormalProofPct  float64 `json:"formal_proof_pct"`
	AssurancePct    float64 `json:"assurance_pct"`
}

// Report is the unified Proof-Backed Assurance report across all packages.
type Report struct {
	Mode            string             `json:"mode"`
	TotalStmts      int                `json:"total_stmts"`
	CoveredStmts    int                `json:"covered_stmts"`
	ProvedStmts     int                `json:"proved_stmts"`
	AssuredStmts    int                `json:"assured_stmts"`
	LineCoveragePct float64            `json:"line_coverage_pct"`
	FormalProofPct  float64            `json:"formal_proof_pct"`
	AssurancePct    float64            `json:"assurance_pct"`
	Packages        []PackageAssurance `json:"packages"`
	CriticalGaps    []CriticalGap      `json:"critical_gaps,omitempty"`
}

// ParseCoverProfileString parses a Go coverprofile from string.
func ParseCoverProfileString(data string) (*Profile, error) {
	return ParseCoverProfile(strings.NewReader(data))
}

// ParseCoverProfile parses a standard Go coverprofile (`coverage.out`).
func ParseCoverProfile(r io.Reader) (*Profile, error) {
	prof := &Profile{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "mode:") {
			prof.Mode = strings.TrimSpace(strings.TrimPrefix(line, "mode:"))
			continue
		}
		blk, err := parseCoverLine(line)
		if err != nil {
			return nil, fmt.Errorf("coverprofile line %d: %w", lineNo, err)
		}
		prof.Blocks = append(prof.Blocks, blk)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return prof, nil
}

func parseCoverLine(line string) (Block, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 {
		return Block{}, fmt.Errorf("expected 3 fields, got %d", len(fields))
	}
	numStmt, err := strconv.Atoi(fields[1])
	if err != nil {
		return Block{}, fmt.Errorf("invalid numStmt %q: %w", fields[1], err)
	}
	count, err := strconv.Atoi(fields[2])
	if err != nil {
		return Block{}, fmt.Errorf("invalid count %q: %w", fields[2], err)
	}

	loc := fields[0]
	colon := strings.LastIndexByte(loc, ':')
	if colon < 0 {
		return Block{}, fmt.Errorf("missing ':' in %q", loc)
	}
	file := loc[:colon]
	span := loc[colon+1:]
	comma := strings.IndexByte(span, ',')
	if comma < 0 {
		return Block{}, fmt.Errorf("missing ',' in span %q", span)
	}
	sLine, sCol, err := parseLineCol(span[:comma])
	if err != nil {
		return Block{}, err
	}
	eLine, eCol, err := parseLineCol(span[comma+1:])
	if err != nil {
		return Block{}, err
	}
	return Block{
		File:      filepath.ToSlash(file),
		StartLine: sLine,
		StartCol:  sCol,
		EndLine:   eLine,
		EndCol:    eCol,
		NumStmt:   numStmt,
		Count:     count,
	}, nil
}

func parseLineCol(s string) (int, int, error) {
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return 0, 0, fmt.Errorf("invalid line.col %q", s)
	}
	line, err := strconv.Atoi(s[:dot])
	if err != nil {
		return 0, 0, err
	}
	col, err := strconv.Atoi(s[dot+1:])
	if err != nil {
		return 0, 0, err
	}
	return line, col, nil
}

// ExtractFuncSpans parses a Go source string and annotates its functions with
// proof results from proverRep (if non-nil).
func ExtractFuncSpans(fileKey, pkgName, src string, proverRep *prover.Report) ([]FuncSpan, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, fileKey, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	provedByFunc := map[string]bool{}
	failedByFunc := map[string]bool{}
	if proverRep != nil {
		for _, pkg := range proverRep.Packages {
			for _, fn := range pkg.Functions {
				if fn.Proved {
					provedByFunc[fn.FuncName] = true
				} else {
					failedByFunc[fn.FuncName] = true
				}
			}
		}
	}
	normFile := filepath.ToSlash(fileKey)
	var spans []FuncSpan
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		sp := fset.Position(fn.Pos())
		ep := fset.Position(fn.End())
		spans = append(spans, FuncSpan{
			File:      normFile,
			Package:   pkgName,
			Name:      fn.Name.Name,
			StartLine: sp.Line,
			EndLine:   ep.Line,
			Proved:    provedByFunc[fn.Name.Name],
			Failed:    failedByFunc[fn.Name.Name],
		})
	}
	return spans, nil
}

// Compute combines a parsed Go coverprofile, optional prover.Report, and
// optional FuncSpans to produce the unified Proof-Backed Assurance report.
func Compute(prof *Profile, proverRep *prover.Report, spans []FuncSpan) *Report {
	rep := &Report{}
	if prof == nil {
		return rep
	}
	rep.Mode = prof.Mode

	// Build a lookup from suffix-normalized file paths to spans.
	spansByFile := make(map[string][]FuncSpan)
	for _, sp := range spans {
		nf := filepath.ToSlash(sp.File)
		spansByFile[nf] = append(spansByFile[nf], sp)
	}

	// Also build fallback proved line index from proverRep when spans are not supplied.
	provedByFileBase := make(map[string][]prover.FuncResult)
	if proverRep != nil {
		for _, pkg := range proverRep.Packages {
			for _, fn := range pkg.Functions {
				base := filepath.Base(filepath.ToSlash(fn.File))
				provedByFileBase[base] = append(provedByFileBase[base], fn)
			}
		}
	}

	pkgMap := make(map[string]*PackageAssurance)
	gapMap := make(map[string]*CriticalGap)

	for _, blk := range prof.Blocks {
		if blk.NumStmt <= 0 {
			continue
		}
		pkgKey := path.Dir(blk.File)
		if pkgKey == "." || pkgKey == "" {
			pkgKey = "main"
		}
		pa := pkgMap[pkgKey]
		if pa == nil {
			pa = &PackageAssurance{Package: pkgKey}
			pkgMap[pkgKey] = pa
		}

		sp, foundSpan := matchSpan(blk, spansByFile)
		isProved := false
		isFailed := false
		funcName := "<anonymous>"
		startLine := blk.StartLine
		endLine := blk.EndLine

		if foundSpan {
			isProved = sp.Proved
			isFailed = sp.Failed
			funcName = sp.Name
			startLine = sp.StartLine
			endLine = sp.EndLine
		} else if fns, ok := provedByFileBase[path.Base(blk.File)]; ok {
			// Fallback: match nearest preceding function declaration line.
			bestLine := -1
			for _, fn := range fns {
				if fn.Line <= blk.StartLine && fn.Line > bestLine {
					bestLine = fn.Line
					isProved = fn.Proved
					isFailed = !fn.Proved
					funcName = fn.FuncName
					startLine = fn.Line
				}
			}
		}

		covered := blk.Count > 0
		assured := covered || isProved

		pa.TotalStmts += blk.NumStmt
		rep.TotalStmts += blk.NumStmt
		if covered {
			pa.CoveredStmts += blk.NumStmt
			rep.CoveredStmts += blk.NumStmt
		}
		if isProved {
			pa.ProvedStmts += blk.NumStmt
			rep.ProvedStmts += blk.NumStmt
		}
		if assured {
			pa.AssuredStmts += blk.NumStmt
			rep.AssuredStmts += blk.NumStmt
		} else {
			gapKey := fmt.Sprintf("%s|%s|%d", blk.File, funcName, startLine)
			g := gapMap[gapKey]
			if g == nil {
				g = &CriticalGap{
					Package:        pkgKey,
					File:           blk.File,
					FuncName:       funcName,
					StartLine:      startLine,
					EndLine:        endLine,
					ContractFailed: isFailed,
				}
				gapMap[gapKey] = g
			}
			g.UncoveredStmts += blk.NumStmt
			if blk.EndLine > g.EndLine {
				g.EndLine = blk.EndLine
			}
			g.TotalStmts += blk.NumStmt
		}
	}

	rep.LineCoveragePct = pct(rep.CoveredStmts, rep.TotalStmts)
	rep.FormalProofPct = pct(rep.ProvedStmts, rep.TotalStmts)
	rep.AssurancePct = pct(rep.AssuredStmts, rep.TotalStmts)

	pkgNames := make([]string, 0, len(pkgMap))
	for k := range pkgMap {
		pkgNames = append(pkgNames, k)
	}
	sort.Strings(pkgNames)
	for _, k := range pkgNames {
		pa := pkgMap[k]
		pa.LineCoveragePct = pct(pa.CoveredStmts, pa.TotalStmts)
		pa.FormalProofPct = pct(pa.ProvedStmts, pa.TotalStmts)
		pa.AssurancePct = pct(pa.AssuredStmts, pa.TotalStmts)
		rep.Packages = append(rep.Packages, *pa)
	}

	for _, g := range gapMap {
		rep.CriticalGaps = append(rep.CriticalGaps, *g)
	}
	sort.Slice(rep.CriticalGaps, func(i, j int) bool {
		if rep.CriticalGaps[i].UncoveredStmts != rep.CriticalGaps[j].UncoveredStmts {
			return rep.CriticalGaps[i].UncoveredStmts > rep.CriticalGaps[j].UncoveredStmts
		}
		if rep.CriticalGaps[i].File != rep.CriticalGaps[j].File {
			return rep.CriticalGaps[i].File < rep.CriticalGaps[j].File
		}
		return rep.CriticalGaps[i].StartLine < rep.CriticalGaps[j].StartLine
	})

	return rep
}

func matchSpan(blk Block, spansByFile map[string][]FuncSpan) (FuncSpan, bool) {
	if list, ok := spansByFile[blk.File]; ok {
		for _, sp := range list {
			if blk.StartLine >= sp.StartLine && blk.StartLine <= sp.EndLine {
				return sp, true
			}
		}
	}
	// Suffix match when coverprofile uses full module path and span uses relative path.
	for fileKey, list := range spansByFile {
		if strings.HasSuffix(blk.File, "/"+fileKey) || strings.HasSuffix(fileKey, "/"+blk.File) || path.Base(blk.File) == path.Base(fileKey) {
			for _, sp := range list {
				if blk.StartLine >= sp.StartLine && blk.StartLine <= sp.EndLine {
					return sp, true
				}
			}
		}
	}
	return FuncSpan{}, false
}

func pct(num, den int) float64 {
	if den <= 0 {
		return 100.0
	}
	return (float64(num) / float64(den)) * 100.0
}

// FormatTerminal renders a concise terminal assurance report.
func (r *Report) FormatTerminal() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Syubil Proof-Backed Assurance: %.1f%% (Line Coverage: %.1f%% | Formally Proved: %.1f%%)\n",
		r.AssurancePct, r.LineCoveragePct, r.FormalProofPct)
	b.WriteString(strings.Repeat("-", 72) + "\n")
	for _, p := range r.Packages {
		fmt.Fprintf(&b, "%-40s  cov=%5.1f%%  proved=%5.1f%%  assured=%5.1f%%\n",
			p.Package, p.LineCoveragePct, p.FormalProofPct, p.AssurancePct)
	}
	if len(r.CriticalGaps) > 0 {
		b.WriteString("\nCritical Gaps (Unproved AND Uncovered):\n")
		for _, g := range r.CriticalGaps {
			extra := ""
			if g.ContractFailed {
				extra = " [CONTRACT FAILED]"
			}
			fmt.Fprintf(&b, "  - %s:%d %s (%d uncovered stmts)%s\n",
				g.File, g.StartLine, g.FuncName, g.UncoveredStmts, extra)
		}
	}
	return b.String()
}

// FormatJSON renders the Report as pretty-printed JSON.
func (r *Report) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
