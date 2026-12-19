// Package report formats Syubil verification and contract-inference results
// as rich terminal proof ledgers, deterministic JSON, and SARIF 2.1.0 logs.
package report

import (
	"bufio"
	"os"
	"sort"
	"strings"
)

// Status represents the verification outcome of a single check or finding.
type Status string

const (
	StatusProved  Status = "PROVED"
	StatusFailed  Status = "FAILED"
	StatusWarning Status = "WARNING"
	StatusSkipped Status = "SKIPPED"
)

// Severity maps findings to diagnostic levels compatible with SARIF 2.1.0.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
)

// Finding describes a single verification result, proof certificate entry,
// inferred contract candidate, or static safety hazard.
type Finding struct {
	RuleID         string            `json:"rule_id"`
	Kind           string            `json:"kind,omitempty"`
	Status         Status            `json:"status"`
	Severity       Severity          `json:"severity"`
	Package        string            `json:"package,omitempty"`
	Function       string            `json:"function,omitempty"`
	File           string            `json:"file"`
	Line           int               `json:"line"`
	Col            int               `json:"col,omitempty"`
	EndLine        int               `json:"end_line,omitempty"`
	EndCol         int               `json:"end_col,omitempty"`
	Contract       string            `json:"contract,omitempty"`
	Message        string            `json:"message"`
	Counterexample map[string]string `json:"counterexample,omitempty"`
	Suggestion     string            `json:"suggestion,omitempty"`
	Snippet        string            `json:"snippet,omitempty"`
	ElapsedMs      float64           `json:"elapsed_ms,omitempty"`
}

// Summary aggregates counts and timing across a full verification run.
type Summary struct {
	ToolVersion string  `json:"tool_version"`
	Packages    int     `json:"packages"`
	Functions   int     `json:"functions"`
	Total       int     `json:"total"`
	Proved      int     `json:"proved"`
	Failed      int     `json:"failed"`
	Warnings    int     `json:"warnings"`
	Skipped     int     `json:"skipped"`
	ElapsedMs   float64 `json:"elapsed_ms"`
}

// Report is the canonical, deterministic output of a Syubil run.
type Report struct {
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
}

// New creates an empty Report with default tool version metadata.
func New(toolVersion string) *Report {
	if toolVersion == "" {
		toolVersion = "0.1.0"
	}
	return &Report{
		Summary: Summary{ToolVersion: toolVersion},
	}
}

// Add appends a finding to the report.
func (r *Report) Add(f Finding) {
	if f.Severity == "" {
		switch f.Status {
		case StatusFailed:
			f.Severity = SeverityError
		case StatusWarning:
			f.Severity = SeverityWarning
		default:
			f.Severity = SeverityNote
		}
	}
	r.Findings = append(r.Findings, f)
}

// Normalize sorts findings deterministically and recomputes summary counts.
func (r *Report) Normalize() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Function != b.Function {
			return a.Function < b.Function
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Status != b.Status {
			return a.Status < b.Status
		}
		return a.Message < b.Message
	})
	r.ComputeSummary()
}

// ComputeSummary recalculates aggregate counters from Findings.
func (r *Report) ComputeSummary() {
	if r.Summary.ToolVersion == "" {
		r.Summary.ToolVersion = "0.1.0"
	}
	r.Summary.Total = len(r.Findings)
	r.Summary.Proved = 0
	r.Summary.Failed = 0
	r.Summary.Warnings = 0
	r.Summary.Skipped = 0

	pkgs := make(map[string]struct{})
	funcs := make(map[string]struct{})
	for _, f := range r.Findings {
		switch f.Status {
		case StatusProved:
			r.Summary.Proved++
		case StatusFailed:
			r.Summary.Failed++
		case StatusWarning:
			r.Summary.Warnings++
		case StatusSkipped:
			r.Summary.Skipped++
		}
		if f.Package != "" {
			pkgs[f.Package] = struct{}{}
		}
		if f.Function != "" {
			funcs[f.File+":"+f.Function] = struct{}{}
		}
	}
	if r.Summary.Packages == 0 && len(pkgs) > 0 {
		r.Summary.Packages = len(pkgs)
	}
	if r.Summary.Functions == 0 && len(funcs) > 0 {
		r.Summary.Functions = len(funcs)
	}
}

// HasFailures reports whether any finding has StatusFailed.
func (r *Report) HasFailures() bool {
	for _, f := range r.Findings {
		if f.Status == StatusFailed {
			return true
		}
	}
	return false
}

// PopulateSnippets loads single-line source snippets from disk for findings
// that have a valid File and Line but an empty Snippet. Missing files are
// silently ignored so synthetic or in-memory findings remain safe.
func (r *Report) PopulateSnippets() {
	cache := make(map[string][]string)
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Snippet != "" || f.File == "" || f.Line <= 0 {
			continue
		}
		lines, ok := cache[f.File]
		if !ok {
			lines = readFileLines(f.File)
			cache[f.File] = lines
		}
		if f.Line <= len(lines) {
			f.Snippet = strings.TrimRight(lines[f.Line-1], "\r\n")
		}
	}
}

func readFileLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}

// FormatCounterexample renders a counterexample map in deterministic key order.
func FormatCounterexample(ce map[string]string) string {
	if len(ce) == 0 {
		return ""
	}
	keys := make([]string, 0, len(ce))
	for k := range ce {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + ce[k]
	}
	return strings.Join(parts, ", ")
}
