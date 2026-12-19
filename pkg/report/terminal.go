package report

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// TerminalOptions controls how WriteTerminal renders a proof report.
type TerminalOptions struct {
	Color         bool
	ShowProved    bool
	ShowSnippets  bool
	BaseDir       string
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

// WriteTerminal writes a human-readable proof ledger with source snippets,
// counterexamples, and a timing summary.
func WriteTerminal(w io.Writer, r *Report, opts TerminalOptions) error {
	if r == nil {
		return nil
	}
	r.Normalize()
	if opts.ShowSnippets {
		r.PopulateSnippets()
	}

	var b strings.Builder
	paint := func(code, s string) string {
		if !opts.Color {
			return s
		}
		return code + s + ansiReset
	}

	for _, f := range r.Findings {
		if f.Status == StatusProved && !opts.ShowProved {
			continue
		}
		badge := formatStatusBadge(f.Status, opts.Color)
		loc := formatLocation(f.File, f.Line, f.Col, opts.BaseDir)
		fnPart := ""
		if f.Function != "" {
			fnPart = " " + paint(ansiCyan, f.Function)
		}
		rulePart := ""
		if f.RuleID != "" {
			rulePart = " " + paint(ansiDim, "["+f.RuleID+"]")
		}
		fmt.Fprintf(&b, "%s %s%s%s\n", badge, paint(ansiBold, loc), fnPart, rulePart)

		if f.Contract != "" {
			fmt.Fprintf(&b, "  contract: %s\n", f.Contract)
		}
		if f.Message != "" {
			fmt.Fprintf(&b, "  %s\n", f.Message)
		}
		if opts.ShowSnippets && f.Snippet != "" {
			fmt.Fprintf(&b, "  %s %s\n", paint(ansiDim, fmt.Sprintf("%4d |", f.Line)), strings.TrimLeft(f.Snippet, " \t"))
		}
		if len(f.Counterexample) > 0 {
			fmt.Fprintf(&b, "  %s %s\n", paint(ansiRed, "COUNTEREXAMPLE:"), FormatCounterexample(f.Counterexample))
		}
		if f.Suggestion != "" {
			fmt.Fprintf(&b, "  %s %s\n", paint(ansiDim, "hint:"), f.Suggestion)
		}
	}

	// Summary footer
	s := r.Summary
	statusWord := "PROVED"
	statusColor := ansiGreen
	if s.Failed > 0 {
		statusWord = "FAILED"
		statusColor = ansiRed
	} else if s.Warnings > 0 {
		statusWord = "WARNINGS"
		statusColor = ansiYellow
	}

	fmt.Fprintf(&b, "%s %d/%d checks (%d proved, %d failed, %d warnings) across %d packages in %.2f ms\n",
		paint(ansiBold+statusColor, statusWord),
		s.Proved, s.Total, s.Proved, s.Failed, s.Warnings, s.Packages, s.ElapsedMs,
	)

	_, err := io.WriteString(w, b.String())
	return err
}

func formatStatusBadge(st Status, color bool) string {
	var text, code string
	switch st {
	case StatusProved:
		text, code = "PROVED", ansiBold+ansiGreen
	case StatusFailed:
		text, code = "FAILED", ansiBold+ansiRed
	case StatusWarning:
		text, code = "WARN  ", ansiBold+ansiYellow
	case StatusSkipped:
		text, code = "SKIP  ", ansiDim
	default:
		text = string(st)
	}
	if !color || code == "" {
		return "[" + strings.TrimSpace(text) + "]"
	}
	return code + "[" + strings.TrimSpace(text) + "]" + ansiReset
}

func formatLocation(file string, line, col int, baseDir string) string {
	display := file
	if baseDir != "" && file != "" {
		if rel, err := filepath.Rel(baseDir, file); err == nil && !strings.HasPrefix(rel, "..") {
			display = filepath.ToSlash(rel)
		}
	}
	if line <= 0 {
		return display
	}
	if col > 0 {
		return fmt.Sprintf("%s:%d:%d", display, line, col)
	}
	return fmt.Sprintf("%s:%d", display, line)
}
