// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// FormatOptions configures rich terminal and summary report formatting,
// mirroring the `[report]` section in syubil.toml v2.
type FormatOptions struct {
	GroupBy      string // "", "file", "rule", or "severity"
	MaxFindings  int    // 0 = unlimited
	ShowFixes    bool   // include fix hints / suggestions
	ShowSnippets bool   // include source code snippets
	ShowProved   bool   // include proved checks
	Color        string // "auto", "always", or "never"
	BaseDir      string
}

// ResolveColor converts a Color setting ("auto", "always", "never") to a bool.
func ResolveColor(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "always", "true", "yes":
		return true
	default:
		return false
	}
}

// WriteTerminalWithOptions renders r to w honoring GroupBy, MaxFindings,
// ShowFixes, ShowSnippets, ShowProved, and Color.
func WriteTerminalWithOptions(w io.Writer, r *Report, opts FormatOptions) error {
	if r == nil {
		return nil
	}
	r.Normalize()
	if opts.ShowSnippets {
		r.PopulateSnippets()
	}

	useColor := ResolveColor(opts.Color)
	paint := func(code, s string) string {
		if !useColor {
			return s
		}
		return code + s + ansiReset
	}

	visible := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Status == StatusProved && !opts.ShowProved {
			continue
		}
		visible = append(visible, f)
	}

	omitted := 0
	if opts.MaxFindings > 0 && len(visible) > opts.MaxFindings {
		omitted = len(visible) - opts.MaxFindings
		visible = visible[:opts.MaxFindings]
	}

	var b strings.Builder
	renderFinding := func(f Finding) {
		badge := formatStatusBadge(f.Status, useColor)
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
		if opts.ShowFixes && f.Suggestion != "" {
			fmt.Fprintf(&b, "  %s %s\n", paint(ansiDim, "hint:"), f.Suggestion)
		}
	}

	groupBy := strings.ToLower(strings.TrimSpace(opts.GroupBy))
	switch groupBy {
	case "file", "rule", "severity":
		groups := make(map[string][]Finding)
		var keys []string
		for _, f := range visible {
			k := groupKey(f, groupBy, opts.BaseDir)
			if _, ok := groups[k]; !ok {
				keys = append(keys, k)
			}
			groups[k] = append(groups[k], f)
		}
		if groupBy == "severity" {
			sort.Slice(keys, func(i, j int) bool {
				return severityOrder(keys[i]) < severityOrder(keys[j])
			})
		} else {
			sort.Strings(keys)
		}
		for _, k := range keys {
			items := groups[k]
			fmt.Fprintf(&b, "\n%s (%d)\n", paint(ansiBold, fmt.Sprintf("== %s: %s ==", strings.ToUpper(groupBy), k)), len(items))
			for _, f := range items {
				renderFinding(f)
			}
		}
	default:
		for _, f := range visible {
			renderFinding(f)
		}
	}

	if omitted > 0 {
		fmt.Fprintf(&b, "... %d more finding(s) omitted (max_findings=%d)\n", omitted, opts.MaxFindings)
	}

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

// WriteSummaryWithOptions writes a compact grouped summary table honoring
// GroupBy ("rule", "file", or "severity") and MaxFindings.
func WriteSummaryWithOptions(w io.Writer, r *Report, opts FormatOptions) error {
	if r == nil {
		return nil
	}
	groupBy := strings.ToLower(strings.TrimSpace(opts.GroupBy))
	if groupBy == "" || groupBy == "rule" {
		return WriteSummaryTable(w, r, SummaryTableOptions{IncludeProved: opts.ShowProved})
	}
	r.Normalize()
	type agg struct {
		key      string
		failed   int
		warnings int
		proved   int
	}
	byKey := make(map[string]*agg)
	for _, f := range r.Findings {
		if f.Status == StatusProved && !opts.ShowProved {
			continue
		}
		k := groupKey(f, groupBy, opts.BaseDir)
		row, ok := byKey[k]
		if !ok {
			row = &agg{key: k}
			byKey[k] = row
		}
		switch f.Status {
		case StatusFailed:
			row.failed++
		case StatusWarning:
			row.warnings++
		case StatusProved:
			row.proved++
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	if groupBy == "severity" {
		sort.Slice(keys, func(i, j int) bool { return severityOrder(keys[i]) < severityOrder(keys[j]) })
	} else {
		sort.Strings(keys)
	}

	var b strings.Builder
	colName := strings.ToUpper(groupBy)
	wKey := len(colName)
	for _, k := range keys {
		if len(k) > wKey {
			wKey = len(k)
		}
	}
	if len(keys) > 0 {
		fmt.Fprintf(&b, "%-*s  %6s  %8s  %6s\n", wKey, colName, "FAILED", "WARNINGS", "PROVED")
		fmt.Fprintf(&b, "%s  %s  %s  %s\n", strings.Repeat("-", wKey), "------", "--------", "------")
		for _, k := range keys {
			row := byKey[k]
			fmt.Fprintf(&b, "%-*s  %6d  %8d  %6d\n", wKey, row.key, row.failed, row.warnings, row.proved)
		}
	}
	s := r.Summary
	fmt.Fprintf(&b, "TOTAL: %d packages, %d functions, %d proved, %d failed, %d warnings (%.2f ms)\n",
		s.Packages, s.Functions, s.Proved, s.Failed, s.Warnings, s.ElapsedMs)
	_, err := io.WriteString(w, b.String())
	return err
}

func groupKey(f Finding, groupBy, baseDir string) string {
	switch groupBy {
	case "file":
		if f.File == "" {
			return "<unknown>"
		}
		return formatLocation(f.File, 0, 0, baseDir)
	case "rule":
		if f.RuleID == "" {
			return "SYUBIL"
		}
		return f.RuleID
	case "severity":
		if f.Severity == "" {
			return "error"
		}
		return string(f.Severity)
	default:
		return ""
	}
}

func severityOrder(s string) int {
	switch strings.ToLower(s) {
	case "error":
		return 0
	case "warning":
		return 1
	case "note":
		return 2
	default:
		return 3
	}
}
