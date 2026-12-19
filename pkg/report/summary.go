package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// SummaryTableOptions controls how WriteSummaryTable renders a compact
// per-rule summary table.
type SummaryTableOptions struct {
	IncludeProved bool
	MaxDescWidth  int
}

type ruleRow struct {
	ruleID   string
	failed   int
	warnings int
	proved   int
	desc     string
}

// WriteSummaryTable writes a deterministic, aligned ASCII summary table of
// findings grouped by rule ID followed by the aggregate run totals.
func WriteSummaryTable(w io.Writer, r *Report, opts SummaryTableOptions) error {
	if r == nil {
		return nil
	}
	r.Normalize()

	maxDesc := opts.MaxDescWidth
	if maxDesc <= 0 {
		maxDesc = 64
	}

	rowsByRule := make(map[string]*ruleRow)
	for _, f := range r.Findings {
		if f.Status == StatusProved && !opts.IncludeProved {
			continue
		}
		id := f.RuleID
		if id == "" {
			id = "SYUBIL"
		}
		row, ok := rowsByRule[id]
		if !ok {
			desc := RuleDescription(id)
			if desc == "" && f.Kind != "" {
				desc = f.Kind
			}
			if len(desc) > maxDesc && maxDesc > 3 {
				desc = desc[:maxDesc-3] + "..."
			}
			row = &ruleRow{ruleID: id, desc: desc}
			rowsByRule[id] = row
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

	ids := make([]string, 0, len(rowsByRule))
	for id := range rowsByRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var b strings.Builder
	if len(ids) > 0 {
		ruleW := len("RULE")
		for _, id := range ids {
			if len(id) > ruleW {
				ruleW = len(id)
			}
		}
		fmt.Fprintf(&b, "%-*s  %6s  %8s  %6s  %s\n", ruleW, "RULE", "FAILED", "WARNINGS", "PROVED", "DESCRIPTION")
		fmt.Fprintf(&b, "%s  %s  %s  %s  %s\n",
			strings.Repeat("-", ruleW),
			strings.Repeat("-", 6),
			strings.Repeat("-", 8),
			strings.Repeat("-", 6),
			strings.Repeat("-", 11),
		)
		for _, id := range ids {
			row := rowsByRule[id]
			fmt.Fprintf(&b, "%-*s  %6d  %8d  %6d  %s\n", ruleW, row.ruleID, row.failed, row.warnings, row.proved, row.desc)
		}
	}

	s := r.Summary
	fmt.Fprintf(&b, "TOTAL: %d packages, %d functions, %d proved, %d failed, %d warnings (%.2f ms)\n",
		s.Packages, s.Functions, s.Proved, s.Failed, s.Warnings, s.ElapsedMs)

	_, err := io.WriteString(w, b.String())
	return err
}
