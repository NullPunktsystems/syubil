package fixer

import (
	"fmt"
	"strings"
)

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// UnifiedDiff produces a standard unified diff with 3 lines of context
// between orig and updated for displayPath.
func UnifiedDiff(displayPath string, orig, updated []byte) string {
	a := splitLines(string(orig))
	b := splitLines(string(updated))
	ops := computeLineDiff(a, b)

	// Identify changed op indices.
	var changed []int
	for i, op := range ops {
		if op.kind != ' ' {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return ""
	}

	const ctxLines = 3
	type hunkRange struct{ start, end int }
	var hunks []hunkRange
	for _, idx := range changed {
		s := idx - ctxLines
		if s < 0 {
			s = 0
		}
		e := idx + ctxLines + 1
		if e > len(ops) {
			e = len(ops)
		}
		if len(hunks) > 0 && s <= hunks[len(hunks)-1].end {
			hunks[len(hunks)-1].end = e
		} else {
			hunks = append(hunks, hunkRange{start: s, end: e})
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n", displayPath)
	fmt.Fprintf(&sb, "+++ b/%s\n", displayPath)

	for _, h := range hunks {
		origStart, newStart := 1, 1
		for i := 0; i < h.start; i++ {
			switch ops[i].kind {
			case ' ':
				origStart++
				newStart++
			case '-':
				origStart++
			case '+':
				newStart++
			}
		}
		origCount, newCount := 0, 0
		for i := h.start; i < h.end; i++ {
			switch ops[i].kind {
			case ' ':
				origCount++
				newCount++
			case '-':
				origCount++
			case '+':
				newCount++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", origStart, origCount, newStart, newCount)
		for i := h.start; i < h.end; i++ {
			sb.WriteByte(ops[i].kind)
			sb.WriteString(ops[i].line)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// computeLineDiff computes a minimal edit script using prefix/suffix trimming
// followed by standard LCS DP over the changed middle window.
func computeLineDiff(a, b []string) []diffOp {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	var out []diffOp
	for i := 0; i < prefix; i++ {
		out = append(out, diffOp{kind: ' ', line: a[i]})
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	// Guard against huge middle windows by falling back to simple delete+insert.
	if len(midA)*len(midB) > 2_000_000 {
		for _, l := range midA {
			out = append(out, diffOp{kind: '-', line: l})
		}
		for _, l := range midB {
			out = append(out, diffOp{kind: '+', line: l})
		}
	} else {
		m, n := len(midA), len(midB)
		dp := make([][]int, m+1)
		for i := range dp {
			dp[i] = make([]int, n+1)
		}
		for i := m - 1; i >= 0; i-- {
			for j := n - 1; j >= 0; j-- {
				if midA[i] == midB[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < m || j < n {
			if i < m && j < n && midA[i] == midB[j] {
				out = append(out, diffOp{kind: ' ', line: midA[i]})
				i++
				j++
			} else if i < m && (j == n || dp[i+1][j] >= dp[i][j+1]) {
				out = append(out, diffOp{kind: '-', line: midA[i]})
				i++
			} else {
				out = append(out, diffOp{kind: '+', line: midB[j]})
				j++
			}
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		out = append(out, diffOp{kind: ' ', line: a[i]})
	}
	return out
}
