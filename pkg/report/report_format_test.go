// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteTerminalWithOptionsGroupByMaxFindingsFixesColor(t *testing.T) {
	rep := New("0.10.0")
	rep.Add(Finding{
		RuleID:     "SYUBIL001",
		Status:     StatusFailed,
		Severity:   SeverityError,
		File:       "pkg/a/math.go",
		Line:       10,
		Function:   "Div",
		Message:    "division by zero",
		Suggestion: "guard denominator != 0",
	})
	rep.Add(Finding{
		RuleID:     "SYUBIL036",
		Status:     StatusWarning,
		Severity:   SeverityWarning,
		File:       "pkg/b/lock.go",
		Line:       22,
		Function:   "Update",
		Message:    "deviant unlocked field access",
		Suggestion: "acquire mu.Lock()",
	})
	rep.Add(Finding{
		RuleID:     "SYUBIL001",
		Status:     StatusFailed,
		Severity:   SeverityError,
		File:       "pkg/b/lock.go",
		Line:       35,
		Function:   "Ratio",
		Message:    "division by zero",
		Suggestion: "check denom",
	})

	// 1. Group by rule with ShowFixes=true and Color="never".
	var buf bytes.Buffer
	if err := WriteTerminalWithOptions(&buf, rep, FormatOptions{
		GroupBy:   "rule",
		ShowFixes: true,
		Color:     "never",
	}); err != nil {
		t.Fatalf("WriteTerminalWithOptions(rule): %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "== RULE: SYUBIL001 == (2)") || !strings.Contains(out, "== RULE: SYUBIL036 == (1)") {
		t.Fatalf("expected rule group headers, got:\n%s", out)
	}
	if !strings.Contains(out, "hint: guard denominator != 0") {
		t.Fatalf("expected fix hint when ShowFixes=true, got:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("expected no ANSI codes when Color=never")
	}

	// 2. Group by severity with MaxFindings=2, ShowFixes=false, Color="always".
	buf.Reset()
	if err := WriteTerminalWithOptions(&buf, rep, FormatOptions{
		GroupBy:     "severity",
		MaxFindings: 2,
		ShowFixes:   false,
		Color:       "always",
	}); err != nil {
		t.Fatalf("WriteTerminalWithOptions(severity): %v", err)
	}
	out2 := buf.String()
	if !strings.Contains(out2, "1 more finding(s) omitted (max_findings=2)") {
		t.Fatalf("expected truncation footer, got:\n%s", out2)
	}
	if strings.Contains(out2, "hint:") {
		t.Fatalf("expected no fix hints when ShowFixes=false, got:\n%s", out2)
	}
	if !strings.Contains(out2, "\x1b[") {
		t.Fatalf("expected ANSI codes when Color=always")
	}

	// 3. Summary grouped by file.
	buf.Reset()
	if err := WriteSummaryWithOptions(&buf, rep, FormatOptions{GroupBy: "file"}); err != nil {
		t.Fatalf("WriteSummaryWithOptions(file): %v", err)
	}
	if !strings.Contains(buf.String(), "pkg/a/math.go") || !strings.Contains(buf.String(), "pkg/b/lock.go") {
		t.Fatalf("expected file summary rows, got:\n%s", buf.String())
	}
}
