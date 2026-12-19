// SPDX-License-Identifier: Apache-2.0

package htmlreport

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/prover"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestRenderFullReportAndSelfContained(t *testing.T) {
	rep := &prover.Report{
		TotalContracts:  3,
		ProvedContracts: 2,
		FailedContracts: 1,
		Duration:        12500 * time.Microsecond,
		Packages: []prover.PackageResult{
			{
				PkgPath:  "example.com/app/pkg/mathx",
				Duration: 4200 * time.Microsecond,
				Functions: []prover.FuncResult{
					{
						FuncName: "SafeDiv",
						File:     "pkg/mathx/div.go",
						Line:     14,
						Proved:   true,
						Checks:   2,
					},
					{
						FuncName: "Clamp",
						File:     "pkg/mathx/clamp.go",
						Line:     30,
						Proved:   false,
						Checks:   1,
						Findings: []prover.Finding{
							{
								File:           "pkg/mathx/clamp.go",
								Line:           35,
								FuncName:       "Clamp",
								Kind:           "postcondition",
								Message:        "ensures result >= lo violated",
								Counterexample: "x=NaN, lo=0",
							},
						},
					},
				},
			},
		},
	}

	findings := []report.Finding{
		{
			RuleID:         "SYUBIL001",
			Kind:           "div_by_zero",
			Status:         report.StatusFailed,
			Severity:       report.SeverityError,
			Package:        "mathx",
			Function:       "Divide",
			File:           "pkg/mathx/div.go",
			Line:           22,
			Col:            10,
			Contract:       "requires b != 0",
			Message:        "potential division by zero",
			Counterexample: map[string]string{"b": "0", "a": "5"},
			Suggestion:     "Guard divisor with b != 0 before division",
			Snippet:        "return a / b",
		},
		{
			RuleID:     "SYUBIL023",
			Kind:       "unreachable_branch",
			Status:     report.StatusWarning,
			Severity:   report.SeverityWarning,
			Package:    "mathx",
			Function:   "Check",
			File:       "pkg/mathx/check.go",
			Line:       44,
			Message:    "unreachable if-branch: condition is unsatisfiable",
			Suggestion: "Remove dead branch",
		},
	}

	out, err := RenderBytes("Nullpunkt Audit", rep, findings)
	if err != nil {
		t.Fatalf("RenderBytes failed: %v", err)
	}
	htmlStr := string(out)

	for _, want := range []string{
		"<!DOCTYPE html>",
		"Nullpunkt Audit",
		"SYUBIL001",
		"SYUBIL023",
		"potential division by zero",
		"b=0",
		"Formal Proof Traces",
		"SafeDiv",
		"Clamp",
		"sev-filters",
		"rule-filters",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Errorf("expected rendered HTML to contain %q", want)
		}
	}

	// Self-contained: zero external CDN links, zero em-dashes.
	if strings.Contains(htmlStr, "http://") || strings.Contains(htmlStr, "https://") {
		t.Errorf("HTML report must not reference external URLs/CDNs")
	}
	if strings.Contains(htmlStr, "\u2014") {
		t.Errorf("HTML report must not contain em-dashes")
	}
}

func TestXSSEscaping(t *testing.T) {
	payload := `<script>alert("xss")</script>`
	imgPayload := `"><img src=x onerror=alert(1)>`

	rep := &prover.Report{
		TotalContracts:  1,
		FailedContracts: 1,
		Packages: []prover.PackageResult{
			{
				PkgPath: payload,
				Functions: []prover.FuncResult{
					{
						FuncName: imgPayload,
						File:     payload + ".go",
						Line:     1,
						Proved:   false,
						Findings: []prover.Finding{
							{
								File:           payload,
								Line:           2,
								FuncName:       imgPayload,
								Kind:           payload,
								Message:        payload,
								Counterexample: imgPayload,
							},
						},
					},
				},
			},
		},
	}

	findings := []report.Finding{
		{
			RuleID:         "SYUBIL013",
			Kind:           payload,
			Status:         report.StatusFailed,
			Severity:       report.SeverityError,
			Package:        payload,
			Function:       imgPayload,
			File:           "pkg/" + payload + ".go",
			Line:           10,
			Contract:       payload,
			Message:        payload + " " + imgPayload,
			Counterexample: map[string]string{payload: imgPayload},
			Suggestion:     imgPayload,
			Snippet:        payload,
		},
	}

	out, err := RenderBytes(payload, rep, findings)
	if err != nil {
		t.Fatalf("RenderBytes failed: %v", err)
	}
	htmlStr := string(out)

	if strings.Contains(htmlStr, `<script>alert`) {
		t.Fatalf("XSS vulnerability: unescaped <script>alert found in HTML output")
	}
	if strings.Contains(htmlStr, `<img src=x onerror=`) {
		t.Fatalf("XSS vulnerability: unescaped <img onerror> found in HTML output")
	}
	if !strings.Contains(htmlStr, `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`) {
		t.Fatalf("expected properly escaped script payload in HTML output")
	}
}

func TestRenderEmptyAndNilWriter(t *testing.T) {
	if err := Render(nil, "x", nil, nil); err == nil {
		t.Fatal("expected error for nil writer")
	}

	var buf bytes.Buffer
	if err := Render(&buf, "", nil, nil); err != nil {
		t.Fatalf("Render empty failed: %v", err)
	}
	if !strings.Contains(buf.String(), "Zero diagnostic findings") {
		t.Errorf("expected empty-state message in HTML output")
	}
}
