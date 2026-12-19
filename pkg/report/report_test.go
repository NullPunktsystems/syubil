package report

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleReport(fileA, fileB string) *Report {
	r := New("0.1.0")
	r.Summary.ElapsedMs = 4.25
	r.Add(Finding{
		RuleID:   "SYUBIL-CONTRACT",
		Kind:     "ensures",
		Status:   StatusFailed,
		Package:  "mathx",
		Function: "Clamp",
		File:     fileB,
		Line:     3,
		Col:      2,
		Contract: "//syubil:ensures finite(result) && result >= lo && result <= hi",
		Message:  "postcondition violated when x is NaN",
		Counterexample: map[string]string{
			"hi": "1",
			"lo": "0",
			"x":  "NaN",
		},
		Suggestion: "guard with if math.IsNaN(x) { return lo }",
	})
	r.Add(Finding{
		RuleID:   "SYUBIL-CONTRACT",
		Kind:     "no_div_zero",
		Status:   StatusProved,
		Package:  "mathx",
		Function: "SafeDiv",
		File:     fileA,
		Line:     1,
		Contract: "//syubil:no_div_zero",
		Message:  "all denominators provably non-zero",
	})
	r.Add(Finding{
		RuleID:     "SYUBIL001",
		Kind:       "div_zero",
		Status:     StatusWarning,
		Package:    "aero",
		Function:   "MachRatio",
		File:       fileA,
		Line:       5,
		Col:        12,
		Message:    "unguarded division by parameter a",
		Suggestion: "add if a == 0 guard or //syubil:requires a != 0",
	})
	return r
}

func TestTerminalReportAndSnippets(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "a.go")
	fileB := filepath.Join(dir, "b.go")
	if err := os.WriteFile(fileA, []byte("package mathx\n\nfunc SafeDiv(a, b float64) float64 {\n\tif b == 0 { return 0 }\n\treturn a / b\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("package mathx\nfunc Clamp(x, lo, hi float64) float64 {\n\treturn x\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := sampleReport(fileA, fileB)
	var buf bytes.Buffer
	err := WriteTerminal(&buf, r, TerminalOptions{
		Color:        false,
		ShowProved:   false,
		ShowSnippets: true,
		BaseDir:      dir,
	})
	if err != nil {
		t.Fatalf("WriteTerminal error: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "[FAILED] b.go:3:2 Clamp [SYUBIL-CONTRACT]") {
		t.Fatalf("missing failed header in:\n%s", out)
	}
	if !strings.Contains(out, "COUNTEREXAMPLE: hi=1, lo=0, x=NaN") {
		t.Fatalf("counterexample not sorted/formatted:\n%s", out)
	}
	if !strings.Contains(out, "3 | return x") {
		t.Fatalf("missing source snippet:\n%s", out)
	}
	if strings.Contains(out, "[PROVED] a.go:1") {
		t.Fatalf("expected PROVED finding hidden when ShowProved=false:\n%s", out)
	}
	if !strings.Contains(out, "FAILED 1/3 checks (1 proved, 1 failed, 1 warnings) across 2 packages in 4.25 ms") {
		t.Fatalf("unexpected summary line:\n%s", out)
	}
	if !r.HasFailures() {
		t.Fatal("expected HasFailures() == true")
	}

	var verbose bytes.Buffer
	if err := WriteTerminal(&verbose, r, TerminalOptions{Color: true, ShowProved: true, BaseDir: dir}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(verbose.String(), "[PROVED]") || !strings.Contains(verbose.String(), "\x1b[") {
		t.Fatalf("expected ANSI-colored PROVED output:\n%s", verbose.String())
	}
}

func TestJSONDeterministic(t *testing.T) {
	r1 := sampleReport("/repo/a.go", "/repo/b.go")
	r2 := New("0.1.0")
	r2.Summary.ElapsedMs = 4.25
	// Insert in reverse order to verify deterministic normalization.
	for i := len(r1.Findings) - 1; i >= 0; i-- {
		r2.Add(r1.Findings[i])
	}

	var b1, b2 bytes.Buffer
	if err := WriteJSON(&b1, r1, true); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&b2, r2, true); err != nil {
		t.Fatal(err)
	}
	if b1.String() != b2.String() {
		t.Fatalf("JSON output not deterministic:\n--- b1 ---\n%s\n--- b2 ---\n%s", b1.String(), b2.String())
	}
}

func TestSARIF210Export(t *testing.T) {
	r := sampleReport("/repo/pkg/a.go", "/repo/pkg/b.go")
	var buf bytes.Buffer
	err := WriteSARIF(&buf, r, SARIFOptions{
		BaseDir: "/repo",
		Indent:  true,
	})
	if err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}

	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, buf.String())
	}
	if doc.Version != "2.1.0" || !strings.Contains(doc.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF header: version=%q schema=%q", doc.Version, doc.Schema)
	}
	if len(doc.Runs) != 1 || doc.Runs[0].Tool.Driver.Name != "Syubil" {
		t.Fatalf("unexpected SARIF tool driver: %+v", doc.Runs)
	}
	// PROVED finding should be excluded by default; 1 FAILED + 1 WARNING = 2 results.
	if len(doc.Runs[0].Results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(doc.Runs[0].Results))
	}
	if len(doc.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("expected 2 unique SARIF rules, got %d", len(doc.Runs[0].Tool.Driver.Rules))
	}
	res0 := doc.Runs[0].Results[0]
	if res0.Locations[0].PhysicalLocation.ArtifactLocation.URI != "pkg/a.go" {
		t.Fatalf("expected relative POSIX URI pkg/a.go, got %q", res0.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if res0.PartialFingerprints["primaryLocationLineHash"] == "" {
		t.Fatal("expected non-empty partialFingerprint")
	}
	res1 := doc.Runs[0].Results[1]
	if !strings.Contains(res1.Message.Text, "counterexample: hi=1, lo=0, x=NaN") {
		t.Fatalf("expected counterexample in SARIF message, got %q", res1.Message.Text)
	}
}

func TestGitHubActionsAndBaseline(t *testing.T) {
	r := sampleReport("/repo/pkg/a.go", "/repo/pkg/b.go")
	var gha bytes.Buffer
	if err := WriteGitHubActions(&gha, r, "/repo"); err != nil {
		t.Fatalf("WriteGitHubActions error: %v", err)
	}
	out := gha.String()
	if !strings.Contains(out, "::error file=pkg/b.go,line=3,col=2,title=SYUBIL-CONTRACT Clamp::") {
		t.Fatalf("missing GHA error line:\n%s", out)
	}
	if !strings.Contains(out, "::warning file=pkg/a.go,line=5,col=12,title=SYUBIL001 MachRatio::") {
		t.Fatalf("missing GHA warning line:\n%s", out)
	}

	b := BuildBaseline(r, "/repo")
	if len(b.Entries) != 2 {
		t.Fatalf("expected 2 baseline entries, got %d", len(b.Entries))
	}
	path := filepath.Join(t.TempDir(), "baseline.json")
	var buf bytes.Buffer
	if err := WriteBaseline(&buf, b); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	suppressed := r.FilterBaseline(loaded, "/repo")
	if suppressed != 2 {
		t.Fatalf("expected 2 suppressed findings, got %d", suppressed)
	}
	if r.Summary.Failed != 0 || r.Summary.Warnings != 0 || r.Summary.Proved != 1 {
		t.Fatalf("unexpected post-baseline summary: %+v", r.Summary)
	}
}

func TestJUnitAndSummaryTable(t *testing.T) {
	r := sampleReport("/repo/pkg/a.go", "/repo/pkg/b.go")
	var junitBuf bytes.Buffer
	if err := WriteJUnit(&junitBuf, r, JUnitOptions{
		SuiteName: "syubil-check",
		BaseDir:   "/repo",
	}); err != nil {
		t.Fatalf("WriteJUnit error: %v", err)
	}

	var parsed struct {
		XMLName  xml.Name `xml:"testsuites"`
		Name     string   `xml:"name,attr"`
		Tests    int      `xml:"tests,attr"`
		Failures int      `xml:"failures,attr"`
		Suites   []struct {
			Name      string `xml:"name,attr"`
			Tests     int    `xml:"tests,attr"`
			Failures  int    `xml:"failures,attr"`
			TestCases []struct {
				Name    string `xml:"name,attr"`
				Failure *struct {
					Message string `xml:"message,attr"`
					Type    string `xml:"type,attr"`
					Body    string `xml:",chardata"`
				} `xml:"failure"`
			} `xml:"testcase"`
		} `xml:"testsuite"`
	}
	if err := xml.Unmarshal(junitBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JUnit XML: %v\n%s", err, junitBuf.String())
	}
	if parsed.Name != "syubil-check" || parsed.Tests != 3 || parsed.Failures != 1 {
		t.Fatalf("unexpected JUnit summary: name=%q tests=%d failures=%d", parsed.Name, parsed.Tests, parsed.Failures)
	}
	if len(parsed.Suites) != 2 {
		t.Fatalf("expected 2 package testsuites, got %d", len(parsed.Suites))
	}

	var tbl bytes.Buffer
	if err := WriteSummaryTable(&tbl, r, SummaryTableOptions{IncludeProved: true}); err != nil {
		t.Fatalf("WriteSummaryTable error: %v", err)
	}
	out := tbl.String()
	if !strings.Contains(out, "SYUBIL001") || !strings.Contains(out, "SYUBIL-CONTRACT") {
		t.Fatalf("missing rules in summary table:\n%s", out)
	}
	if !strings.Contains(out, "TOTAL: 2 packages") {
		t.Fatalf("missing TOTAL footer in summary table:\n%s", out)
	}
}
