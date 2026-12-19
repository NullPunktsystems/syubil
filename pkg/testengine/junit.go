package testengine

import (
	"encoding/xml"
	"fmt"
	"io"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Skipped  int              `xml:"skipped,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	Tests     int             `xml:"tests,attr"`
	Failures  int             `xml:"failures,attr"`
	Errors    int             `xml:"errors,attr"`
	Skipped   int             `xml:"skipped,attr"`
	Time      string          `xml:"time,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	ClassName string        `xml:"classname,attr"`
	Name      string        `xml:"name,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

// WriteJUnit writes a standard JUnit XML report combining Stage 1 static
// verification checks and Stage 2 Go test suites.
func WriteJUnit(w io.Writer, res *RunResult) error {
	if res == nil {
		return fmt.Errorf("nil RunResult")
	}

	root := junitTestSuites{
		Name: "syubil",
		Time: fmt.Sprintf("%.6f", res.ElapsedMs/1000.0),
	}

	// Stage 1 suite (static provers + mathematical counterexamples).
	if res.Stage1.Report != nil && len(res.Stage1.Report.Findings) > 0 {
		s1 := junitTestSuite{
			Name: "syubil.static",
			Time: fmt.Sprintf("%.6f", res.Stage1.ElapsedMs/1000.0),
		}
		for _, f := range res.Stage1.Report.Findings {
			if f.Status == report.StatusWarning {
				continue
			}
			className := f.Package
			if className == "" {
				className = "syubil.static"
			}
			tcName := f.RuleID
			if f.Function != "" {
				tcName += "::" + f.Function
			}
			tc := junitTestCase{
				ClassName: className,
				Name:      tcName,
				Time:      fmt.Sprintf("%.6f", f.ElapsedMs/1000.0),
			}
			switch f.Status {
			case report.StatusFailed:
				body := fmt.Sprintf("%s:%d: %s", f.File, f.Line, f.Message)
				if ce := report.FormatCounterexample(f.Counterexample); ce != "" {
					body += "\ncounterexample: " + ce
				}
				tc.Failure = &junitFailure{
					Message: f.Message,
					Type:    f.RuleID,
					Body:    body,
				}
				s1.Failures++
			case report.StatusSkipped:
				tc.Skipped = &junitSkipped{Message: f.Message}
				s1.Skipped++
			}
			s1.Tests++
			s1.TestCases = append(s1.TestCases, tc)
		}
		if s1.Tests > 0 {
			root.Tests += s1.Tests
			root.Failures += s1.Failures
			root.Skipped += s1.Skipped
			root.Suites = append(root.Suites, s1)
		}
	}

	// Stage 2 suites (one testsuite per Go package).
	for _, pkg := range res.Stage2.Packages {
		suite := junitTestSuite{
			Name: pkg.Package,
			Time: fmt.Sprintf("%.6f", pkg.ElapsedSec),
		}
		if pkg.Cached {
			suite.Tests = 1
			suite.Skipped = 1
			suite.TestCases = []junitTestCase{{
				ClassName: pkg.Package,
				Name:      "cached_pass",
				Time:      "0.000000",
				Skipped:   &junitSkipped{Message: "unchanged package passed in cache"},
			}}
		} else {
			for _, tc := range pkg.Tests {
				jtc := junitTestCase{
					ClassName: pkg.Package,
					Name:      tc.Name,
					Time:      fmt.Sprintf("%.6f", tc.ElapsedSec),
				}
				switch tc.Status {
				case "FAIL":
					jtc.Failure = &junitFailure{
						Message: fmt.Sprintf("%s failed", tc.Name),
						Type:    "FAIL",
						Body:    tc.Output,
					}
					suite.Failures++
				case "FLAKY":
					jtc.Failure = &junitFailure{
						Message: fmt.Sprintf("flaky test: %d/%d passed, %d/%d failed", tc.Passes, tc.Runs, tc.Fails, tc.Runs),
						Type:    "FLAKY",
						Body:    tc.Output,
					}
					suite.Failures++
				case "SKIP":
					jtc.Skipped = &junitSkipped{Message: "skipped"}
					suite.Skipped++
				default:
					if tc.Output != "" {
						jtc.SystemOut = tc.Output
					}
				}
				suite.Tests++
				suite.TestCases = append(suite.TestCases, jtc)
			}
		}
		root.Tests += suite.Tests
		root.Failures += suite.Failures
		root.Errors += suite.Errors
		root.Skipped += suite.Skipped
		root.Suites = append(root.Suites, suite)
	}

	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(root); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
