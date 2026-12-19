package report

import (
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
)

// JUnitOptions configures JUnit XML export for CI systems (GitHub Actions,
// GitLab CI, Jenkins, CircleCI).
type JUnitOptions struct {
	SuiteName     string
	BaseDir       string
	FailOnWarning bool
}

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
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Body    string `xml:",chardata"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

// WriteJUnit writes a deterministic JUnit XML document representing all
// verification findings grouped by package.
func WriteJUnit(w io.Writer, r *Report, opts JUnitOptions) error {
	if r == nil {
		r = New("")
	}
	r.Normalize()

	suiteName := opts.SuiteName
	if suiteName == "" {
		suiteName = "syubil"
	}

	byPkg := make(map[string][]Finding)
	for _, f := range r.Findings {
		pkg := f.Package
		if pkg == "" {
			pkg = suiteName
		}
		byPkg[pkg] = append(byPkg[pkg], f)
	}

	pkgNames := make([]string, 0, len(byPkg))
	for p := range byPkg {
		pkgNames = append(pkgNames, p)
	}
	sort.Strings(pkgNames)

	root := junitTestSuites{
		Name: suiteName,
		Time: fmt.Sprintf("%.6f", r.Summary.ElapsedMs/1000.0),
	}

	for _, pkg := range pkgNames {
		findings := byPkg[pkg]
		ts := junitTestSuite{
			Name: pkg,
		}
		var suiteMs float64
		for _, f := range findings {
			loc := formatLocation(f.File, f.Line, f.Col, opts.BaseDir)
			name := f.RuleID
			if f.Function != "" {
				name = f.RuleID + "/" + f.Function
			}
			if loc != "" {
				name = name + " (" + loc + ")"
			}
			tc := junitTestCase{
				ClassName: pkg,
				Name:      name,
				Time:      fmt.Sprintf("%.6f", f.ElapsedMs/1000.0),
			}
			suiteMs += f.ElapsedMs

			isFail := f.Status == StatusFailed || (opts.FailOnWarning && f.Status == StatusWarning)
			switch {
			case isFail:
				var body strings.Builder
				fmt.Fprintf(&body, "%s: %s", loc, f.Message)
				if f.Contract != "" {
					fmt.Fprintf(&body, "\ncontract: %s", f.Contract)
				}
				if len(f.Counterexample) > 0 {
					fmt.Fprintf(&body, "\ncounterexample: %s", FormatCounterexample(f.Counterexample))
				}
				if f.Suggestion != "" {
					fmt.Fprintf(&body, "\nhint: %s", f.Suggestion)
				}
				tc.Failure = &junitFailure{
					Message: f.Message,
					Type:    f.RuleID,
					Body:    body.String(),
				}
				ts.Failures++
			case f.Status == StatusSkipped:
				tc.Skipped = &junitSkipped{Message: f.Message}
				ts.Skipped++
			}
			ts.TestCases = append(ts.TestCases, tc)
			ts.Tests++
		}
		ts.Time = fmt.Sprintf("%.6f", suiteMs/1000.0)
		root.Suites = append(root.Suites, ts)
		root.Tests += ts.Tests
		root.Failures += ts.Failures
		root.Errors += ts.Errors
		root.Skipped += ts.Skipped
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
