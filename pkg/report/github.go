package report

import (
	"fmt"
	"io"
	"strings"
)

// WriteGitHubActions emits GitHub Actions workflow command annotations
// (`::error ...::...` and `::warning ...::...`) for all non-PROVED findings.
func WriteGitHubActions(w io.Writer, r *Report, baseDir string) error {
	if r == nil {
		return nil
	}
	r.Normalize()

	var b strings.Builder
	for _, f := range r.Findings {
		if f.Status == StatusProved || f.Status == StatusSkipped {
			continue
		}
		level := "warning"
		if f.Status == StatusFailed || f.Severity == SeverityError {
			level = "error"
		} else if f.Severity == SeverityNote {
			level = "notice"
		}

		uri := sarifArtifactURI(f.File, baseDir)
		title := f.RuleID
		if f.Function != "" {
			if title != "" {
				title += " " + f.Function
			} else {
				title = f.Function
			}
		}

		msg := f.Message
		if len(f.Counterexample) > 0 {
			msg += " (counterexample: " + FormatCounterexample(f.Counterexample) + ")"
		}
		if f.Suggestion != "" {
			msg += " Hint: " + f.Suggestion
		}

		var props []string
		if uri != "" {
			props = append(props, "file="+escapeGHAProp(uri))
		}
		if f.Line > 0 {
			props = append(props, fmt.Sprintf("line=%d", f.Line))
		}
		if f.Col > 0 {
			props = append(props, fmt.Sprintf("col=%d", f.Col))
		}
		if title != "" {
			props = append(props, "title="+escapeGHAProp(title))
		}

		if len(props) > 0 {
			fmt.Fprintf(&b, "::%s %s::%s\n", level, strings.Join(props, ","), escapeGHAData(msg))
		} else {
			fmt.Fprintf(&b, "::%s::%s\n", level, escapeGHAData(msg))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func escapeGHAData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func escapeGHAProp(s string) string {
	s = escapeGHAData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	s = strings.ReplaceAll(s, ",", "%2C")
	return s
}
