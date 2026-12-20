// Package explain provides Syubil's structured rule documentation, root-cause
// analysis, mathematical proof-trace descriptions, CWE mappings, and minimal
// fix examples for all SYUBIL001..SYUBIL034 rules.
package explain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// RuleDoc describes a single Syubil diagnostic rule in full detail.
type RuleDoc struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Category        string `json:"category"`
	DefaultSeverity string `json:"default_severity"`
	CWE             string `json:"cwe,omitempty"`
	Summary         string `json:"summary"`
	RootCause       string `json:"root_cause"`
	ProofTrace      string `json:"proof_trace"`
	BadExample      string `json:"bad_example"`
	GoodExample     string `json:"good_example"`
	MinimalFix      string `json:"minimal_fix"`
	ContractHint    string `json:"contract_hint,omitempty"`
}

var catalog = map[string]RuleDoc{}

func register(doc RuleDoc) {
	catalog[doc.ID] = doc
}

// NormalizeRuleID canonicalizes user input such as "SYUBIL001", "syubil003",
// "003", or "3" into "SYUBIL003".
func NormalizeRuleID(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "SYUBIL") {
		numStr := strings.TrimPrefix(s, "SYUBIL")
		if n, err := strconv.Atoi(numStr); err == nil && n > 0 {
			return fmt.Sprintf("SYUBIL%03d", n)
		}
		return s
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return fmt.Sprintf("SYUBIL%03d", n)
	}
	return s
}

// Lookup returns the RuleDoc for ruleID (case-insensitive; accepts "SYUBIL001",
// "syubil1", or "1").
func Lookup(ruleID string) (RuleDoc, bool) {
	doc, ok := catalog[NormalizeRuleID(ruleID)]
	return doc, ok
}

// Count returns the total number of documented Syubil rules.
func Count() int {
	return len(catalog)
}

// All returns all registered rules sorted by rule ID (SYUBIL001..SYUBIL034).
func All() []RuleDoc {
	out := make([]RuleDoc, 0, len(catalog))
	for _, doc := range catalog {
		out = append(out, doc)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// FormatTerminal renders a structured, readable terminal explanation for doc.
func FormatTerminal(doc RuleDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", doc.ID, doc.Title)
	meta := fmt.Sprintf("Category: %s | Default Severity: %s", doc.Category, doc.DefaultSeverity)
	if doc.CWE != "" {
		meta += " | " + doc.CWE
	}
	fmt.Fprintf(&b, "%s\n", meta)
	fmt.Fprintf(&b, "%s\n\n", strings.Repeat("-", 72))

	fmt.Fprintf(&b, "SUMMARY\n  %s\n\n", doc.Summary)
	fmt.Fprintf(&b, "ROOT CAUSE\n  %s\n\n", doc.RootCause)
	fmt.Fprintf(&b, "MATHEMATICAL PROOF TRACE\n  %s\n\n", doc.ProofTrace)

	fmt.Fprintf(&b, "BAD EXAMPLE\n")
	for _, line := range strings.Split(strings.TrimSpace(doc.BadExample), "\n") {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	b.WriteString("\nGOOD EXAMPLE\n")
	for _, line := range strings.Split(strings.TrimSpace(doc.GoodExample), "\n") {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	fmt.Fprintf(&b, "\nMINIMAL FIX\n  %s\n", doc.MinimalFix)
	if doc.ContractHint != "" {
		fmt.Fprintf(&b, "\nCONTRACT HINT\n  %s\n", doc.ContractHint)
	}
	return b.String()
}

// FormatJSON renders doc as pretty-printed JSON.
func FormatJSON(doc RuleDoc) ([]byte, error) {
	return json.MarshalIndent(doc, "", "  ")
}

// FormatListTerminal renders a compact catalog index of all Syubil rules.
func FormatListTerminal() string {
	var b strings.Builder
	b.WriteString("Syubil Rule Catalog (SYUBIL001..SYUBIL034)\n")
	b.WriteString(strings.Repeat("-", 72) + "\n")
	for _, doc := range All() {
		fmt.Fprintf(&b, "%-10s [%-12s %-7s] %s\n", doc.ID, doc.Category, doc.DefaultSeverity, doc.Title)
	}
	return b.String()
}

// FormatListJSON renders all documented rules as a pretty-printed JSON array.
func FormatListJSON() ([]byte, error) {
	return json.MarshalIndent(All(), "", "  ")
}
