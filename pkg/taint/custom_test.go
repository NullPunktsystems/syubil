// SPDX-License-Identifier: Apache-2.0

package taint

import "testing"

func TestCustomSourcesSinksAndSanitizers(t *testing.T) {
	t.Parallel()

	src := `package app
func runQuery(q string) {
	db.RawExec(q)
}
func handleBad() {
	in := readExternalInput()
	runQuery(in)
}
func handleGood() {
	in := readExternalInput()
	clean := sanitizeQuery(in)
	runQuery(clean)
}
`
	opts := Options{
		CustomSources:    []string{"readExternalInput"},
		CustomSinks:      []CustomSink{{Pattern: "db.RawExec", Kind: SinkSQL}},
		CustomSanitizers: []string{"sanitizeQuery"},
	}

	res, err := AnalyzeSourcesWithOptions("app", map[string]string{"app.go": src}, opts)
	if err != nil {
		t.Fatalf("AnalyzeSourcesWithOptions: %v", err)
	}
	if len(res.Flows) != 1 {
		t.Fatalf("expected 1 flow (only handleBad), got %d: %+v", len(res.Flows), res.Flows)
	}
	if res.Flows[0].SourceFunc != "handleBad" {
		t.Errorf("SourceFunc = %q, want handleBad", res.Flows[0].SourceFunc)
	}
	if res.Flows[0].SinkKind != SinkSQL {
		t.Errorf("SinkKind = %v, want SinkSQL", res.Flows[0].SinkKind)
	}
}
