// SPDX-License-Identifier: Apache-2.0

package fixer

import (
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestPlanFileV010Autofixes(t *testing.T) {
	src := `package demo

import (
	"bytes"
	"net/http"
	"strings"
)

func trimDemo(s string, b []byte) (string, []byte) {
	s = strings.TrimLeft(s, "prefix_")
	b = bytes.TrimRight(b, ".json")
	s = s
	return s, b
}

func handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
	w.WriteHeader(http.StatusOK)
}
`
	findings := []report.Finding{
		{RuleID: "SYUBIL039", Kind: "trim_cutset", Line: 10},
		{RuleID: "SYUBIL039", Kind: "trim_cutset", Line: 11},
		{RuleID: "SYUBIL037", Kind: "self_assign", Line: 12},
		{RuleID: "SYUBIL039", Kind: "http_error_no_return", Line: 18},
	}

	patch, err := PlanFile("demo.go", "demo.go", []byte(src), findings, Options{})
	if err != nil {
		t.Fatalf("PlanFile: %v", err)
	}
	if patch == nil {
		t.Fatal("expected non-nil patch")
	}
	updated := string(patch.Updated)
	if !strings.Contains(updated, `strings.TrimPrefix(s, "prefix_")`) {
		t.Errorf("expected strings.TrimPrefix fix:\n%s", updated)
	}
	if !strings.Contains(updated, `bytes.TrimSuffix(b, []byte(".json"))`) {
		t.Errorf("expected bytes.TrimSuffix fix:\n%s", updated)
	}
	if strings.Contains(updated, "\ts = s\n") {
		t.Errorf("expected redundant self-assignment removed:\n%s", updated)
	}
	if !strings.Contains(updated, "http.Error(w, \"method not allowed\", http.StatusMethodNotAllowed)\n\t\treturn") {
		t.Errorf("expected return inserted after http.Error:\n%s", updated)
	}
	if len(patch.Fixes) != 4 {
		t.Fatalf("expected 4 applied fixes, got %d: %+v", len(patch.Fixes), patch.Fixes)
	}
}
