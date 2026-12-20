package explain

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestAll40RulesCompleteAndFormatted(t *testing.T) {
	if got := Count(); got != 40 {
		t.Fatalf("expected 40 documented rules (SYUBIL001..SYUBIL040), got %d", got)
	}
	all := All()
	if len(all) != 40 {
		t.Fatalf("All() len = %d, want 40", len(all))
	}

	for i := 1; i <= 40; i++ {
		wantID := fmt.Sprintf("SYUBIL%03d", i)
		if all[i-1].ID != wantID {
			t.Errorf("All()[%d].ID = %q, want %q", i-1, all[i-1].ID, wantID)
		}
		doc, ok := Lookup(wantID)
		if !ok {
			t.Errorf("Lookup(%q) returned false", wantID)
			continue
		}
		if doc.Title == "" || doc.Category == "" || doc.DefaultSeverity == "" ||
			doc.Summary == "" || doc.RootCause == "" || doc.ProofTrace == "" ||
			doc.BadExample == "" || doc.GoodExample == "" || doc.MinimalFix == "" {
			t.Errorf("%s has empty required documentation field", wantID)
		}
		term := FormatTerminal(doc)
		if !strings.Contains(term, wantID) || !strings.Contains(term, "MATHEMATICAL PROOF TRACE") {
			t.Errorf("FormatTerminal(%s) missing expected sections", wantID)
		}
		if strings.Contains(term, "\u2014") {
			t.Errorf("FormatTerminal(%s) contains forbidden em-dash", wantID)
		}
		rawJSON, err := FormatJSON(doc)
		if err != nil {
			t.Errorf("FormatJSON(%s) error: %v", wantID, err)
			continue
		}
		var roundTrip RuleDoc
		if err := json.Unmarshal(rawJSON, &roundTrip); err != nil {
			t.Errorf("json.Unmarshal(%s) error: %v", wantID, err)
		}
		if roundTrip.ID != wantID {
			t.Errorf("JSON round-trip ID = %q, want %q", roundTrip.ID, wantID)
		}
	}
}

func TestNormalizeAndLookupVariants(t *testing.T) {
	cases := map[string]string{
		"SYUBIL003": "SYUBIL003",
		"syubil003": "SYUBIL003",
		"syubil3":   "SYUBIL003",
		"003":       "SYUBIL003",
		"3":         "SYUBIL003",
		"26":        "SYUBIL026",
		"syubil026": "SYUBIL026",
		"27":        "SYUBIL027",
		"30":        "SYUBIL030",
		"syubil030": "SYUBIL030",
		"31":        "SYUBIL031",
		"syubil031": "SYUBIL031",
		"32":        "SYUBIL032",
		"syubil032": "SYUBIL032",
		"33":        "SYUBIL033",
		"syubil033": "SYUBIL033",
		"34":        "SYUBIL034",
		"syubil034": "SYUBIL034",
		"35":        "SYUBIL035",
		"syubil035": "SYUBIL035",
		"36":        "SYUBIL036",
		"syubil036": "SYUBIL036",
		"37":        "SYUBIL037",
		"syubil037": "SYUBIL037",
		"38":        "SYUBIL038",
		"syubil038": "SYUBIL038",
		"39":        "SYUBIL039",
		"syubil039": "SYUBIL039",
		"40":        "SYUBIL040",
		"syubil040": "SYUBIL040",
	}
	for in, want := range cases {
		doc, ok := Lookup(in)
		if !ok || doc.ID != want {
			t.Errorf("Lookup(%q) = (%q, %v), want (%q, true)", in, doc.ID, ok, want)
		}
	}
	if _, ok := Lookup("SYUBIL999"); ok {
		t.Error("Lookup(SYUBIL999) unexpectedly succeeded")
	}

	listTerm := FormatListTerminal()
	if !strings.Contains(listTerm, "SYUBIL001") || !strings.Contains(listTerm, "SYUBIL040") {
		t.Error("FormatListTerminal missing boundary rules")
	}
	listJSON, err := FormatListJSON()
	if err != nil {
		t.Fatalf("FormatListJSON: %v", err)
	}
	var parsed []RuleDoc
	if err := json.Unmarshal(listJSON, &parsed); err != nil || len(parsed) != 40 {
		t.Fatalf("FormatListJSON round-trip failed: len=%d err=%v", len(parsed), err)
	}
}

func TestExplainConcurrentReads(t *testing.T) {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 1; i <= 40; i++ {
				doc, ok := Lookup(fmt.Sprintf("%d", i))
				if !ok {
					t.Errorf("goroutine %d failed lookup %d", id, i)
				}
				_ = FormatTerminal(doc)
			}
		}(g)
	}
	wg.Wait()
}
