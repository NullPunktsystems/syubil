package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
)

// BaselineEntry records a stable fingerprint of an acknowledged finding so
// legacy repositories can adopt Syubil incrementally with zero noise.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	File        string `json:"file"`
	Function    string `json:"function,omitempty"`
	Message     string `json:"message"`
}

// Baseline is a deterministic JSON snapshot of acknowledged findings.
type Baseline struct {
	Version string          `json:"version"`
	Entries []BaselineEntry `json:"entries"`
}

// FindingFingerprint computes a line-independent stable hash for a finding
// using rule ID, relative POSIX path, function name, and message.
func FindingFingerprint(f Finding, baseDir string) string {
	uri := sarifArtifactURI(f.File, baseDir)
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s", f.RuleID, uri, f.Function, f.Message)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// BuildBaseline constructs a deterministic Baseline from all non-PROVED findings.
func BuildBaseline(r *Report, baseDir string) *Baseline {
	b := &Baseline{Version: "1"}
	if r == nil {
		return b
	}
	r.Normalize()
	seen := make(map[string]struct{})
	for _, f := range r.Findings {
		if f.Status == StatusProved || f.Status == StatusSkipped {
			continue
		}
		fp := FindingFingerprint(f, baseDir)
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		b.Entries = append(b.Entries, BaselineEntry{
			Fingerprint: fp,
			RuleID:      f.RuleID,
			File:        sarifArtifactURI(f.File, baseDir),
			Function:    f.Function,
			Message:     f.Message,
		})
	}
	sort.Slice(b.Entries, func(i, j int) bool {
		if b.Entries[i].File != b.Entries[j].File {
			return b.Entries[i].File < b.Entries[j].File
		}
		if b.Entries[i].RuleID != b.Entries[j].RuleID {
			return b.Entries[i].RuleID < b.Entries[j].RuleID
		}
		return b.Entries[i].Fingerprint < b.Entries[j].Fingerprint
	})
	return b
}

// WriteBaseline encodes a Baseline as formatted deterministic JSON.
func WriteBaseline(w io.Writer, b *Baseline) error {
	if b == nil {
		b = &Baseline{Version: "1"}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

// LoadBaseline reads a Baseline JSON file from disk.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	return &b, nil
}

// FilterBaseline removes findings whose fingerprint matches the baseline and
// returns the number of suppressed findings.
func (r *Report) FilterBaseline(b *Baseline, baseDir string) int {
	if r == nil || b == nil || len(b.Entries) == 0 {
		return 0
	}
	known := make(map[string]struct{}, len(b.Entries))
	for _, e := range b.Entries {
		known[e.Fingerprint] = struct{}{}
	}
	kept := r.Findings[:0]
	suppressed := 0
	for _, f := range r.Findings {
		if f.Status == StatusProved {
			kept = append(kept, f)
			continue
		}
		if _, ok := known[FindingFingerprint(f, baseDir)]; ok {
			suppressed++
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	r.ComputeSummary()
	return suppressed
}
