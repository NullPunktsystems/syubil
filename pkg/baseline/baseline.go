// Package baseline implements Syubil's content-fingerprinted baseline and
// auto-ratchet engine (.syubil-baseline.json). Findings are fingerprinted by
// stable SHA-256 of (RuleID, RelPath, SymbolName, NormalizedLine) so baselines
// survive line-number shifts and formatting tweaks while shrinking automatically
// as legacy debt is resolved.
package baseline

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// DefaultFilename is the canonical baseline file name at a repository root.
	DefaultFilename = ".syubil-baseline.json"
	// SchemaVersion is the current JSON schema version for Baseline files.
	SchemaVersion = 1
)

// Entry represents a single fingerprinted legacy finding stored in a Baseline.
type Entry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Kind        string `json:"kind,omitempty"`
	File        string `json:"file"`
	Symbol      string `json:"symbol,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
}

// Baseline is a deterministic, sorted set of suppressed legacy findings.
type Baseline struct {
	SchemaVersion int     `json:"schema_version"`
	Entries       []Entry `json:"entries"`
}

// FilterResult partitions current findings against a Baseline and reports
// auto-ratchet progress.
type FilterResult struct {
	NewFindings []report.Finding
	Suppressed  []report.Finding
	Resolved    []Entry
	Ratcheted   *Baseline
}

// NormalizeLine trims outer whitespace and collapses internal whitespace runs
// to single spaces so fingerprints remain stable across indentation changes.
func NormalizeLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// NormalizePath converts file into a clean, forward-slash path relative to
// baseDir when possible.
func NormalizePath(baseDir, file string) string {
	if file == "" {
		return ""
	}
	cleaned := filepath.Clean(file)
	if baseDir != "" {
		if rel, err := filepath.Rel(baseDir, cleaned); err == nil && !strings.HasPrefix(rel, "..") {
			cleaned = rel
		}
	}
	return filepath.ToSlash(cleaned)
}

// Fingerprint computes the stable SHA-256 hex fingerprint of a finding from
// (RuleID, RelPath, SymbolName, NormalizedLine).
func Fingerprint(baseDir string, f report.Finding, sourceLine string) string {
	rel := NormalizePath(baseDir, f.File)
	line := sourceLine
	if line == "" {
		line = f.Snippet
	}
	if line == "" {
		line = f.Message
	}
	norm := NormalizeLine(line)

	h := sha256.New()
	h.Write([]byte(f.RuleID))
	h.Write([]byte{0})
	h.Write([]byte(rel))
	h.Write([]byte{0})
	h.Write([]byte(f.Function))
	h.Write([]byte{0})
	h.Write([]byte(norm))
	return hex.EncodeToString(h.Sum(nil))
}

// Build creates a deterministic, sorted Baseline from findings.
// This corresponds to `--update` mode.
func Build(baseDir string, findings []report.Finding) *Baseline {
	cache := newLineCache(baseDir)
	entries := make([]Entry, 0, len(findings))
	for _, f := range findings {
		line := resolveFindingLine(cache, f)
		fp := Fingerprint(baseDir, f, line)
		entries = append(entries, Entry{
			Fingerprint: fp,
			RuleID:      f.RuleID,
			Kind:        f.Kind,
			File:        NormalizePath(baseDir, f.File),
			Symbol:      f.Function,
			Snippet:     NormalizeLine(line),
		})
	}
	b := &Baseline{
		SchemaVersion: SchemaVersion,
		Entries:       entries,
	}
	b.Sort()
	return b
}

// Update creates a fresh Baseline capturing all current findings (`--update`).
func Update(baseDir string, findings []report.Finding) *Baseline {
	return Build(baseDir, findings)
}

// Filter partitions findings into NewFindings (hard-fail CI), Suppressed
// (matched legacy entries), and Resolved (baseline entries no longer triggered),
// and produces a Ratcheted baseline with resolved entries removed.
func Filter(baseDir string, findings []report.Finding, b *Baseline) FilterResult {
	if b == nil || len(b.Entries) == 0 {
		copied := make([]report.Finding, len(findings))
		copy(copied, findings)
		return FilterResult{
			NewFindings: copied,
			Ratcheted:   &Baseline{SchemaVersion: SchemaVersion, Entries: []Entry{}},
		}
	}

	// Track baseline entries by fingerprint with occurrence queues so duplicate
	// findings on different lines are matched 1-to-1.
	byFP := make(map[string][]int, len(b.Entries))
	for i, e := range b.Entries {
		byFP[e.Fingerprint] = append(byFP[e.Fingerprint], i)
	}
	matched := make([]bool, len(b.Entries))

	cache := newLineCache(baseDir)
	var res FilterResult
	for _, f := range findings {
		line := resolveFindingLine(cache, f)
		fp := Fingerprint(baseDir, f, line)
		queue := byFP[fp]
		if len(queue) > 0 {
			idx := queue[0]
			byFP[fp] = queue[1:]
			matched[idx] = true
			res.Suppressed = append(res.Suppressed, f)
		} else {
			res.NewFindings = append(res.NewFindings, f)
		}
	}

	kept := make([]Entry, 0, len(b.Entries))
	for i, e := range b.Entries {
		if matched[i] {
			kept = append(kept, e)
		} else {
			res.Resolved = append(res.Resolved, e)
		}
	}
	res.Ratcheted = &Baseline{
		SchemaVersion: SchemaVersion,
		Entries:       kept,
	}
	res.Ratcheted.Sort()
	sortEntries(res.Resolved)
	return res
}

// Ratchet filters findings against b and returns the shrunken baseline (`--ratchet`)
// that removes resolved entries without adding any new findings.
func Ratchet(baseDir string, findings []report.Finding, b *Baseline) (*Baseline, FilterResult) {
	res := Filter(baseDir, findings, b)
	return res.Ratcheted, res
}

// FormatSummary renders a concise, deterministic one-line baseline summary.
func (r FilterResult) FormatSummary() string {
	status := "PASS"
	if len(r.NewFindings) > 0 {
		status = "FAIL"
	}
	return fmt.Sprintf(
		"baseline %s: %d new, %d suppressed, %d resolved (ratcheted baseline: %d entries)",
		status, len(r.NewFindings), len(r.Suppressed), len(r.Resolved), r.ratchetCount(),
	)
}

func (r FilterResult) ratchetCount() int {
	if r.Ratcheted == nil {
		return 0
	}
	return len(r.Ratcheted.Entries)
}

// Sort sorts Baseline entries deterministically for clean git diffs.
func (b *Baseline) Sort() {
	if b == nil {
		return
	}
	sortEntries(b.Entries)
}

func sortEntries(entries []Entry) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Symbol != b.Symbol {
			return a.Symbol < b.Symbol
		}
		if a.Fingerprint != b.Fingerprint {
			return a.Fingerprint < b.Fingerprint
		}
		return a.Snippet < b.Snippet
	})
}

// Marshal encodes b into deterministic, indented JSON with a trailing newline.
func Marshal(b *Baseline) ([]byte, error) {
	if b == nil {
		b = &Baseline{SchemaVersion: SchemaVersion, Entries: []Entry{}}
	}
	copied := &Baseline{
		SchemaVersion: b.SchemaVersion,
		Entries:       make([]Entry, len(b.Entries)),
	}
	if copied.SchemaVersion == 0 {
		copied.SchemaVersion = SchemaVersion
	}
	copy(copied.Entries, b.Entries)
	copied.Sort()

	data, err := json.MarshalIndent(copied, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("baseline: marshal: %w", err)
	}
	return append(data, '\n'), nil
}

// Parse decodes a JSON Baseline document.
func Parse(data []byte) (*Baseline, error) {
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("baseline: parse: %w", err)
	}
	if b.SchemaVersion == 0 {
		b.SchemaVersion = SchemaVersion
	}
	if b.Entries == nil {
		b.Entries = []Entry{}
	}
	b.Sort()
	return &b, nil
}

// Load reads and parses a Baseline file from disk.
func Load(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: read %s: %w", path, err)
	}
	return Parse(data)
}

// Save writes b deterministically to path.
func Save(path string, b *Baseline) error {
	data, err := Marshal(b)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("baseline: write %s: %w", path, err)
	}
	return nil
}

type lineCache struct {
	baseDir string
	files   map[string][]string
}

func newLineCache(baseDir string) *lineCache {
	return &lineCache{
		baseDir: baseDir,
		files:   make(map[string][]string),
	}
}

func (lc *lineCache) getLine(file string, lineNum int) string {
	if file == "" || lineNum <= 0 {
		return ""
	}
	full := file
	if !filepath.IsAbs(full) && lc.baseDir != "" {
		full = filepath.Join(lc.baseDir, file)
		if rel, err := filepath.Rel(lc.baseDir, full); err != nil || strings.HasPrefix(rel, "..") {
			return ""
		}
	}
	lines, ok := lc.files[full]
	if !ok {
		lines = readAllLines(full)
		lc.files[full] = lines
	}
	if lineNum <= len(lines) {
		return lines[lineNum-1]
	}
	return ""
}

func resolveFindingLine(lc *lineCache, f report.Finding) string {
	if f.Snippet != "" {
		return f.Snippet
	}
	if s := lc.getLine(f.File, f.Line); s != "" {
		return s
	}
	return f.Message
}

func readAllLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines
}
