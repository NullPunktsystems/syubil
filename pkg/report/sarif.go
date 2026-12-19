package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	toolInfoURI  = "https://github.com/NullPunktsystems/syubil"
)

// SARIFOptions configures SARIF 2.1.0 export for GitHub Code Scanning and CI.
type SARIFOptions struct {
	BaseDir       string
	IncludeProved bool
	ToolName      string
	ToolVersion   string
	Indent        bool
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name,omitempty"`
	ShortDescription     sarifMessage      `json:"shortDescription"`
	DefaultConfiguration sarifRuleConfig   `json:"defaultConfiguration"`
	Properties           map[string]any    `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int           `json:"startLine,omitempty"`
	StartColumn int           `json:"startColumn,omitempty"`
	EndLine     int           `json:"endLine,omitempty"`
	EndColumn   int           `json:"endColumn,omitempty"`
	Snippet     *sarifSnippet `json:"snippet,omitempty"`
}

type sarifSnippet struct {
	Text string `json:"text"`
}

// WriteSARIF writes a deterministic SARIF 2.1.0 document compatible with
// GitHub Code Scanning and CI quality gates.
func WriteSARIF(w io.Writer, r *Report, opts SARIFOptions) error {
	if r == nil {
		r = New("")
	}
	r.Normalize()

	toolName := opts.ToolName
	if toolName == "" {
		toolName = "Syubil"
	}
	toolVersion := opts.ToolVersion
	if toolVersion == "" {
		toolVersion = r.Summary.ToolVersion
	}
	if toolVersion == "" {
		toolVersion = "0.1.0"
	}

	ruleMap := make(map[string]sarifRule)
	results := make([]sarifResult, 0, len(r.Findings))

	for _, f := range r.Findings {
		if f.Status == StatusProved && !opts.IncludeProved {
			continue
		}
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "SYUBIL-CHECK"
		}
		level := sarifLevel(f)
		if _, exists := ruleMap[ruleID]; !exists {
			ruleMap[ruleID] = buildSARIFRule(ruleID, f.Kind, level)
		}

		msg := f.Message
		if f.Contract != "" {
			msg = fmt.Sprintf("[%s] %s", f.Contract, msg)
		}
		if len(f.Counterexample) > 0 {
			msg += " (counterexample: " + FormatCounterexample(f.Counterexample) + ")"
		}
		if f.Suggestion != "" {
			msg += " Hint: " + f.Suggestion
		}

		uri := sarifArtifactURI(f.File, opts.BaseDir)
		var locs []sarifLocation
		if uri != "" {
			pl := sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			}
			if f.Line > 0 {
				reg := &sarifRegion{
					StartLine:   f.Line,
					StartColumn: f.Col,
					EndLine:     f.EndLine,
					EndColumn:   f.EndCol,
				}
				if f.Snippet != "" {
					reg.Snippet = &sarifSnippet{Text: f.Snippet}
				}
				pl.Region = reg
			}
			locs = []sarifLocation{{PhysicalLocation: pl}}
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: locs,
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": fingerprintFinding(ruleID, uri, f.Function, f.Line, f.Message),
			},
		})
	}

	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)

	rules := make([]sarifRule, len(ruleIDs))
	for i, id := range ruleIDs {
		rules[i] = ruleMap[id]
	}

	doc := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           toolName,
						InformationURI: toolInfoURI,
						Version:        toolVersion,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if opts.Indent {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(doc)
}

func sarifLevel(f Finding) string {
	switch f.Severity {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	case SeverityNote:
		return "note"
	}
	switch f.Status {
	case StatusFailed:
		return "error"
	case StatusWarning:
		return "warning"
	default:
		return "note"
	}
}

func buildSARIFRule(ruleID, kind, level string) sarifRule {
	desc := ruleDescriptions[ruleID]
	if desc == "" {
		if kind != "" {
			desc = "Syubil static verification check (" + kind + ")"
		} else {
			desc = "Syubil static verification check"
		}
	}
	return sarifRule{
		ID:               ruleID,
		Name:             ruleID,
		ShortDescription: sarifMessage{Text: desc},
		DefaultConfiguration: sarifRuleConfig{
			Level: level,
		},
		Properties: map[string]any{
			"tags": []string{"correctness", "formal-verification", "syubil"},
		},
	}
}

// RuleDescription returns the canonical short description for a Syubil rule ID.
func RuleDescription(ruleID string) string {
	return ruleDescriptions[strings.ToUpper(strings.TrimSpace(ruleID))]
}

var ruleDescriptions = map[string]string{
	"SYUBIL001":       "Potential division or modulo by zero without a provable non-zero guard",
	"SYUBIL002":       "Potential math domain error (NaN) on math.Sqrt, math.Log, math.Acos, or math.Asin",
	"SYUBIL003":       "Potential NaN bypass in floating-point clamp without math.IsNaN guard",
	"SYUBIL004":       "Potential slice or array index out of bounds without length guard",
	"SYUBIL005":       "Potential nil pointer dereference without nil check",
	"SYUBIL006":       "Potential resource, context cancel, ticker, or goroutine leak",
	"SYUBIL007":       "Unsafe slice length/alignment overflow or backing-array aliasing on append",
	"SYUBIL008":       "Flaky wall-clock sleep or latency assertion in non-benchmark test",
	"SYUBIL009":       "Integer overflow in allocation size or unbounded io.ReadAll on untrusted stream",
	"SYUBIL010":       "Panic-prone unchecked type assertion, nil map write, or ignored Close/Write error",
	"SYUBIL011":       "Heap allocation inside function annotated with //syubil:no_alloc",
	"SYUBIL012":       "Path traversal or os.Lstat-to-Open TOCTOU race without containment / O_NOFOLLOW",
	"SYUBIL013":       "Command, SQL, or HTML template injection from untrusted variable",
	"SYUBIL014":       "Weak cryptography, insecure TLS, or non-constant-time secret comparison",
	"SYUBIL015":       "Network or HTTP DoS trap (missing Client.Timeout or Server.ReadHeaderTimeout)",
	"SYUBIL016":       "Hardcoded secret, private key PEM block, or high-entropy API key",
	"SYUBIL017":       "Unsynchronized concurrent access to shared field or package global",
	"SYUBIL018":       "WaitGroup or channel misuse (wg.Add inside goroutine, deadlock, double close)",
	"SYUBIL019":       "Copy of sync lock by value or defer mu.Unlock() inside a loop",
	"SYUBIL020":       "Timer or handle leak (time.After in loop, unclosed sql.Rows/Response.Body/File)",
	"SYUBIL021":       "Accidental O(N^2) or hot-loop allocation trap (string +=, regexp, format, nested linear scan)",
	"SYUBIL022":       "Go production hygiene defect (broken %w error wrap, dropped context.Context, defer in loop)",
	"SYUBIL023":       "SMT-proved unreachable branch, tautological/contradictory guard, or dead store",
	"SYUBIL024":       "Architecture DAG, layer boundary, forbidden import, or go.mod replace violation",
	"SYUBIL025":       "Unsynchronized shared-memory data race or WaitGroup.Add inside spawned goroutine",
	"SYUBIL026":       "Avoidable hot-loop heap allocation or //syubil:zero_alloc contract violation",
	"SYUBIL027":       "Crypto or secret hygiene defect (weak algo, math/rand secret, timing compare, insecure TLS, constant GCM nonce)",
	"SYUBIL028":       "Go public API breaking change between versions (removed export, changed signature/field/interface)",
	"SYUBIL029":       "SQL injection or DB resource leak (missing rows.Close, rows.Err, or tx.Rollback)",
	"SYUBIL030":       "HTTP/network hardening defect (missing timeouts, unbounded body read, unclosed resp.Body)",
	"SYUBIL031":       "Supply-chain or module hygiene defect (local replace, unallowlisted CGO/unsafe/linkname, deprecated import, go.sum integrity)",
	"SYUBIL-CONTRACT": "Formal contract obligation (requires/ensures/safety invariant)",
	"SYUBIL-DEADLOCK": "Potential mutex re-entrancy, lock-order cycle, or lock leak",
}

func sarifArtifactURI(file, baseDir string) string {
	if file == "" {
		return ""
	}
	if baseDir != "" {
		if rel, err := filepath.Rel(baseDir, file); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(file)
}

func fingerprintFinding(ruleID, uri, fn string, line int, msg string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%d|%s", ruleID, uri, fn, line, msg)
	return hex.EncodeToString(h.Sum(nil))[:16]
}
