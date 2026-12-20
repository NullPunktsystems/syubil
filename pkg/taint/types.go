// Package taint implements a fast, pure-Go inter-procedural taint analysis
// engine backed by an intra-package callgraph and function summaries.
//
// It tracks untrusted inputs (HTTP request parameters, headers, URL paths,
// environment variables, CLI args, and untrusted helper return values) across
// helper function calls into security-critical sinks:
//   - Path traversal / filesystem I/O (SYUBIL012): filepath.Join, os.Open,
//     os.ReadFile, os.WriteFile, os.Create, os.OpenFile, os.Remove, http.ServeFile
//   - Command injection (SYUBIL013): os/exec.Command, os/exec.CommandContext
//   - SQL injection (SYUBIL013): db.Query/QueryRow/Exec/Prepare (+Context)
//   - HTML/XSS injection (SYUBIL013): html/template.HTML/JS/URL/CSS/HTMLAttr
//
// Real sanitizers clear the corresponding taint bits so cross-function checks
// maintain near-zero false positives:
//   - Path: filepath.Rel + boundary check, filepath.IsLocal, filepath.Base,
//     os.OpenRoot, O_NOFOLLOW (for symlink TOCTOU)
//   - Numeric: strconv.Atoi, ParseInt, ParseUint, ParseFloat, ParseBool
//   - HTML: html.EscapeString, template.HTMLEscapeString, url.QueryEscape/PathEscape
package taint

import (
	"go/token"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// SinkKind classifies the security sink reached by tainted data.
type SinkKind uint8

const (
	SinkNone SinkKind = iota
	SinkPathTraversal
	SinkCommand
	SinkSQL
	SinkHTML
)

// String returns the canonical sub-kind name matching pkg/security findings.
func (s SinkKind) String() string {
	switch s {
	case SinkPathTraversal:
		return "path_traversal"
	case SinkCommand:
		return "command_injection"
	case SinkSQL:
		return "sql_injection"
	case SinkHTML:
		return "html_injection"
	default:
		return "unknown"
	}
}

// RuleID returns the SYUBIL rule identifier for this sink kind.
func (s SinkKind) RuleID() string {
	switch s {
	case SinkPathTraversal:
		return "SYUBIL012"
	case SinkCommand, SinkSQL, SinkHTML:
		return "SYUBIL013"
	default:
		return ""
	}
}

// SanitizerMask is a bitmask of sink categories that a value has been
// sanitized against.
type SanitizerMask uint8

const (
	SanitizeNone SanitizerMask = 0
	SanitizePath SanitizerMask = 1 << iota
	SanitizeCommand
	SanitizeSQL
	SanitizeHTML
	SanitizeSymlink
	SanitizeAll SanitizerMask = SanitizePath | SanitizeCommand | SanitizeSQL | SanitizeHTML | SanitizeSymlink
)

// Blocks reports whether mask sanitizes data for sink.
func (m SanitizerMask) Blocks(sink SinkKind) bool {
	switch sink {
	case SinkPathTraversal:
		return m&SanitizePath != 0
	case SinkCommand:
		return m&SanitizeCommand != 0
	case SinkSQL:
		return m&SanitizeSQL != 0
	case SinkHTML:
		return m&SanitizeHTML != 0
	default:
		return false
	}
}

// Flow describes a concrete source-to-sink taint flow, potentially crossing
// multiple helper functions in the callgraph.
type Flow struct {
	SinkKind   SinkKind
	RuleID     string
	SubKind    string
	Package    string
	SourceFunc string
	SourceExpr string
	SinkFunc   string
	SinkCall   string
	Chain      []string
	Pos        token.Pos
	File       string
	Line       int
	Col        int
	FromHTTP   bool
	Message    string
	Suggestion string
}

// ToFinding converts a Flow into a unified report.Finding.
func (f Flow) ToFinding() report.Finding {
	return report.Finding{
		RuleID:     f.RuleID,
		Kind:       f.SubKind,
		Status:     report.StatusFailed,
		Severity:   report.SeverityError,
		Package:    f.Package,
		Function:   f.SourceFunc,
		File:       f.File,
		Line:       f.Line,
		Col:        f.Col,
		Message:    f.Message,
		Suggestion: f.Suggestion,
	}
}

// CustomSink configures a user-defined taint sink pattern and its category.
type CustomSink struct {
	Pattern string
	Kind    SinkKind
}

// Options configures custom taint sources, sinks, and sanitizers.
type Options struct {
	CustomSources    []string
	CustomSinks      []CustomSink
	CustomSanitizers []string
}

// Result holds all inter-procedural taint flows and discovered function
// summaries for an analyzed Go package.
type Result struct {
	Flows         []Flow
	Sanitizers    map[string]SanitizerMask // funcName -> sink categories sanitized on return/validation
	CallGraphSize int
}

// paramSink records that parameter index flows into a sink (directly or via
// callee helpers) unless blocked by SanitizerMask.
type paramSink struct {
	SinkKind   SinkKind
	SinkFunc   string
	SinkCall   string
	SinkPos    token.Pos
	Chain      []string
	NeedsJoin  bool // true if parameter flows straight into file IO without Join (only flag when caller joins or passes HTTP taint)
	HasJoin    bool // true if filepath.Join happened inside this function or a callee
	Suggestion string
}

// funcSummary captures the inter-procedural taint behavior of a single function.
type funcSummary struct {
	key            string
	displayName    string
	paramNames     []string
	returnsUntrust bool                    // function creates & returns untrusted data (e.g. from r.URL.Query().Get)
	returnFrom     map[int]bool            // paramIdx -> flows to return value
	returnSan      SanitizerMask           // sanitizer applied to returned value
	validatesParam map[int]SanitizerMask   // paramIdx -> validated when function returns nil error / true
	paramSinks     map[int][]paramSink     // paramIdx -> sinks reached
}
