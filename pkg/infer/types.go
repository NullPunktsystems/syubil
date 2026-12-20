// Package infer scans Go packages to automatically infer candidate //syubil:*
// formal contracts and detect unguarded NaN, division-by-zero, math-domain,
// out-of-bounds, and nil-dereference hazards without manual annotations.
package infer

import (
	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

// Confidence expresses how strongly the AST supports an inferred contract.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// HazardKind categorizes an unguarded static safety hazard.
type HazardKind string

const (
	HazardDivZero    HazardKind = "div_zero"
	HazardMathDomain HazardKind = "math_domain"
	HazardNaNClamp   HazardKind = "nan_clamp"
	HazardOOB        HazardKind = "oob"
	HazardNilDeref   HazardKind = "nil_deref"
)

// RuleID returns the canonical Syubil rule identifier for a hazard kind.
func (k HazardKind) RuleID() string {
	switch k {
	case HazardDivZero:
		return "SYUBIL001"
	case HazardMathDomain:
		return "SYUBIL002"
	case HazardNaNClamp:
		return "SYUBIL003"
	case HazardOOB:
		return "SYUBIL004"
	case HazardNilDeref:
		return "SYUBIL005"
	default:
		return "SYUBIL000"
	}
}

// Options configures package scanning and contract inference.
type Options struct {
	IncludeTests bool
	Workers      int
}

// CandidateContract is a single inferred //syubil:* directive ready to paste
// above a Go function declaration.
type CandidateContract struct {
	Directive  string                 `json:"directive"`
	Kind       contract.DirectiveKind `json:"kind"`
	Confidence Confidence             `json:"confidence"`
	Reason     string                 `json:"reason"`
}

// Hazard describes a potentially unsafe unguarded operation discovered without
// manual contract annotations.
type Hazard struct {
	RuleID     string          `json:"rule_id"`
	Kind       HazardKind      `json:"kind"`
	Severity   report.Severity `json:"severity"`
	Package    string          `json:"package"`
	Function   string          `json:"function"`
	File       string          `json:"file"`
	Line       int             `json:"line"`
	Col        int             `json:"col"`
	Message    string          `json:"message"`
	Suggestion string          `json:"suggestion,omitempty"`
	Snippet    string          `json:"snippet,omitempty"`
}

// Interval represents an inferred closed numeric bound [Min, Max].
type Interval struct {
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	HasMin bool    `json:"has_min"`
	HasMax bool    `json:"has_max"`
}

// LenRel expresses an inferred slice-length relationship on a function return value.
// When ParamIndex >= 0 and Op == "==", len(ret[RetIndex]) == len(param[ParamIndex]).
// When ParamIndex < 0 and Op == ">=", len(ret[RetIndex]) >= Const.
type LenRel struct {
	RetIndex   int    `json:"ret_index"`
	ParamIndex int    `json:"param_index"`
	Op         string `json:"op"`
	Const      int    `json:"const,omitempty"`
}

// FuncSummary holds inferred contracts, interprocedural call-graph facts, and
// hazards for a single Go function.
type FuncSummary struct {
	Key                   string              `json:"key,omitempty"`
	Package               string              `json:"package"`
	Function              string              `json:"function"`
	RecvType              string              `json:"recv_type,omitempty"`
	File                  string              `json:"file"`
	Line                  int                 `json:"line"`
	ExistingContracts     []string            `json:"existing_contracts,omitempty"`
	Candidates            []CandidateContract `json:"candidates,omitempty"`
	Hazards               []Hazard            `json:"hazards,omitempty"`
	NonNilReturns         []int               `json:"non_nil_returns,omitempty"`
	NilOnError            bool                `json:"nil_on_error,omitempty"`
	MayReturnNilOnNilErr  bool                `json:"may_return_nil_on_nil_err,omitempty"`
	FiniteReturns         []int               `json:"finite_returns,omitempty"`
	ReturnBounds          map[int]Interval    `json:"return_bounds,omitempty"`
	RequiresNonNilParams  []int               `json:"requires_non_nil_params,omitempty"`
	RequiresNonZeroParams []int               `json:"requires_non_zero_params,omitempty"`
	SliceLenRelations     []LenRel            `json:"slice_len_relations,omitempty"`
	MayPanic              bool                `json:"may_panic,omitempty"`
	// Call-chain provenance maps param index -> chain of callee keys (e.g. ["pkg.B", "pkg.C"]).
	NonNilParamChains  map[int][]string `json:"-"`
	NonZeroParamChains map[int][]string `json:"-"`
}

// Result aggregates inferred contracts and detected hazards across all scanned files.
type Result struct {
	Packages   int           `json:"packages"`
	Files      int           `json:"files"`
	Functions  int           `json:"functions"`
	Candidates int           `json:"candidates"`
	ElapsedMs  float64       `json:"elapsed_ms"`
	Summaries  []FuncSummary `json:"summaries"`
	Hazards    []Hazard      `json:"hazards"`
}

// ToReport converts all discovered hazards into a unified report.Report
// suitable for terminal, JSON, and SARIF 2.1.0 output.
func (r *Result) ToReport(toolVersion string) *report.Report {
	rep := report.New(toolVersion)
	rep.Summary.Packages = r.Packages
	rep.Summary.Functions = r.Functions
	rep.Summary.ElapsedMs = r.ElapsedMs
	for _, h := range r.Hazards {
		status := report.StatusWarning
		if h.Severity == report.SeverityError {
			status = report.StatusFailed
		}
		rep.Add(report.Finding{
			RuleID:     h.RuleID,
			Kind:       string(h.Kind),
			Status:     status,
			Severity:   h.Severity,
			Package:    h.Package,
			Function:   h.Function,
			File:       h.File,
			Line:       h.Line,
			Col:        h.Col,
			Message:    h.Message,
			Suggestion: h.Suggestion,
			Snippet:    h.Snippet,
		})
	}
	rep.Normalize()
	return rep
}
