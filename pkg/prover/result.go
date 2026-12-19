// Package prover implements Syubil's path-sensitive static formal contract
// verifier over Go packages using go/parser, go/types, and pkg/domain.
package prover

import (
	"fmt"
	"time"
)

// Finding describes a single verification failure or contract syntax error.
type Finding struct {
	File           string `json:"file"`
	Line           int    `json:"line"`
	Col            int    `json:"col,omitempty"`
	FuncName       string `json:"func"`
	Kind           string `json:"kind"`
	Message        string `json:"message"`
	Counterexample string `json:"counterexample,omitempty"`
}

// String formats the finding in standard compiler/linter diagnostic format.
func (f Finding) String() string {
	loc := f.File
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	base := fmt.Sprintf("FAIL %s: %s [%s]: %s", loc, f.FuncName, f.Kind, f.Message)
	if f.Counterexample != "" {
		base += fmt.Sprintf(" (counterexample: %s)", f.Counterexample)
	}
	return base
}

// FuncResult holds the verification outcome for a single contracted function.
type FuncResult struct {
	FuncName string        `json:"func"`
	File     string        `json:"file"`
	Line     int           `json:"line"`
	Proved   bool          `json:"proved"`
	Checks   int           `json:"checks"`
	Findings []Finding     `json:"findings,omitempty"`
	Duration time.Duration `json:"duration_ns"`
}

// PackageResult holds verification outcomes for one Go package.
type PackageResult struct {
	PkgPath   string        `json:"package"`
	Dir       string        `json:"dir"`
	Functions []FuncResult  `json:"functions"`
	Duration  time.Duration `json:"duration_ns"`
}

// Report aggregates verification results across all analyzed packages.
type Report struct {
	Packages        []PackageResult `json:"packages"`
	TotalContracts  int             `json:"total_contracts"`
	ProvedContracts int             `json:"proved_contracts"`
	FailedContracts int             `json:"failed_contracts"`
	Duration        time.Duration   `json:"duration_ns"`
}

// OK reports whether every verified contract succeeded with zero findings.
func (r *Report) OK() bool {
	return r != nil && r.FailedContracts == 0 && len(r.Findings()) == 0
}

// Findings returns all findings across all packages in deterministic order.
func (r *Report) Findings() []Finding {
	if r == nil {
		return nil
	}
	var out []Finding
	for _, p := range r.Packages {
		for _, fn := range p.Functions {
			out = append(out, fn.Findings...)
		}
	}
	return out
}
