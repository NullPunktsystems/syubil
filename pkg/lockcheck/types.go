// Package lockcheck implements a static Go AST and callgraph deadlock prover
// over sync.Mutex and sync.RWMutex. It proves:
//  1. Zero re-entrant Lock/RLock deadlocks (intra- and inter-procedural),
//  2. Zero AB/BA (and k-way) lock-order inversion cycles across functions, and
//  3. Zero leaked locks on early returns or unlocked branches (and mismatched unlocks).
package lockcheck

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// FindingKind classifies a static concurrency/deadlock hazard.
type FindingKind string

const (
	KindReentrantLock    FindingKind = "reentrant_lock"
	KindLockOrderCycle   FindingKind = "lock_order_cycle"
	KindLeakedLock       FindingKind = "leaked_lock"
	KindMismatchedUnlock FindingKind = "mismatched_unlock"
)

// LockMode distinguishes exclusive write locks from shared read locks.
type LockMode int

const (
	ModeWrite LockMode = iota
	ModeRead
)

func (m LockMode) String() string {
	if m == ModeRead {
		return "RLock"
	}
	return "Lock"
}

// LockID canonically identifies a mutex across functions and methods.
type LockID struct {
	Key     string // e.g. "pkg.Cache.mu" or "pkg.globalMu"
	Display string // human-readable name, e.g. "Cache.mu"
	IsRW    bool
}

// TraceStep records one step in a call chain or lock-order cycle.
type TraceStep struct {
	FuncName string
	File     string
	Line     int
	Action   string
}

func (s TraceStep) String() string {
	if s.File != "" && s.Line > 0 {
		return fmt.Sprintf("%s (%s:%d): %s", s.FuncName, s.File, s.Line, s.Action)
	}
	return fmt.Sprintf("%s: %s", s.FuncName, s.Action)
}

// Finding is a single proven deadlock or lock-leak hazard.
type Finding struct {
	Kind     FindingKind
	File     string
	Line     int
	Col      int
	FuncName string
	Lock     LockID
	Message  string
	Trace    []TraceStep
}

func (f Finding) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "FAIL [%s] %s:%d (%s): %s", f.Kind, f.File, f.Line, f.FuncName, f.Message)
	for _, step := range f.Trace {
		fmt.Fprintf(&b, "\n    -> %s", step.String())
	}
	return b.String()
}

// Report summarizes a lockcheck verification run.
type Report struct {
	Packages      int
	Functions     int
	LocksAnalyzed int
	Findings      []Finding
	Duration      time.Duration
}

// Proved returns true iff zero deadlock or lock-leak findings were detected.
func (r *Report) Proved() bool {
	return len(r.Findings) == 0
}

// RelativizePaths rewrites every Finding.File and TraceStep.File in r to a
// clean forward-slash path relative to baseDir when possible, keeping
// baselines and reports portable across git worktrees and CI runners.
func (r *Report) RelativizePaths(baseDir string) {
	if r == nil || len(r.Findings) == 0 || baseDir == "" {
		return
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		absBase = filepath.Clean(baseDir)
	}
	for i := range r.Findings {
		r.Findings[i].File = relativizePath(absBase, r.Findings[i].File)
		for j := range r.Findings[i].Trace {
			r.Findings[i].Trace[j].File = relativizePath(absBase, r.Findings[i].Trace[j].File)
		}
	}
}

func relativizePath(absBase, p string) string {
	if p == "" {
		return ""
	}
	cleaned := filepath.Clean(p)
	if filepath.IsAbs(cleaned) {
		if rel, err := filepath.Rel(absBase, cleaned); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(cleaned)
}

// ToReportFindings converts lockcheck findings into canonical report.Finding
// entries so `syubil check` can emit unified terminal, JSON, and SARIF output.
func (r *Report) ToReportFindings() []report.Finding {
	if r == nil || len(r.Findings) == 0 {
		return nil
	}
	out := make([]report.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		msg := f.Message
		if len(f.Trace) > 0 {
			steps := make([]string, len(f.Trace))
			for i, s := range f.Trace {
				steps[i] = s.String()
			}
			msg = msg + " [" + strings.Join(steps, " -> ") + "]"
		}
		out = append(out, report.Finding{
			RuleID:   "SYUBIL_LOCK",
			Kind:     string(f.Kind),
			Status:   report.StatusFailed,
			Severity: report.SeverityError,
			Function: f.FuncName,
			File:     f.File,
			Line:     f.Line,
			Col:      f.Col,
			Message:  msg,
		})
	}
	return out
}

// String formats a concise verification summary.
func (r *Report) String() string {
	ms := float64(r.Duration.Microseconds()) / 1000.0
	if r.Proved() {
		return fmt.Sprintf("PROVED lock safety across %d functions (%d locks) in %.2f ms", r.Functions, r.LocksAnalyzed, ms)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "FAILED lock safety: %d findings across %d functions in %.2f ms\n", len(r.Findings), r.Functions, ms)
	for _, f := range r.Findings {
		b.WriteString(f.String())
		b.WriteByte('\n')
	}
	return b.String()
}
