// SPDX-License-Identifier: Apache-2.0

// Package elfcheck implements a pure-Go compiled-binary hygiene auditor
// ("syubil binary-audit") that builds configured Go targets to temporary files,
// scans raw binary bytes for required metadata and forbidden or home-path leaks,
// deletes temporary artifacts, and returns a structured AuditResult.
package elfcheck

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// DefaultTimeoutSec is the default per-target go build timeout in seconds.
	DefaultTimeoutSec = 120

	// RuleBinaryAudit is the diagnostic rule ID emitted by AuditResult.ToFindings.
	RuleBinaryAudit = "SYUBIL-BIN"
)

// Target configures a single compiled binary audit target ([[binary]] in syubil.toml).
type Target struct {
	Name             string   `json:"name,omitempty" toml:"name"`
	Pkg              string   `json:"pkg" toml:"pkg"`
	Trimpath         bool     `json:"trimpath,omitempty" toml:"trimpath"`
	CGOEnabled       *bool    `json:"cgo_enabled,omitempty" toml:"cgo_enabled"`
	LDFlags          string   `json:"ldflags,omitempty" toml:"ldflags"`
	Tags             []string `json:"tags,omitempty" toml:"tags"`
	RequiredStrings  []string `json:"required_strings,omitempty" toml:"required_strings"`
	ForbiddenStrings []string `json:"forbidden_strings,omitempty" toml:"forbidden_strings"`
	ForbiddenRegexes []string `json:"forbidden_regexes,omitempty" toml:"forbidden_regexes"`
	CheckHomePath    bool     `json:"check_home_path,omitempty" toml:"check_home_path"`
}

// Config holds the binary-audit configuration parsed from syubil.toml.
type Config struct {
	Targets    []Target `json:"targets" toml:"binary"`
	TimeoutSec int      `json:"timeout_sec,omitempty" toml:"timeout_sec"`
}

// Violation describes a single binary hygiene failure.
type Violation struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern,omitempty"`
	Match   string `json:"match,omitempty"`
	Message string `json:"message"`
}

// TargetResult records the build and raw-byte scan outcome for one Target.
type TargetResult struct {
	Name            string      `json:"name"`
	Pkg             string      `json:"pkg"`
	Passed          bool        `json:"passed"`
	BinarySizeBytes int64       `json:"binary_size_bytes"`
	BuildDurationMs float64     `json:"build_duration_ms"`
	ScanDurationMs  float64     `json:"scan_duration_ms"`
	Violations      []Violation `json:"violations,omitempty"`
}

// AuditResult aggregates binary hygiene audit outcomes across all targets.
type AuditResult struct {
	Passed          bool           `json:"passed"`
	Targets         []TargetResult `json:"targets"`
	TotalViolations int            `json:"total_violations"`
	ElapsedMs       float64        `json:"elapsed_ms"`
}

// ToFindings converts failed binary-audit violations into report.Finding entries.
func (r AuditResult) ToFindings() []report.Finding {
	var out []report.Finding
	for _, tr := range r.Targets {
		for _, v := range tr.Violations {
			out = append(out, report.Finding{
				RuleID:     RuleBinaryAudit,
				Kind:       v.Kind,
				Status:     report.StatusFailed,
				Severity:   report.SeverityError,
				Package:    tr.Pkg,
				File:       tr.Pkg,
				Line:       1,
				Message:    fmt.Sprintf("[%s] %s", tr.Name, v.Message),
				Suggestion: "Rebuild with -trimpath, strip sensitive strings, or verify required ldflags are injected.",
			})
		}
	}
	return out
}

var homePathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`/home/[A-Za-z0-9._-]+/`),
	regexp.MustCompile(`/Users/[A-Za-z0-9._-]+/`),
	regexp.MustCompile(`[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\`),
}

// ScanBinaryBytes inspects raw compiled binary bytes against target's rules.
func ScanBinaryBytes(data []byte, target Target) ([]Violation, error) {
	var violations []Violation

	for _, req := range target.RequiredStrings {
		if req == "" {
			continue
		}
		if !bytes.Contains(data, []byte(req)) {
			violations = append(violations, Violation{
				Kind:    "missing_required",
				Pattern: req,
				Message: fmt.Sprintf("required string %q not found in binary", req),
			})
		}
	}

	for _, forb := range target.ForbiddenStrings {
		if forb == "" {
			continue
		}
		if bytes.Contains(data, []byte(forb)) {
			violations = append(violations, Violation{
				Kind:    "forbidden_string",
				Pattern: forb,
				Match:   boundSample(forb),
				Message: fmt.Sprintf("forbidden string %q found in binary", forb),
			})
		}
	}

	for _, pat := range target.ForbiddenRegexes {
		if pat == "" {
			continue
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("elfcheck: compile forbidden regex %q: %w", pat, err)
		}
		if m := re.Find(data); m != nil {
			sample := boundSample(string(m))
			violations = append(violations, Violation{
				Kind:    "forbidden_regex",
				Pattern: pat,
				Match:   sample,
				Message: fmt.Sprintf("forbidden regex %q matched %q in binary", pat, sample),
			})
		}
	}

	if target.CheckHomePath {
		seenHome := make(map[string]bool)
		for _, re := range homePathPatterns {
			if m := re.Find(data); m != nil {
				s := boundSample(string(m))
				if !seenHome[s] {
					seenHome[s] = true
					violations = append(violations, Violation{
						Kind:    "home_path_leak",
						Pattern: re.String(),
						Match:   s,
						Message: fmt.Sprintf("home directory path leak %q found in binary (use -trimpath)", s),
					})
				}
			}
		}
		if homeDir, err := os.UserHomeDir(); err == nil && len(homeDir) >= 4 {
			if bytes.Contains(data, []byte(homeDir)) {
				already := false
				for s := range seenHome {
					if strings.HasPrefix(s, homeDir) || strings.HasPrefix(homeDir, strings.TrimRight(s, "/\\")) {
						already = true
						break
					}
				}
				if !already {
					violations = append(violations, Violation{
						Kind:    "home_path_leak",
						Pattern: "USER_HOME_DIR",
						Match:   boundSample(homeDir),
						Message: "host user home directory path leaked in binary (use -trimpath)",
					})
				}
			}
		}
	}

	return violations, nil
}

// AuditTarget builds a single Go target into a temporary file, scans its raw
// bytes, deletes the temporary file in defer, and returns a TargetResult.
func AuditTarget(ctx context.Context, workDir string, target Target) TargetResult {
	name := strings.TrimSpace(target.Name)
	if name == "" {
		name = target.Pkg
	}
	res := TargetResult{
		Name: name,
		Pkg:  target.Pkg,
	}

	if strings.TrimSpace(target.Pkg) == "" {
		res.Violations = append(res.Violations, Violation{
			Kind:    "build_error",
			Message: "target pkg is empty",
		})
		return res
	}

	tmpFile, err := os.CreateTemp("", "syubil-elfcheck-*")
	if err != nil {
		res.Violations = append(res.Violations, Violation{
			Kind:    "build_error",
			Message: fmt.Sprintf("create temp binary: %v", err),
		})
		return res
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer os.Remove(tmpPath)

	args := []string{"build"}
	if target.Trimpath {
		args = append(args, "-trimpath")
	}
	if len(target.Tags) > 0 {
		args = append(args, "-tags", strings.Join(target.Tags, ","))
	}
	if strings.TrimSpace(target.LDFlags) != "" {
		args = append(args, "-ldflags", target.LDFlags)
	}
	args = append(args, "-o", tmpPath, target.Pkg)

	buildStart := time.Now()
	cmd := exec.CommandContext(ctx, "go", args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	if target.CGOEnabled != nil {
		env := os.Environ()
		val := "0"
		if *target.CGOEnabled {
			val = "1"
		}
		cmd.Env = append(env, "CGO_ENABLED="+val)
	}

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	res.BuildDurationMs = float64(time.Since(buildStart).Microseconds()) / 1000.0
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		res.Violations = append(res.Violations, Violation{
			Kind:    "build_error",
			Message: fmt.Sprintf("go build %s failed: %s", target.Pkg, boundSample(msg)),
		})
		return res
	}

	scanStart := time.Now()
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		res.Violations = append(res.Violations, Violation{
			Kind:    "build_error",
			Message: fmt.Sprintf("read built binary: %v", err),
		})
		return res
	}
	res.BinarySizeBytes = int64(len(data))

	violations, err := ScanBinaryBytes(data, target)
	res.ScanDurationMs = float64(time.Since(scanStart).Microseconds()) / 1000.0
	if err != nil {
		res.Violations = append(res.Violations, Violation{
			Kind:    "scan_error",
			Message: err.Error(),
		})
		return res
	}

	res.Violations = violations
	res.Passed = len(violations) == 0
	return res
}

// Audit runs binary hygiene checks for all configured targets in cfg.
func Audit(ctx context.Context, workDir string, cfg Config) AuditResult {
	start := time.Now()
	timeoutSec := cfg.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = DefaultTimeoutSec
	}

	out := AuditResult{
		Passed:  true,
		Targets: make([]TargetResult, 0, len(cfg.Targets)),
	}

	for _, target := range cfg.Targets {
		tCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		tr := AuditTarget(tCtx, workDir, target)
		cancel()

		out.Targets = append(out.Targets, tr)
		if !tr.Passed {
			out.Passed = false
			out.TotalViolations += len(tr.Violations)
		}
	}

	out.ElapsedMs = float64(time.Since(start).Microseconds()) / 1000.0
	return out
}

func boundSample(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}
