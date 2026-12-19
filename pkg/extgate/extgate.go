// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

// Package extgate implements a generic, domain-agnostic, path-triggered
// external command gate runner parsed from [[gate.external]] in syubil.toml.
package extgate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeoutSec is the per-gate timeout applied when TimeoutSec <= 0.
	DefaultTimeoutSec = 120
	// DefaultMaxOutputBytes bounds captured stdout and stderr per gate to prevent OOM.
	DefaultMaxOutputBytes = 256 * 1024
)

// Status represents the outcome of a single external gate execution.
type Status string

const (
	StatusPass    Status = "PASS"
	StatusFail    Status = "FAIL"
	StatusSkipped Status = "SKIPPED"
	StatusTimeout Status = "TIMEOUT"
)

// ExternalGate configures one external command gate from [[gate.external]] in syubil.toml.
type ExternalGate struct {
	Name       string   `json:"name"`
	Command    string   `json:"command"`
	Args       []string `json:"args,omitempty"`
	PathRegex  string   `json:"path_regex,omitempty"`
	Modes      []string `json:"modes,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
}

// GateResult captures the execution outcome, output, and timing of one external gate.
type GateResult struct {
	Name         string        `json:"name"`
	Command      string        `json:"command"`
	Args         []string      `json:"args,omitempty"`
	Status       Status        `json:"status"`
	SkipReason   string        `json:"skip_reason,omitempty"`
	MatchedPaths []string      `json:"matched_paths,omitempty"`
	ExitCode     int           `json:"exit_code"`
	Stdout       string        `json:"stdout,omitempty"`
	Stderr       string        `json:"stderr,omitempty"`
	Duration     time.Duration `json:"duration_ns"`
	DurationMs   float64       `json:"duration_ms"`
	Err          string        `json:"error,omitempty"`
}

// RunOptions controls concurrency, working directory, filtering, and limits for Run.
type RunOptions struct {
	WorkDir           string
	Mode              string
	ChangedFiles      []string
	MaxWorkers        int
	DefaultTimeoutSec int
	MaxOutputBytes    int
	Env               []string
}

// ValidateGate checks that an ExternalGate definition has valid required fields and regex syntax.
func ValidateGate(g ExternalGate) error {
	if strings.TrimSpace(g.Name) == "" {
		return fmt.Errorf("extgate: gate name is required")
	}
	if strings.TrimSpace(g.Command) == "" {
		return fmt.Errorf("extgate: gate %q command is required", g.Name)
	}
	if g.TimeoutSec < 0 {
		return fmt.Errorf("extgate: gate %q timeout_sec must be >= 0, got %d", g.Name, g.TimeoutSec)
	}
	if strings.TrimSpace(g.PathRegex) != "" {
		if _, err := regexp.Compile(g.PathRegex); err != nil {
			return fmt.Errorf("extgate: gate %q invalid path_regex %q: %w", g.Name, g.PathRegex, err)
		}
	}
	return nil
}

// ShouldRun reports whether gate g should execute for the given mode and changedFiles.
// When PathRegex is set, it matches normalized slash-separated paths in changedFiles.
func ShouldRun(g ExternalGate, mode string, changedFiles []string) (bool, string, []string, error) {
	var re *regexp.Regexp
	if strings.TrimSpace(g.PathRegex) != "" {
		var err error
		re, err = regexp.Compile(g.PathRegex)
		if err != nil {
			return false, "", nil, fmt.Errorf("extgate: gate %q invalid path_regex %q: %w", g.Name, g.PathRegex, err)
		}
	}
	run, reason, matched := evaluateTrigger(g, re, mode, changedFiles)
	return run, reason, matched, nil
}

// Run evaluates and executes all matching external gates concurrently, preserving
// the input gate ordering in the returned results slice.
func Run(ctx context.Context, gates []ExternalGate, opts RunOptions) ([]GateResult, error) {
	if ctx == nil {
		return nil, fmt.Errorf("extgate: nil context")
	}
	if len(gates) == 0 {
		return nil, nil
	}

	compiled := make([]*regexp.Regexp, len(gates))
	for i, g := range gates {
		if err := ValidateGate(g); err != nil {
			return nil, err
		}
		if strings.TrimSpace(g.PathRegex) != "" {
			re, err := compilePathRegex(g.PathRegex)
			if err != nil {
				return nil, fmt.Errorf("extgate: gate %q invalid path_regex %q: %w", g.Name, g.PathRegex, err)
			}
			compiled[i] = re
		}
	}

	maxWorkers := opts.MaxWorkers
	if maxWorkers <= 0 {
		maxWorkers = runtime.GOMAXPROCS(0)
		if maxWorkers < 1 {
			maxWorkers = 1
		}
	}
	defaultTimeout := opts.DefaultTimeoutSec
	if defaultTimeout <= 0 {
		defaultTimeout = DefaultTimeoutSec
	}
	maxOutput := opts.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultMaxOutputBytes
	}

	results := make([]GateResult, len(gates))
	var resultsMu sync.Mutex
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup

	for i, gate := range gates {
		run, skipReason, matched := evaluateTrigger(gate, compiled[i], opts.Mode, opts.ChangedFiles)
		if !run {
			resultsMu.Lock()
			results[i] = GateResult{
				Name:       gate.Name,
				Command:    gate.Command,
				Args:       append([]string(nil), gate.Args...),
				Status:     StatusSkipped,
				SkipReason: skipReason,
			}
			resultsMu.Unlock()
			continue
		}

		idx := i
		g := gate
		matchedCopy := matched
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				resultsMu.Lock()
				results[idx] = GateResult{
					Name:         g.Name,
					Command:      g.Command,
					Args:         append([]string(nil), g.Args...),
					Status:       StatusFail,
					MatchedPaths: matchedCopy,
					ExitCode:     -1,
					Err:          ctx.Err().Error(),
				}
				resultsMu.Unlock()
				return
			}
			res := executeGate(ctx, g, matchedCopy, opts.WorkDir, opts.Env, defaultTimeout, maxOutput)
			resultsMu.Lock()
			results[idx] = res
			resultsMu.Unlock()
		}()
	}

	wg.Wait()
	return results, nil
}

// AllPassed reports whether every result is PASS or SKIPPED.
func AllPassed(results []GateResult) bool {
	for _, r := range results {
		if r.Status != StatusPass && r.Status != StatusSkipped {
			return false
		}
	}
	return true
}

func compilePathRegex(pat string) (*regexp.Regexp, error) {
	return regexp.Compile(pat)
}

func evaluateTrigger(g ExternalGate, re *regexp.Regexp, mode string, changedFiles []string) (bool, string, []string) {
	m := strings.TrimSpace(mode)
	if len(g.Modes) > 0 && m != "" {
		modeOK := false
		for _, allowed := range g.Modes {
			if strings.EqualFold(strings.TrimSpace(allowed), m) {
				modeOK = true
				break
			}
		}
		if !modeOK {
			return false, fmt.Sprintf("mode %q not in %v", m, g.Modes), nil
		}
	}

	if re == nil {
		return true, "", nil
	}

	matched := make([]string, 0, len(changedFiles))
	seen := make(map[string]bool, len(changedFiles))
	for _, raw := range changedFiles {
		norm := normalizePath(raw)
		if norm == "" || seen[norm] {
			continue
		}
		if re.MatchString(norm) {
			seen[norm] = true
			matched = append(matched, norm)
		}
	}
	if len(matched) == 0 {
		return false, fmt.Sprintf("no changed files matched %q", g.PathRegex), nil
	}
	return true, "", matched
}

func executeGate(
	ctx context.Context,
	g ExternalGate,
	matched []string,
	workDir string,
	extraEnv []string,
	defaultTimeoutSec int,
	maxOutputBytes int,
) GateResult {
	timeoutSec := g.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = defaultTimeoutSec
	}
	gateCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(gateCtx, g.Command, g.Args...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	stdoutBuf := newCappedBuffer(maxOutputBytes)
	stderrBuf := newCappedBuffer(maxOutputBytes)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)

	res := GateResult{
		Name:         g.Name,
		Command:      g.Command,
		Args:         append([]string(nil), g.Args...),
		MatchedPaths: matched,
		Stdout:       stdoutBuf.String(),
		Stderr:       stderrBuf.String(),
		Duration:     elapsed,
		DurationMs:   float64(elapsed.Microseconds()) / 1000.0,
	}

	if err == nil {
		res.Status = StatusPass
		res.ExitCode = 0
		return res
	}

	if errors.Is(gateCtx.Err(), context.DeadlineExceeded) {
		res.Status = StatusTimeout
		res.ExitCode = -1
		res.Err = fmt.Sprintf("gate %q timed out after %ds", g.Name, timeoutSec)
		return res
	}

	res.Status = StatusFail
	res.ExitCode = -1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
	}
	res.Err = err.Error()
	return res
}

func normalizePath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = filepath.ToSlash(filepath.Clean(s))
	return strings.TrimPrefix(s, "./")
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newCappedBuffer(limit int) *cappedBuffer {
	return &cappedBuffer{limit: limit}
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	origLen := len(p)
	if c.limit <= 0 {
		return origLen, nil
	}
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		_, _ = c.buf.Write(p[:rem])
		c.truncated = true
		return origLen, nil
	}
	_, _ = c.buf.Write(p)
	return origLen, nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.truncated {
		return c.buf.String() + "\n...[output truncated]"
	}
	return c.buf.String()
}
