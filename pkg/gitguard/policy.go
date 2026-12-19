// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

package gitguard

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// ViolationProtectedBranch indicates a direct push or deletion targeting a protected branch.
	ViolationProtectedBranch = "PROTECTED_BRANCH"
	// ViolationInvalidBranchName indicates a branch name that fails AllowedBranchPattern.
	ViolationInvalidBranchName = "INVALID_BRANCH_NAME"
	// ViolationProtectedPath indicates a modification to a protected path without valid authorization.
	ViolationProtectedPath = "PROTECTED_PATH"
	// ViolationInvalidReason indicates an authorized override with a missing, short, or placeholder reason.
	ViolationInvalidReason = "INVALID_OVERRIDE_REASON"

	zeroSHA40 = "0000000000000000000000000000000000000000"
	zeroSHA64 = "0000000000000000000000000000000000000000000000000000000000000000"
)

// PushRef represents one ref update line delivered to Git's pre-push hook on stdin:
// <local ref> <local sha> <remote ref> <remote sha>
type PushRef struct {
	LocalRef  string `json:"local_ref"`
	LocalSHA  string `json:"local_sha"`
	RemoteRef string `json:"remote_ref"`
	RemoteSHA string `json:"remote_sha"`
}

// IsDelete reports whether this push ref deletes the remote ref.
func (r PushRef) IsDelete() bool {
	return r.LocalSHA == zeroSHA40 || r.LocalSHA == zeroSHA64 || strings.EqualFold(r.LocalRef, "(delete)")
}

// PolicyViolation describes a single Git guard policy failure.
type PolicyViolation struct {
	Code    string `json:"code"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

// PolicyResult aggregates policy checks into an allow/deny decision.
type PolicyResult struct {
	Allowed    bool              `json:"allowed"`
	Violations []PolicyViolation `json:"violations,omitempty"`
}

// Err returns nil when Allowed is true, or an error summarizing all violations.
func (r PolicyResult) Err() error {
	if r.Allowed && len(r.Violations) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("gitguard policy denied:")
	for _, v := range r.Violations {
		b.WriteString("\n  - [")
		b.WriteString(v.Code)
		b.WriteString("] ")
		b.WriteString(v.Target)
		b.WriteString(": ")
		b.WriteString(v.Message)
	}
	return fmt.Errorf("%s", b.String())
}

// AuthOverride carries explicit authorization and rationale for modifying protected paths.
type AuthOverride struct {
	Authorized bool   `json:"authorized"`
	Reason     string `json:"reason"`
}

// ParsePushRefs parses Git pre-push hook stdin lines.
func ParsePushRefs(r io.Reader) ([]PushRef, error) {
	if r == nil {
		return nil, nil
	}
	var refs []PushRef
	scanner := bufio.NewScanner(r)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return nil, errInvalidPushLine(lineNum, len(fields))
		}
		refs = append(refs, PushRef{
			LocalRef:  fields[0],
			LocalSHA:  fields[1],
			RemoteRef: fields[2],
			RemoteSHA: fields[3],
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("gitguard: read pre-push refs: %w", err)
	}
	return refs, nil
}

// CheckBranchName validates a single branch name against ProtectedBranches and AllowedBranchPattern.
func CheckBranchName(branch string, cfg Config) (PolicyResult, error) {
	var allowedRe *regexp.Regexp
	if strings.TrimSpace(cfg.AllowedBranchPattern) != "" {
		var err error
		allowedRe, err = regexp.Compile(cfg.AllowedBranchPattern)
		if err != nil {
			return PolicyResult{}, fmt.Errorf("gitguard: invalid allowed_branch_pattern %q: %w", cfg.AllowedBranchPattern, err)
		}
	}

	name := strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	var violations []PolicyViolation
	if isProtectedBranch(name, cfg.ProtectedBranches) {
		violations = append(violations, PolicyViolation{
			Code:    ViolationProtectedBranch,
			Target:  name,
			Message: fmt.Sprintf("branch %q is protected; use a feature branch and pull request", name),
		})
	} else if allowedRe != nil && name != "" && !allowedRe.MatchString(name) {
		violations = append(violations, PolicyViolation{
			Code:    ViolationInvalidBranchName,
			Target:  name,
			Message: fmt.Sprintf("branch %q does not match allowed pattern %q", name, cfg.AllowedBranchPattern),
		})
	}

	return PolicyResult{
		Allowed:    len(violations) == 0,
		Violations: violations,
	}, nil
}

// CheckPushRefs enforces branch protection and branch naming rules across push ref updates.
func CheckPushRefs(refs []PushRef, cfg Config) (PolicyResult, error) {
	var allowedRe *regexp.Regexp
	if strings.TrimSpace(cfg.AllowedBranchPattern) != "" {
		var err error
		allowedRe, err = regexp.Compile(cfg.AllowedBranchPattern)
		if err != nil {
			return PolicyResult{}, fmt.Errorf("gitguard: invalid allowed_branch_pattern %q: %w", cfg.AllowedBranchPattern, err)
		}
	}

	violations := make([]PolicyViolation, 0, len(refs))
	for _, ref := range refs {
		remoteRef := strings.TrimSpace(ref.RemoteRef)
		if !strings.HasPrefix(remoteRef, "refs/heads/") {
			continue
		}
		branch := strings.TrimPrefix(remoteRef, "refs/heads/")
		if isProtectedBranch(branch, cfg.ProtectedBranches) {
			action := "direct push"
			if ref.IsDelete() {
				action = "deletion"
			}
			violations = append(violations, PolicyViolation{
				Code:    ViolationProtectedBranch,
				Target:  remoteRef,
				Message: protectedBranchMsg(action, branch),
			})
			continue
		}
		if !ref.IsDelete() && allowedRe != nil && !allowedRe.MatchString(branch) {
			violations = append(violations, PolicyViolation{
				Code:    ViolationInvalidBranchName,
				Target:  remoteRef,
				Message: invalidBranchPatternMsg(branch, cfg.AllowedBranchPattern),
			})
		}
	}

	return PolicyResult{
		Allowed:    len(violations) == 0,
		Violations: violations,
	}, nil
}

// ValidateReason verifies that an override reason is non-empty, meets MinReasonLength,
// and is not a placeholder string.
func ValidateReason(reason string, cfg Config) error {
	cleaned := collapseWhitespace(reason)
	if cleaned == "" {
		return fmt.Errorf("override reason is required")
	}
	if cfg.MinReasonLength > 0 && len([]rune(cleaned)) < cfg.MinReasonLength {
		return fmt.Errorf("override reason is too short (%d chars, minimum %d)", len([]rune(cleaned)), cfg.MinReasonLength)
	}
	lower := strings.ToLower(cleaned)
	for _, ph := range cfg.PlaceholderReasons {
		p := strings.ToLower(collapseWhitespace(ph))
		if p != "" && lower == p {
			return errPlaceholderReason(cleaned)
		}
	}
	if isDegenerateReason(lower) {
		return fmt.Errorf("override reason %q lacks meaningful detail", cleaned)
	}
	return nil
}

// CheckProtectedPaths blocks edits to files matching cfg.ProtectedPathPatterns unless
// auth.Authorized is true and auth.Reason passes ValidateReason.
func CheckProtectedPaths(changedPaths []string, cfg Config, auth AuthOverride) (PolicyResult, error) {
	if len(cfg.ProtectedPathPatterns) == 0 || len(changedPaths) == 0 {
		return PolicyResult{Allowed: true}, nil
	}

	patterns := make([]*regexp.Regexp, 0, len(cfg.ProtectedPathPatterns))
	for i, pat := range cfg.ProtectedPathPatterns {
		re, err := compileProtectedPattern(i, pat)
		if err != nil {
			return PolicyResult{}, err
		}
		patterns = append(patterns, re)
	}

	matched := make([]string, 0, len(changedPaths))
	seen := make(map[string]bool, len(changedPaths))
	for _, raw := range changedPaths {
		norm := normalizeRepoPath(raw)
		if norm == "" || seen[norm] {
			continue
		}
		if matchesAnyRegex(patterns, norm) {
			seen[norm] = true
			matched = append(matched, norm)
		}
	}

	if len(matched) == 0 {
		return PolicyResult{Allowed: true}, nil
	}

	violations := make([]PolicyViolation, 0, len(matched))
	if !auth.Authorized {
		for _, p := range matched {
			violations = append(violations, PolicyViolation{
				Code:    ViolationProtectedPath,
				Target:  p,
				Message: "modifies protected path without explicit authorization",
			})
		}
		return PolicyResult{Allowed: false, Violations: violations}, nil
	}

	if err := ValidateReason(auth.Reason, cfg); err != nil {
		msg := err.Error()
		for _, p := range matched {
			violations = append(violations, PolicyViolation{
				Code:    ViolationInvalidReason,
				Target:  p,
				Message: msg,
			})
		}
		return PolicyResult{Allowed: false, Violations: violations}, nil
	}

	return PolicyResult{Allowed: true}, nil
}

func isProtectedBranch(branch string, protected []string) bool {
	b := strings.TrimSpace(branch)
	if b == "" {
		return false
	}
	for _, p := range protected {
		if strings.TrimSpace(p) == b {
			return true
		}
	}
	return false
}

func normalizeRepoPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = filepath.ToSlash(filepath.Clean(s))
	s = strings.TrimPrefix(s, "./")
	return s
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func isDegenerateReason(lower string) bool {
	var first rune
	alnumCount := 0
	distinctAlnum := make(map[rune]struct{})
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			alnumCount++
			distinctAlnum[r] = struct{}{}
			if first == 0 {
				first = r
			}
		}
	}
	// Reject punctuation-only reasons or single-character repetition like "aaaaaaaaaaaa".
	return alnumCount == 0 || (alnumCount >= 4 && len(distinctAlnum) < 3)
}

func errInvalidPushLine(lineNum, got int) error {
	return fmt.Errorf("gitguard: invalid pre-push line %d: expected 4 fields, got %d", lineNum, got)
}

func protectedBranchMsg(action, branch string) string {
	return fmt.Sprintf("%s to protected branch %q is blocked", action, branch)
}

func invalidBranchPatternMsg(branch, pattern string) string {
	return fmt.Sprintf("target branch %q does not match allowed pattern %q", branch, pattern)
}

func errPlaceholderReason(cleaned string) error {
	return fmt.Errorf("override reason %q is a disallowed placeholder", cleaned)
}

func compileProtectedPattern(idx int, pat string) (*regexp.Regexp, error) {
	if strings.TrimSpace(pat) == "" {
		return nil, fmt.Errorf("gitguard: protected_path_patterns[%d] is empty", idx)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("gitguard: invalid protected_path_patterns[%d] %q: %w", idx, pat, err)
	}
	return re, nil
}

func matchesAnyRegex(patterns []*regexp.Regexp, s string) bool {
	for _, re := range patterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
