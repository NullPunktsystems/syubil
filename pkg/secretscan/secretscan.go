// SPDX-License-Identifier: Apache-2.0

// Package secretscan implements SYUBIL033, a pure-Go polyglot non-AST secret
// scanner for source, config, JSON, YAML, TOML, shell, and Go files.
package secretscan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleSecretLeak flags hardcoded credentials, tokens, and private keys.
	RuleSecretLeak = "SYUBIL033"

	// DefaultMaxFileSizeBytes is the default maximum file size scanned (1 MiB).
	DefaultMaxFileSizeBytes int64 = 1 << 20

	ignoreDirective = "syubil:ignore-secret"
)

// AllRuleIDs returns all rule IDs implemented by pkg/secretscan in canonical order.
func AllRuleIDs() []string {
	return []string{RuleSecretLeak}
}

// CustomRule defines a regex-based secret detection rule.
// Configured via [[secrets.rule]] in syubil.toml.
type CustomRule struct {
	ID          string          `json:"id" toml:"id"`
	Description string          `json:"description,omitempty" toml:"description"`
	Pattern     string          `json:"pattern" toml:"pattern"`
	Severity    report.Severity `json:"severity,omitempty" toml:"severity"`
}

// Config configures SYUBIL033 polyglot secret scanning.
type Config struct {
	// DisableBuiltins turns off built-in high-confidence patterns when true.
	DisableBuiltins bool `json:"disable_builtins,omitempty" toml:"disable_builtins"`
	// DisabledRuleIDs lists specific built-in or custom rule IDs to skip.
	DisabledRuleIDs []string `json:"disabled_rules,omitempty" toml:"disabled_rules"`
	// CustomRules appends user-defined regex rules ([[secrets.rule]]).
	CustomRules []CustomRule `json:"rules,omitempty" toml:"rule"`
	// AllowlistPaths lists relative glob patterns exempted from scanning.
	AllowlistPaths []string `json:"allowlist_paths,omitempty" toml:"allowlist_paths"`
	// MaxFileSizeBytes skips files larger than this limit (defaults to 1 MiB if <= 0).
	MaxFileSizeBytes int64 `json:"max_file_size_bytes,omitempty" toml:"max_file_size_bytes"`
}

// Options configures SYUBIL033 execution.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool
	// Config holds the secret scanner configuration.
	Config Config
}

// DefaultConfig returns sensible defaults with built-in patterns enabled.
func DefaultConfig() Config {
	return Config{
		MaxFileSizeBytes: DefaultMaxFileSizeBytes,
		AllowlistPaths: []string{
			".git/**",
			"vendor/**",
			"node_modules/**",
		},
	}
}

// DefaultOptions returns Options initialized with DefaultConfig.
func DefaultOptions() Options {
	return Options{
		Config: DefaultConfig(),
	}
}

// RuleEnabled reports whether ruleID is active under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		return o.Enabled[ruleID]
	}
	return true
}

// BuiltinRules returns the built-in high-confidence secret detection rules.
func BuiltinRules() []CustomRule {
	return []CustomRule{
		{
			ID:          "pem-private-key",
			Description: "PEM-encoded private key header",
			Pattern:     `-----` + `BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`,
			Severity:    report.SeverityError,
		},
		{
			ID:          "aws-access-key",
			Description: "AWS access key ID",
			Pattern:     `\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`,
			Severity:    report.SeverityError,
		},
		{
			ID:          "github-token",
			Description: "GitHub personal access or fine-grained token",
			Pattern:     `\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`,
			Severity:    report.SeverityError,
		},
		{
			ID:          "bearer-token",
			Description: "Hardcoded HTTP Bearer authorization token",
			Pattern:     `(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{20,}\b`,
			Severity:    report.SeverityError,
		},
		{
			ID:          "jwt-token",
			Description: "Hardcoded JSON Web Token (JWT)",
			Pattern:     `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`,
			Severity:    report.SeverityError,
		},
		{
			ID:          "hex-private-key-64b",
			Description: "Hardcoded 32-byte or 64-byte hex private key assignment",
			Pattern:     `(?i)\b[A-Za-z0-9_.-]*(?:private[_-]?key|priv[_-]?key|secret[_-]?key|signing[_-]?key|ed25519[_-]?(?:priv|seed|key)|master[_-]?key)\s*[:=]{1,2}\s*["']?(?:0x)?[0-9a-fA-F]{64,128}["']?`,
			Severity:    report.SeverityError,
		},
	}
}

type compiledRule struct {
	id          string
	description string
	severity    report.Severity
	re          *regexp.Regexp
}

// Scanner holds precompiled secret detection rules for fast multi-file scanning.
type Scanner struct {
	cfg   Config
	rules []compiledRule
}

// NewScanner compiles built-in and custom rules according to cfg.
func NewScanner(cfg Config) (*Scanner, error) {
	if cfg.MaxFileSizeBytes <= 0 {
		cfg.MaxFileSizeBytes = DefaultMaxFileSizeBytes
	}

	disabled := make(map[string]bool, len(cfg.DisabledRuleIDs))
	for _, id := range cfg.DisabledRuleIDs {
		disabled[strings.TrimSpace(id)] = true
	}

	var rawRules []CustomRule
	if !cfg.DisableBuiltins {
		rawRules = append(rawRules, BuiltinRules()...)
	}
	rawRules = append(rawRules, cfg.CustomRules...)

	compiled := make([]compiledRule, 0, len(rawRules))
	for _, r := range rawRules {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return nil, fmt.Errorf("secretscan: custom rule missing id")
		}
		if disabled[id] {
			continue
		}
		if strings.TrimSpace(r.Pattern) == "" {
			return nil, fmt.Errorf("secretscan: rule %q missing pattern", id)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("secretscan: compile rule %q pattern %q: %w", id, r.Pattern, err)
		}
		sev := r.Severity
		if sev == "" {
			sev = report.SeverityError
		}
		desc := strings.TrimSpace(r.Description)
		if desc == "" {
			desc = "Potential secret matched rule " + id
		}
		compiled = append(compiled, compiledRule{
			id:          id,
			description: desc,
			severity:    sev,
			re:          re,
		})
	}

	return &Scanner{
		cfg:   cfg,
		rules: compiled,
	}, nil
}

// IsBinary reports whether data appears to be a binary payload rather than UTF-8 text.
func IsBinary(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	// Fast check for NUL bytes (present in ELF, Mach-O, PE, PNG, ZIP, etc.).
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	// Reject non-UTF-8 payloads (trim up to 3 trailing bytes in case sample split a rune).
	check := sample
	for len(check) > 0 && len(sample)-len(check) < 4 && !utf8.Valid(check) {
		check = check[:len(check)-1]
	}
	if len(check) > 0 && !utf8.Valid(check) {
		return true
	}
	return false
}

// ScanBytes scans an in-memory file buffer and returns any secret findings.
// Binary files and files larger than MaxFileSizeBytes are skipped cleanly.
func (s *Scanner) ScanBytes(relPath string, data []byte) []report.Finding {
	normPath := normalizeRelPath(relPath)
	if normPath == "" {
		return nil
	}
	if matchesAnyPattern(normPath, s.cfg.AllowlistPaths) {
		return nil
	}
	if s.cfg.MaxFileSizeBytes > 0 && int64(len(data)) > s.cfg.MaxFileSizeBytes {
		return nil
	}
	if IsBinary(data) {
		return nil
	}

	var findings []report.Finding
	lines := strings.Split(string(data), "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := strings.TrimRight(rawLine, "\r")
		if line == "" || strings.Contains(line, ignoreDirective) {
			continue
		}
		for _, r := range s.rules {
			loc := r.re.FindStringIndex(line)
			if loc == nil {
				continue
			}
			matched := line[loc[0]:loc[1]]
			status := report.StatusFailed
			if r.severity == report.SeverityWarning {
				status = report.StatusWarning
			}
			findings = append(findings, report.Finding{
				RuleID:     RuleSecretLeak,
				Kind:       r.id,
				Status:     status,
				Severity:   r.severity,
				File:       normPath,
				Line:       lineNum,
				Col:        loc[0] + 1,
				EndLine:    lineNum,
				EndCol:     loc[1] + 1,
				Message:    fmt.Sprintf("potential secret detected (%s): %s", r.id, r.description),
				Suggestion: "Remove hardcoded secrets, rotate exposed credentials, and load values from environment variables or a secret manager.",
				Snippet:    redactLine(line, loc[0], loc[1], matched),
			})
		}
	}
	return findings
}

// ScanBytes is a convenience wrapper that compiles cfg and scans a single buffer.
func ScanBytes(relPath string, data []byte, cfg Config) ([]report.Finding, error) {
	sc, err := NewScanner(cfg)
	if err != nil {
		return nil, err
	}
	return sc.ScanBytes(relPath, data), nil
}

// AnalyzeDir walks root and scans all non-allowlisted, non-binary files under MaxFileSizeBytes.
func AnalyzeDir(root string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleSecretLeak) {
		return nil, nil
	}
	sc, err := NewScanner(opts.Config)
	if err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("secretscan: resolve root %q: %w", root, err)
	}

	var files []string
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == absRoot {
			return nil
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil {
			return err
		}
		normRel := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			if matchesAnyPattern(normRel, sc.cfg.AllowlistPaths) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if matchesAnyPattern(normRel, sc.cfg.AllowlistPaths) {
			return nil
		}
		if info, err := d.Info(); err == nil && sc.cfg.MaxFileSizeBytes > 0 && info.Size() > sc.cfg.MaxFileSizeBytes {
			return nil
		}
		files = append(files, normRel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("secretscan: walk %q: %w", root, err)
	}

	sort.Strings(files)
	return scanFileList(absRoot, files, sc)
}

// AnalyzeFiles scans an explicit list of files (relative to root, or absolute).
func AnalyzeFiles(root string, files []string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleSecretLeak) {
		return nil, nil
	}
	sc, err := NewScanner(opts.Config)
	if err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("secretscan: resolve root %q: %w", root, err)
	}
	return scanFileList(absRoot, files, sc)
}

func scanFileList(absRoot string, files []string, sc *Scanner) ([]report.Finding, error) {
	if sc == nil {
		return nil, nil
	}
	var findings []report.Finding
	for _, f := range files {
		fullPath := f
		relPath := f
		if filepath.IsAbs(f) {
			if r, err := filepath.Rel(absRoot, f); err == nil {
				relPath = r
			}
		} else {
			fullPath = filepath.Join(absRoot, f)
		}
		normRel := normalizeRelPath(relPath)
		if matchesAnyPattern(normRel, sc.cfg.AllowlistPaths) {
			continue
		}
		info, err := os.Stat(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("secretscan: stat %q: %w", fullPath, err)
		}
		if info.IsDir() {
			continue
		}
		if sc.cfg.MaxFileSizeBytes > 0 && info.Size() > sc.cfg.MaxFileSizeBytes {
			continue
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("secretscan: read %q: %w", fullPath, err)
		}
		findings = append(findings, sc.ScanBytes(normRel, data)...)
	}

	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		return a.Kind < b.Kind
	})
	return findings, nil
}

func redactLine(line string, start, end int, matched string) string {
	masked := "<REDACTED>"
	if len(matched) > 8 {
		masked = matched[:4] + "...<REDACTED>"
	}
	out := line[:start] + masked + line[end:]
	if len(out) > 160 {
		return out[:157] + "..."
	}
	return out
}

func normalizeRelPath(p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	p = strings.TrimPrefix(p, "./")
	return p
}

func matchesAnyPattern(target string, patterns []string) bool {
	for _, pat := range patterns {
		if matchPattern(pat, target) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, target string) bool {
	pattern = normalizeRelPath(pattern)
	if pattern == "" {
		return false
	}
	if pattern == target || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if strings.Contains(pattern, "**") {
		return matchDoubleStar(strings.Split(pattern, "/"), strings.Split(target, "/"))
	}
	ok, err := path.Match(pattern, target)
	if err == nil && ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		ok, err := path.Match(pattern, path.Base(target))
		return err == nil && ok
	}
	return false
}

func matchDoubleStar(patSegs, tgtSegs []string) bool {
	if len(patSegs) == 0 {
		return len(tgtSegs) == 0
	}
	if patSegs[0] == "**" {
		if matchDoubleStar(patSegs[1:], tgtSegs) {
			return true
		}
		if len(tgtSegs) > 0 {
			return matchDoubleStar(patSegs, tgtSegs[1:])
		}
		return false
	}
	if len(tgtSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], tgtSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchDoubleStar(patSegs[1:], tgtSegs[1:])
}
