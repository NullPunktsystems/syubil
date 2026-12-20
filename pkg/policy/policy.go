// SPDX-License-Identifier: Apache-2.0

// Package policy implements SYUBIL032, a declarative project-wide hard-rules
// policy engine loaded from syubil.rules.json (v1 and v2).
//
// It enforces domain-agnostic rule families using only the Go standard library:
//   - extends: compose shared policy files and built-in presets
//   - import_rules: scoped allow_only and forbid import boundaries
//   - forbid_calls: AST-verified banned function and builtin calls
//   - forbid_types: banned types in struct fields, params, returns, and vars
//   - forbid_patterns: regex bans across source, docs, and config files
//   - require_patterns: regex requirements across scoped files
//   - required_files: mandatory repository files
//   - naming_rules: naming conventions for errors, packages, files, funcs, types
//   - doc_rules: exported documentation requirements
//   - complexity_limits: per-scope function/file length, cyclomatic, param, nesting limits
//   - struct_tag_rules: struct tag requirements and sensitive-field redaction
//   - forbid_directives: banned compiler/linter directives (with optional reason guard)
//   - file_rules: license headers, file/function length limits, and exported contract checks
//   - layer_dag: ordered architectural layer direction and cycle detection
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RulePolicy is the canonical Syubil rule ID for policy violations.
	RulePolicy = "SYUBIL032"

	// DefaultFilename is the standard policy filename discovered by LoadDir.
	DefaultFilename = "syubil.rules.json"

	// SupportedVersion is the v1 schema version.
	SupportedVersion = "1"

	// SupportedVersionV2 is the v2 schema version.
	SupportedVersionV2 = "2"

	// MaxExtendsDepth bounds recursive policy extends chains.
	MaxExtendsDepth = 8
)

// AllRuleIDs returns all rule IDs implemented by pkg/policy in canonical order.
func AllRuleIDs() []string {
	return []string{RulePolicy}
}

// Policy is the root schema for syubil.rules.json (v1 and v2).
type Policy struct {
	Schema           string               `json:"$schema,omitempty"`
	Version          string               `json:"version"`
	Extends          []string             `json:"extends,omitempty"`
	ImportRules      []ImportRule         `json:"import_rules,omitempty"`
	ForbidCalls      []ForbidCallRule     `json:"forbid_calls,omitempty"`
	ForbidTypes      []TypeRule           `json:"forbid_types,omitempty"`
	ForbidPatterns   []ForbidPatternRule  `json:"forbid_patterns,omitempty"`
	RequirePatterns  []RequirePatternRule `json:"require_patterns,omitempty"`
	RequiredFiles    []RequiredFileRule   `json:"required_files,omitempty"`
	NamingRules      []NamingRule         `json:"naming_rules,omitempty"`
	DocRules         []DocRule            `json:"doc_rules,omitempty"`
	ComplexityLimits []ComplexityRule     `json:"complexity_limits,omitempty"`
	StructTagRules   []StructTagRule      `json:"struct_tag_rules,omitempty"`
	ForbidDirectives []DirectiveRule      `json:"forbid_directives,omitempty"`
	FileRules        []FileRule           `json:"file_rules,omitempty"`
	LayerDAG         *LayerDAG            `json:"layer_dag,omitempty"`

	// Runtime metadata populated during extends resolution (not serialized).
	resolvedChain []string
	ruleOrigins   map[string][]string
}

// ImportRule enforces import path allowlists and denylists within matching Go files.
type ImportRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	AllowOnly   []string `json:"allow_only,omitempty"`
	Forbid      []string `json:"forbid,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// ForbidCallRule bans AST-verified calls to a package function or builtin.
type ForbidCallRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Pkg         string   `json:"pkg,omitempty"`
	Func        string   `json:"func"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// TypeRule bans specific types in struct fields, function params/returns, or var decls.
type TypeRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	ExemptGlobs []string `json:"exempt_globs,omitempty"`
	Types       []string `json:"types"`
	Contexts    []string `json:"contexts,omitempty"` // field, param, return, var (empty = all)
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// ForbidPatternRule bans lines matching a regular expression across scoped files.
type ForbidPatternRule struct {
	ID          string   `json:"id"`
	FileGlobs   []string `json:"file_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Regex       string   `json:"regex"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// RequirePatternRule requires every matching file to contain at least one regex match.
type RequirePatternRule struct {
	ID          string   `json:"id"`
	FileGlobs   []string `json:"file_globs,omitempty"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Regex       string   `json:"regex"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// RequiredFileRule requires specific files (or any-of alternatives) to exist in the repo root.
type RequiredFileRule struct {
	ID          string   `json:"id"`
	Paths       []string `json:"paths,omitempty"`
	AnyOf       []string `json:"any_of,omitempty"`
	MinBytes    int      `json:"min_bytes,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
}

// NamingRule enforces naming conventions on exported errors, packages, files, funcs, types, or interfaces.
type NamingRule struct {
	ID            string   `json:"id"`
	ScopeGlobs    []string `json:"scope_globs,omitempty"`
	ExceptGlobs   []string `json:"except_globs,omitempty"`
	Target        string   `json:"target"` // error, package, file, func, exported_func, exported_type, interface
	Pattern       string   `json:"pattern,omitempty"`
	ForbidPattern string   `json:"forbid_pattern,omitempty"`
	ForbidNames   []string `json:"forbid_names,omitempty"`
	Message       string   `json:"message,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	AutofixHint   string   `json:"autofix_hint,omitempty"`
	Rationale     string   `json:"rationale,omitempty"`
}

// DocRule enforces Go doc comments on packages and exported symbols.
type DocRule struct {
	ID                   string   `json:"id"`
	ScopeGlobs           []string `json:"scope_globs,omitempty"`
	ExceptGlobs          []string `json:"except_globs,omitempty"`
	RequirePackageDoc    bool     `json:"require_package_doc,omitempty"`
	RequireExportedFuncs bool     `json:"require_exported_funcs,omitempty"`
	RequireExportedTypes bool     `json:"require_exported_types,omitempty"`
	RequireExportedVars  bool     `json:"require_exported_vars,omitempty"`
	RequireExportedConsts bool    `json:"require_exported_consts,omitempty"`
	MinCommentWords      int      `json:"min_comment_words,omitempty"`
	Message              string   `json:"message,omitempty"`
	Severity             string   `json:"severity,omitempty"`
	AutofixHint          string   `json:"autofix_hint,omitempty"`
	Rationale            string   `json:"rationale,omitempty"`
}

// ComplexityRule enforces per-scope complexity and length caps.
type ComplexityRule struct {
	ID            string   `json:"id"`
	ScopeGlobs    []string `json:"scope_globs,omitempty"`
	ExceptGlobs   []string `json:"except_globs,omitempty"`
	MaxFuncLines  int      `json:"max_func_lines,omitempty"`
	MaxCyclomatic int      `json:"max_cyclomatic,omitempty"`
	MaxParams     int      `json:"max_params,omitempty"`
	MaxNesting    int      `json:"max_nesting,omitempty"`
	MaxFileLines  int      `json:"max_file_lines,omitempty"`
	Message       string   `json:"message,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	AutofixHint   string   `json:"autofix_hint,omitempty"`
	Rationale     string   `json:"rationale,omitempty"`
}

// StructTagRule enforces struct tag presence or exact values (e.g. json:"-" on secrets).
type StructTagRule struct {
	ID              string            `json:"id"`
	ScopeGlobs      []string          `json:"scope_globs,omitempty"`
	ExceptGlobs     []string          `json:"except_globs,omitempty"`
	StructRegex     string            `json:"struct_regex,omitempty"`
	FieldRegex      string            `json:"field_regex,omitempty"`
	ExportedOnly    bool              `json:"exported_only,omitempty"`
	RequireTags     []string          `json:"require_tags,omitempty"`
	RequireTagValue map[string]string `json:"require_tag_value,omitempty"`
	ForbidTagValue  map[string]string `json:"forbid_tag_value,omitempty"`
	Message         string            `json:"message,omitempty"`
	Severity        string            `json:"severity,omitempty"`
	AutofixHint     string            `json:"autofix_hint,omitempty"`
	Rationale       string            `json:"rationale,omitempty"`
}

// DirectiveRule bans compiler/linter comment directives (e.g. //go:linkname, bare //nolint).
type DirectiveRule struct {
	ID            string   `json:"id"`
	ScopeGlobs    []string `json:"scope_globs,omitempty"`
	ExceptGlobs   []string `json:"except_globs,omitempty"`
	Directives    []string `json:"directives"`
	RequireReason bool     `json:"require_reason,omitempty"`
	Message       string   `json:"message,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	AutofixHint   string   `json:"autofix_hint,omitempty"`
	Rationale     string   `json:"rationale,omitempty"`
}

// FileRule enforces file-level constraints such as line limits, function length
// limits, required headers, and mandatory //syubil: contracts on exported funcs.
type FileRule struct {
	ID                         string   `json:"id"`
	FileGlobs                  []string `json:"file_globs,omitempty"`
	ExceptGlobs                []string `json:"except_globs,omitempty"`
	MaxLines                   int      `json:"max_lines,omitempty"`
	MaxFuncLines               int      `json:"max_func_lines,omitempty"`
	RequireHeader              string   `json:"require_header,omitempty"`
	RequireContractsOnExported bool     `json:"require_contracts_on_exported,omitempty"`
	Message                    string   `json:"message,omitempty"`
	Severity                   string   `json:"severity,omitempty"`
	AutofixHint                string   `json:"autofix_hint,omitempty"`
	Rationale                  string   `json:"rationale,omitempty"`
}

// LayerDAG enforces an ordered architectural layer hierarchy and optional cycle bans.
type LayerDAG struct {
	Layers       []string `json:"layers,omitempty"`
	ForbidCycles bool     `json:"forbid_cycles,omitempty"`
	Message      string   `json:"message,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	AutofixHint  string   `json:"autofix_hint,omitempty"`
	Rationale    string   `json:"rationale,omitempty"`
}

// RuleExplanation describes an active policy rule, its inheritance provenance,
// and remediation metadata for `syubil policy explain`.
type RuleExplanation struct {
	ID          string   `json:"id"`
	Category    string   `json:"category"`
	Severity    string   `json:"severity"`
	Message     string   `json:"message,omitempty"`
	AutofixHint string   `json:"autofix_hint,omitempty"`
	Rationale   string   `json:"rationale,omitempty"`
	Chain       []string `json:"chain,omitempty"`
}

// Parse decodes a strict syubil.rules.json payload, resolves built-in presets,
// and validates the resulting policy. Unknown JSON fields and trailing tokens
// are rejected.
func Parse(data []byte) (*Policy, error) {
	return ParseWithBaseDir(data, "", "<inline>")
}

// ParseWithBaseDir decodes a policy JSON payload and resolves both built-in
// presets and relative file paths in `extends` relative to baseDir.
func ParseWithBaseDir(data []byte, baseDir, sourceLabel string) (*Policy, error) {
	raw, err := decodeStrict(data)
	if err != nil {
		return nil, err
	}
	if err := validateRaw(raw); err != nil {
		return nil, err
	}
	if len(raw.Extends) == 0 {
		raw.resolvedChain = []string{sourceLabel}
		raw.recordLocalOrigins(sourceLabel)
		return raw, nil
	}
	return resolveExtends(raw, baseDir, sourceLabel, nil, 0)
}

func decodeStrict(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: empty JSON input")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: decode JSON: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: unexpected trailing JSON data")
		}
		return nil, fmt.Errorf("policy: trailing JSON data: %w", err)
	}
	return &p, nil
}

// LoadFile reads, parses, resolves extends, and validates a policy JSON file from path.
func LoadFile(path string) (*Policy, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", path, err)
	}
	p, err := ParseWithBaseDir(data, filepath.Dir(absPath), absPath)
	if err != nil {
		return nil, fmt.Errorf("policy: %s: %w", path, err)
	}
	return p, nil
}

// LoadDir auto-detects syubil.rules.json in dir.
// If the file does not exist, it returns (nil, nil).
func LoadDir(dir string) (*Policy, error) {
	path := filepath.Join(dir, DefaultFilename)
	_, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("policy: stat %q: %w", path, err)
	}
	return LoadFile(path)
}

// Validate checks a Policy for schema correctness, unique rule IDs, valid
// severities, and compilable regexes.
func Validate(p *Policy) error {
	return validateRaw(p)
}

func validateRaw(p *Policy) error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if p.Version != SupportedVersion && p.Version != SupportedVersionV2 {
		return fmt.Errorf("policy: unsupported version %q (expected %q or %q)", p.Version, SupportedVersion, SupportedVersionV2)
	}
	if p.Version == SupportedVersion {
		if len(p.Extends) > 0 || len(p.ForbidTypes) > 0 || len(p.RequirePatterns) > 0 ||
			len(p.RequiredFiles) > 0 || len(p.NamingRules) > 0 || len(p.DocRules) > 0 ||
			len(p.ComplexityLimits) > 0 || len(p.StructTagRules) > 0 || len(p.ForbidDirectives) > 0 {
			return errors.New(`policy: v2 features (extends, forbid_types, require_patterns, required_files, naming_rules, doc_rules, complexity_limits, struct_tag_rules, forbid_directives) require "version": "2"`)
		}
	}

	seenIDs := make(map[string]struct{})
	checkID := func(section, id string, idx int) error {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" {
			return fmt.Errorf("policy: %s[%d]: id is required", section, idx)
		}
		if _, dup := seenIDs[trimmed]; dup {
			return fmt.Errorf("policy: duplicate rule id %q", trimmed)
		}
		seenIDs[trimmed] = struct{}{}
		return nil
	}

	for i, ext := range p.Extends {
		if strings.TrimSpace(ext) == "" {
			return fmt.Errorf("policy: extends[%d] is empty", i)
		}
	}

	for i, r := range p.ImportRules {
		if err := checkID("import_rules", r.ID, i); err != nil {
			return err
		}
		if len(r.AllowOnly) == 0 && len(r.Forbid) == 0 {
			return fmt.Errorf("policy: import_rules[%d] (%s): at least one of allow_only or forbid is required", i, r.ID)
		}
		if err := validateSeverity("import_rules", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("import_rules", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("import_rules", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
		if err := validateGlobList("import_rules", r.ID, "allow_only", r.AllowOnly); err != nil {
			return err
		}
		if err := validateGlobList("import_rules", r.ID, "forbid", r.Forbid); err != nil {
			return err
		}
	}

	for i, r := range p.ForbidCalls {
		if err := checkID("forbid_calls", r.ID, i); err != nil {
			return err
		}
		if strings.TrimSpace(r.Func) == "" {
			return fmt.Errorf("policy: forbid_calls[%d] (%s): func is required", i, r.ID)
		}
		if err := validateSeverity("forbid_calls", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("forbid_calls", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_calls", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.ForbidTypes {
		if err := checkID("forbid_types", r.ID, i); err != nil {
			return err
		}
		if len(r.Types) == 0 {
			return fmt.Errorf("policy: forbid_types[%d] (%s): types is required", i, r.ID)
		}
		for _, typ := range r.Types {
			if strings.TrimSpace(typ) == "" {
				return fmt.Errorf("policy: forbid_types[%d] (%s): empty type entry", i, r.ID)
			}
		}
		for _, ctx := range r.Contexts {
			switch strings.ToLower(strings.TrimSpace(ctx)) {
			case "field", "param", "return", "var":
			default:
				return fmt.Errorf("policy: forbid_types[%d] (%s): invalid context %q (expected field, param, return, or var)", i, r.ID, ctx)
			}
		}
		if err := validateSeverity("forbid_types", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("forbid_types", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_types", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_types", r.ID, "exempt_globs", r.ExemptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.ForbidPatterns {
		if err := checkID("forbid_patterns", r.ID, i); err != nil {
			return err
		}
		if r.Regex == "" {
			return fmt.Errorf("policy: forbid_patterns[%d] (%s): regex is required", i, r.ID)
		}
		if _, err := regexp.Compile(r.Regex); err != nil {
			return fmt.Errorf("policy: forbid_patterns[%d] (%s): invalid regex %q: %w", i, r.ID, r.Regex, err)
		}
		if err := validateSeverity("forbid_patterns", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("forbid_patterns", r.ID, "file_globs", r.FileGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_patterns", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.RequirePatterns {
		if err := checkID("require_patterns", r.ID, i); err != nil {
			return err
		}
		if r.Regex == "" {
			return fmt.Errorf("policy: require_patterns[%d] (%s): regex is required", i, r.ID)
		}
		if _, err := regexp.Compile(r.Regex); err != nil {
			return fmt.Errorf("policy: require_patterns[%d] (%s): invalid regex %q: %w", i, r.ID, r.Regex, err)
		}
		if err := validateSeverity("require_patterns", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("require_patterns", r.ID, "file_globs", r.FileGlobs); err != nil {
			return err
		}
		if err := validateGlobList("require_patterns", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("require_patterns", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.RequiredFiles {
		if err := checkID("required_files", r.ID, i); err != nil {
			return err
		}
		if len(r.Paths) == 0 && len(r.AnyOf) == 0 {
			return fmt.Errorf("policy: required_files[%d] (%s): at least one of paths or any_of is required", i, r.ID)
		}
		if r.MinBytes < 0 {
			return fmt.Errorf("policy: required_files[%d] (%s): min_bytes must be >= 0", i, r.ID)
		}
		if err := validateSeverity("required_files", r.ID, r.Severity); err != nil {
			return err
		}
	}

	for i, r := range p.NamingRules {
		if err := checkID("naming_rules", r.ID, i); err != nil {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(r.Target)) {
		case "error", "package", "file", "func", "exported_func", "exported_type", "interface":
		default:
			return fmt.Errorf("policy: naming_rules[%d] (%s): invalid target %q", i, r.ID, r.Target)
		}
		if r.Pattern == "" && r.ForbidPattern == "" && len(r.ForbidNames) == 0 {
			return fmt.Errorf("policy: naming_rules[%d] (%s): at least one of pattern, forbid_pattern, or forbid_names is required", i, r.ID)
		}
		if r.Pattern != "" {
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return fmt.Errorf("policy: naming_rules[%d] (%s): invalid pattern %q: %w", i, r.ID, r.Pattern, err)
			}
		}
		if r.ForbidPattern != "" {
			if _, err := regexp.Compile(r.ForbidPattern); err != nil {
				return fmt.Errorf("policy: naming_rules[%d] (%s): invalid forbid_pattern %q: %w", i, r.ID, r.ForbidPattern, err)
			}
		}
		if err := validateSeverity("naming_rules", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("naming_rules", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("naming_rules", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.DocRules {
		if err := checkID("doc_rules", r.ID, i); err != nil {
			return err
		}
		if r.MinCommentWords < 0 {
			return fmt.Errorf("policy: doc_rules[%d] (%s): min_comment_words must be >= 0", i, r.ID)
		}
		if err := validateSeverity("doc_rules", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("doc_rules", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("doc_rules", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.ComplexityLimits {
		if err := checkID("complexity_limits", r.ID, i); err != nil {
			return err
		}
		if r.MaxFuncLines < 0 || r.MaxCyclomatic < 0 || r.MaxParams < 0 || r.MaxNesting < 0 || r.MaxFileLines < 0 {
			return fmt.Errorf("policy: complexity_limits[%d] (%s): limits must be >= 0", i, r.ID)
		}
		if r.MaxFuncLines == 0 && r.MaxCyclomatic == 0 && r.MaxParams == 0 && r.MaxNesting == 0 && r.MaxFileLines == 0 {
			return fmt.Errorf("policy: complexity_limits[%d] (%s): at least one limit must be > 0", i, r.ID)
		}
		if err := validateSeverity("complexity_limits", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("complexity_limits", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("complexity_limits", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.StructTagRules {
		if err := checkID("struct_tag_rules", r.ID, i); err != nil {
			return err
		}
		if len(r.RequireTags) == 0 && len(r.RequireTagValue) == 0 && len(r.ForbidTagValue) == 0 {
			return fmt.Errorf("policy: struct_tag_rules[%d] (%s): at least one of require_tags, require_tag_value, or forbid_tag_value is required", i, r.ID)
		}
		if r.StructRegex != "" {
			if _, err := regexp.Compile(r.StructRegex); err != nil {
				return fmt.Errorf("policy: struct_tag_rules[%d] (%s): invalid struct_regex %q: %w", i, r.ID, r.StructRegex, err)
			}
		}
		if r.FieldRegex != "" {
			if _, err := regexp.Compile(r.FieldRegex); err != nil {
				return fmt.Errorf("policy: struct_tag_rules[%d] (%s): invalid field_regex %q: %w", i, r.ID, r.FieldRegex, err)
			}
		}
		if err := validateSeverity("struct_tag_rules", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("struct_tag_rules", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("struct_tag_rules", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.ForbidDirectives {
		if err := checkID("forbid_directives", r.ID, i); err != nil {
			return err
		}
		if len(r.Directives) == 0 {
			return fmt.Errorf("policy: forbid_directives[%d] (%s): directives is required", i, r.ID)
		}
		for _, d := range r.Directives {
			if strings.TrimSpace(d) == "" {
				return fmt.Errorf("policy: forbid_directives[%d] (%s): empty directive entry", i, r.ID)
			}
		}
		if err := validateSeverity("forbid_directives", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("forbid_directives", r.ID, "scope_globs", r.ScopeGlobs); err != nil {
			return err
		}
		if err := validateGlobList("forbid_directives", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	for i, r := range p.FileRules {
		if err := checkID("file_rules", r.ID, i); err != nil {
			return err
		}
		if r.MaxLines < 0 {
			return fmt.Errorf("policy: file_rules[%d] (%s): max_lines must be >= 0", i, r.ID)
		}
		if r.MaxFuncLines < 0 {
			return fmt.Errorf("policy: file_rules[%d] (%s): max_func_lines must be >= 0", i, r.ID)
		}
		if r.MaxLines == 0 && r.MaxFuncLines == 0 && r.RequireHeader == "" && !r.RequireContractsOnExported {
			return fmt.Errorf("policy: file_rules[%d] (%s): at least one file constraint must be set", i, r.ID)
		}
		if err := validateSeverity("file_rules", r.ID, r.Severity); err != nil {
			return err
		}
		if err := validateGlobList("file_rules", r.ID, "file_globs", r.FileGlobs); err != nil {
			return err
		}
		if err := validateGlobList("file_rules", r.ID, "except_globs", r.ExceptGlobs); err != nil {
			return err
		}
	}

	if p.LayerDAG != nil {
		if err := validateSeverity("layer_dag", "layer_dag", p.LayerDAG.Severity); err != nil {
			return err
		}
		seenLayers := make(map[string]struct{}, len(p.LayerDAG.Layers))
		for i, layer := range p.LayerDAG.Layers {
			norm := normalizePattern(layer)
			if norm == "" {
				return fmt.Errorf("policy: layer_dag.layers[%d]: empty layer entry", i)
			}
			if _, dup := seenLayers[norm]; dup {
				return fmt.Errorf("policy: layer_dag.layers[%d]: duplicate layer %q", i, layer)
			}
			seenLayers[norm] = struct{}{}
		}
	}

	return nil
}

// InheritanceChain returns the resolved policy inheritance chain (base to leaf).
func (p *Policy) InheritanceChain() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.resolvedChain))
	copy(out, p.resolvedChain)
	return out
}

// ActiveRules returns explanations for every active rule in the policy.
func (p *Policy) ActiveRules() []RuleExplanation {
	if p == nil {
		return nil
	}
	var out []RuleExplanation
	sevOrDefault := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "error"
		}
		return strings.ToLower(strings.TrimSpace(s))
	}
	originOf := func(id string) []string {
		if p.ruleOrigins == nil {
			return p.InheritanceChain()
		}
		if ch, ok := p.ruleOrigins[id]; ok && len(ch) > 0 {
			cp := make([]string, len(ch))
			copy(cp, ch)
			return cp
		}
		return p.InheritanceChain()
	}

	for _, r := range p.ImportRules {
		out = append(out, RuleExplanation{ID: r.ID, Category: "import_rules", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ForbidCalls {
		out = append(out, RuleExplanation{ID: r.ID, Category: "forbid_calls", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ForbidTypes {
		out = append(out, RuleExplanation{ID: r.ID, Category: "forbid_types", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ForbidPatterns {
		out = append(out, RuleExplanation{ID: r.ID, Category: "forbid_patterns", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.RequirePatterns {
		out = append(out, RuleExplanation{ID: r.ID, Category: "require_patterns", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.RequiredFiles {
		out = append(out, RuleExplanation{ID: r.ID, Category: "required_files", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.NamingRules {
		out = append(out, RuleExplanation{ID: r.ID, Category: "naming_rules", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.DocRules {
		out = append(out, RuleExplanation{ID: r.ID, Category: "doc_rules", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ComplexityLimits {
		out = append(out, RuleExplanation{ID: r.ID, Category: "complexity_limits", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.StructTagRules {
		out = append(out, RuleExplanation{ID: r.ID, Category: "struct_tag_rules", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.ForbidDirectives {
		out = append(out, RuleExplanation{ID: r.ID, Category: "forbid_directives", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	for _, r := range p.FileRules {
		out = append(out, RuleExplanation{ID: r.ID, Category: "file_rules", Severity: sevOrDefault(r.Severity), Message: r.Message, AutofixHint: r.AutofixHint, Rationale: r.Rationale, Chain: originOf(r.ID)})
	}
	if p.LayerDAG != nil {
		out = append(out, RuleExplanation{ID: "layer_dag", Category: "layer_dag", Severity: sevOrDefault(p.LayerDAG.Severity), Message: p.LayerDAG.Message, AutofixHint: p.LayerDAG.AutofixHint, Rationale: p.LayerDAG.Rationale, Chain: originOf("layer_dag")})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ExplainRule returns the RuleExplanation for ruleID if present in p.
func (p *Policy) ExplainRule(ruleID string) (RuleExplanation, bool) {
	for _, r := range p.ActiveRules() {
		if r.ID == ruleID {
			return r, true
		}
	}
	return RuleExplanation{}, false
}

func validateSeverity(section, id, sev string) error {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "", "error", "warning", "note":
		return nil
	default:
		return fmt.Errorf("policy: %s (%s): invalid severity %q (expected error, warning, or note)", section, id, sev)
	}
}

func validateGlobList(section, id, field string, globs []string) error {
	for i, g := range globs {
		if strings.TrimSpace(g) == "" {
			return fmt.Errorf("policy: %s (%s): %s[%d] is empty", section, id, field, i)
		}
	}
	return nil
}

func resolveSeverity(sev string) (report.Severity, report.Status) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "warning":
		return report.SeverityWarning, report.StatusWarning
	case "note":
		return report.SeverityNote, report.StatusWarning
	default:
		return report.SeverityError, report.StatusFailed
	}
}

// StarterJSON returns a clean, valid syubil.rules.json v1 template for `syubil policy init`.
func StarterJSON() []byte {
	return []byte(`{
  "version": "1",
  "import_rules": [
    {
      "id": "forbid-internal-from-pkg",
      "scope_globs": ["pkg/**"],
      "forbid": ["**/internal/**"],
      "except_globs": ["**/*_test.go"],
      "message": "Public packages under pkg/ must not import internal/ packages.",
      "severity": "error"
    }
  ],
  "forbid_calls": [
    {
      "id": "no-fmt-println-in-pkg",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "pkg": "fmt",
      "func": "Println",
      "message": "Use structured logging instead of fmt.Println in library packages.",
      "severity": "warning"
    },
    {
      "id": "no-os-exit-outside-cmd",
      "scope_globs": ["**/*.go"],
      "except_globs": ["cmd/**", "**/*_test.go"],
      "pkg": "os",
      "func": "Exit",
      "message": "Return errors instead of calling os.Exit outside cmd/.",
      "severity": "error"
    },
    {
      "id": "no-panic-in-prod",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "func": "panic",
      "message": "Return an error instead of calling panic in production code.",
      "severity": "error"
    }
  ],
  "forbid_patterns": [
    {
      "id": "no-gomod-replace",
      "file_globs": ["go.mod"],
      "regex": "^\\s*replace\\s+",
      "message": "Local replace directives are forbidden in go.mod.",
      "severity": "error"
    }
  ],
  "file_rules": [
    {
      "id": "spdx-and-length-limits",
      "file_globs": ["**/*.go"],
      "except_globs": ["vendor/**", "**/*_generated.go"],
      "max_lines": 1000,
      "max_func_lines": 150,
      "require_header": "// SPDX-License-Identifier:",
      "message": "Go files must stay concise and carry an SPDX license header.",
      "severity": "error"
    }
  ],
  "layer_dag": {
    "layers": [
      "pkg/core",
      "pkg/service",
      "cmd"
    ],
    "forbid_cycles": true,
    "message": "Imports must respect the declared architectural layer order.",
    "severity": "error"
  }
}
`)
}

// StarterV2JSON returns a syubil.rules.json v2 template for `syubil policy init --v2`.
func StarterV2JSON(presets []string) []byte {
	if len(presets) == 0 {
		presets = []string{"preset:go-strict", "preset:security-hardened"}
	}
	extBytes, _ := json.Marshal(presets)
	return []byte(fmt.Sprintf(`{
  "version": "2",
  "extends": %s,
  "forbid_types": [
    {
      "id": "no-float32-in-pkg",
      "scope_globs": ["pkg/**"],
      "exempt_globs": ["**/*_test.go"],
      "types": ["float32"],
      "message": "Use float64 for numeric precision in pkg/.",
      "autofix_hint": "Replace float32 with float64.",
      "rationale": "Avoids silent precision loss in calculations.",
      "severity": "warning"
    }
  ],
  "required_files": [
    {
      "id": "require-go-mod",
      "paths": ["go.mod"],
      "message": "Repository root must contain go.mod.",
      "severity": "error"
    }
  ],
  "naming_rules": [
    {
      "id": "exported-errors-prefix",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "target": "error",
      "pattern": "^Err[A-Z]",
      "message": "Exported sentinel errors must start with Err.",
      "autofix_hint": "Rename sentinel error variable to Err<Name>.",
      "severity": "warning"
    },
    {
      "id": "no-vague-packages",
      "scope_globs": ["**/*.go"],
      "target": "package",
      "forbid_names": ["util", "utils", "misc", "helpers", "common"],
      "message": "Avoid vague package names; name packages by what they provide.",
      "severity": "warning"
    }
  ],
  "struct_tag_rules": [
    {
      "id": "redact-sensitive-json-fields",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "field_regex": "(?i)(password|secret|token|apikey|privatekey)",
      "require_tag_value": {"json": "-"},
      "message": "Sensitive struct fields must carry json:\"-\" to prevent accidental serialization.",
      "autofix_hint": "Add ` + "`json:\\\"-\\\"`" + ` struct tag to the sensitive field.",
      "severity": "error"
    }
  ],
  "forbid_directives": [
    {
      "id": "no-unsafe-directives",
      "scope_globs": ["**/*.go"],
      "except_globs": ["**/*_test.go"],
      "directives": ["go:linkname", "go:noescape", "syubil:ignore"],
      "message": "Unsafe compiler or bypass directives are forbidden.",
      "severity": "error"
    },
    {
      "id": "nolint-requires-reason",
      "scope_globs": ["**/*.go"],
      "directives": ["nolint"],
      "require_reason": true,
      "message": "Every //nolint directive must include an explicit // reason comment.",
      "autofix_hint": "Append '// <reason>' after the //nolint directive.",
      "severity": "warning"
    }
  ],
  "complexity_limits": [
    {
      "id": "pkg-complexity-caps",
      "scope_globs": ["pkg/**"],
      "except_globs": ["**/*_test.go"],
      "max_func_lines": 150,
      "max_cyclomatic": 25,
      "max_params": 8,
      "max_nesting": 6,
      "max_file_lines": 1200,
      "message": "Keep functions and files bounded for maintainability.",
      "severity": "warning"
    }
  ]
}
`, string(extBytes)))
}
