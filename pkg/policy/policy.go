// SPDX-License-Identifier: Apache-2.0

// Package policy implements SYUBIL032, a declarative project-wide hard-rules
// policy engine loaded from syubil.rules.json.
//
// It enforces five domain-agnostic rule families using only the Go standard
// library:
//   - import_rules: scoped allow_only and forbid import boundaries
//   - forbid_calls: AST-verified banned function and builtin calls
//   - forbid_patterns: regex bans across source, docs, and config files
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
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RulePolicy is the canonical Syubil rule ID for policy violations.
	RulePolicy = "SYUBIL032"

	// DefaultFilename is the standard policy filename discovered by LoadDir.
	DefaultFilename = "syubil.rules.json"

	// SupportedVersion is the only schema version accepted by Parse/Validate.
	SupportedVersion = "1"
)

// AllRuleIDs returns all rule IDs implemented by pkg/policy in canonical order.
func AllRuleIDs() []string {
	return []string{RulePolicy}
}

// Policy is the root schema for syubil.rules.json.
type Policy struct {
	Version        string              `json:"version"`
	ImportRules    []ImportRule        `json:"import_rules,omitempty"`
	ForbidCalls    []ForbidCallRule    `json:"forbid_calls,omitempty"`
	ForbidPatterns []ForbidPatternRule `json:"forbid_patterns,omitempty"`
	FileRules      []FileRule          `json:"file_rules,omitempty"`
	LayerDAG       *LayerDAG           `json:"layer_dag,omitempty"`
}

// ImportRule enforces import path allowlists and denylists within matching Go files.
//
// Evaluation semantics for each import in a scoped file:
//   - If both Forbid and AllowOnly are set, an import is rejected when it matches
//     Forbid and does not match AllowOnly.
//   - If only Forbid is set, any import matching Forbid is rejected.
//   - If only AllowOnly is set, any import not matching AllowOnly is rejected.
type ImportRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	AllowOnly   []string `json:"allow_only,omitempty"`
	Forbid      []string `json:"forbid,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
}

// ForbidCallRule bans AST-verified calls to a package function or builtin.
// When Pkg is empty, Func matches unqualified calls such as builtins (e.g. "panic").
// When Pkg is non-empty, Pkg matches either the full import path or default package
// name (resolving local aliases and dot imports), and Func matches the callee name.
type ForbidCallRule struct {
	ID          string   `json:"id"`
	ScopeGlobs  []string `json:"scope_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Pkg         string   `json:"pkg,omitempty"`
	Func        string   `json:"func"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
}

// ForbidPatternRule bans lines matching a regular expression across scoped files.
type ForbidPatternRule struct {
	ID          string   `json:"id"`
	FileGlobs   []string `json:"file_globs,omitempty"`
	ExceptGlobs []string `json:"except_globs,omitempty"`
	Regex       string   `json:"regex"`
	Message     string   `json:"message,omitempty"`
	Severity    string   `json:"severity,omitempty"`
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
}

// LayerDAG enforces an ordered architectural layer hierarchy and optional cycle bans.
// Layers are ordered from lowest foundation (index 0) to highest consumer.
// A package in layer i may only import packages in layers <= i.
type LayerDAG struct {
	Layers       []string `json:"layers,omitempty"`
	ForbidCycles bool     `json:"forbid_cycles,omitempty"`
	Message      string   `json:"message,omitempty"`
	Severity     string   `json:"severity,omitempty"`
}

// Parse decodes a strict syubil.rules.json payload and validates it.
// Unknown JSON fields and trailing tokens are rejected.
func Parse(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: empty JSON input")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: decode JSON: %w", err)
	}

	// Reject trailing tokens after the root object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, errors.New("policy: unexpected trailing JSON data")
		}
		return nil, fmt.Errorf("policy: trailing JSON data: %w", err)
	}

	if err := Validate(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadFile reads, parses, and validates a policy JSON file from path.
func LoadFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", path, err)
	}
	p, err := Parse(data)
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
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if p.Version != SupportedVersion {
		return fmt.Errorf("policy: unsupported version %q (expected %q)", p.Version, SupportedVersion)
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

// StarterJSON returns a clean, valid syubil.rules.json template for `syubil policy init`.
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
