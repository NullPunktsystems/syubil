// Package config implements zero-dependency syubil.toml configuration loading,
// verification profiles, per-rule overrides, glob exclusions, and deterministic
// config hashing for incremental caching.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/elfcheck"
	"github.com/NullPunktsystems/syubil/pkg/extgate"
	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

// AllRuleIDs lists all 34 orthogonal built-in Syubil rule identifiers in canonical order.
var AllRuleIDs = []string{
	"SYUBIL001", // Division by zero (prover)
	"SYUBIL002", // Math domain violation: Sqrt, Acos, Asin, Log (prover)
	"SYUBIL003", // NaN-bypass clamp (prover)
	"SYUBIL004", // Slice out-of-bounds (prover)
	"SYUBIL005", // Nil pointer dereference (prover)
	"SYUBIL006", // Resource / context / ticker / goroutine leak (safety)
	"SYUBIL007", // Unsafe slice / backing-array aliasing (safety)
	"SYUBIL008", // Flaky wall-clock test assertion / sleep (safety)
	"SYUBIL009", // Integer overflow / unbounded allocation / zip-bomb (safety)
	"SYUBIL010", // Unchecked type assertion & ignored writable Close() (safety)
	"SYUBIL011", // Hot-loop heap escapes & //syubil:no_alloc/zero_alloc (alloccheck)
	"SYUBIL012", // Path traversal & Lstat->Open symlink TOCTOU (security)
	"SYUBIL013", // Command & HTML/template injection (security)
	"SYUBIL014", // Weak crypto, math/rand secrets, timing leaks, TLS, GCM nonce (cryptocheck)
	"SYUBIL015", // HTTP client/server timeouts, unbounded body reads, resp.Body.Close, SSRF (netcheck)
	"SYUBIL016", // Polyglot AST + text/config secret & credential scanner (secretscan)
	"SYUBIL017", // Static AB-BA mutex deadlock cycle (lockcheck)
	"SYUBIL018", // Recursive self-deadlock on non-reentrant mutex (lockcheck)
	"SYUBIL019", // Holding lock across blocking I/O or channel ops (concurrency)
	"SYUBIL020", // Loop time.After leak, unbuffered signal chan, value-copied sync primitives (concurrency)
	"SYUBIL021", // Accidental O(N^2) & hot-loop traps (complexity)
	"SYUBIL022", // Go production hygiene: %w wrapping, dropped context, defer in loop (hygiene)
	"SYUBIL023", // SMT deadcode, unreachable branch & tautological guard prover (deadcode)
	"SYUBIL024", // Declarative architecture DAG & layer-boundary enforcer (archcheck)
	"SYUBIL025", // Static shared-memory data-race & goroutine-capture prover (racecheck)
	"SYUBIL026", // Go public API breaking-change diff: syubil compat (apiwatch)
	"SYUBIL027", // SQL injection & DB resource safety: rows.Close, rows.Err, tx.Rollback (sqlcheck)
	"SYUBIL028", // Supply-chain & module hygiene: local replace, CGO/unsafe, deprecated, go.sum (depcheck)
	"SYUBIL029", // File line-count limit enforcer (lineguard)
	"SYUBIL030", // CGO / FFI pointer-pinning & C-heap leak prover (cgocheck)
	"SYUBIL031", // Swallowed error & silent failure prover (errcheck)
	"SYUBIL032", // Project-wide hard-rules policy engine: syubil.rules.json (policy)
	"SYUBIL033", // Nil-interface trap, nil-map write, nil context & nil panic prover (nilflow)
	"SYUBIL034", // Shadowed err, unkeyed external literals & range-mutation prover (structcheck)
	"SYUBIL035", // Struct lifecycle & state-machine verifier: double-close, use-after-close, Reset drift, uninit map (lifecycle)
}

// TestConfig configures `syubil test` execution behavior.
type TestConfig struct {
	Race           bool `json:"race"`
	Repeat         int  `json:"repeat"`
	Proptest       bool `json:"proptest"`
	FailFastStatic bool `json:"fail_fast_static"`
}

// RuleConfig configures a single rule's enablement and severity.
type RuleConfig struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Severity string `json:"severity,omitempty"` // "error", "warning", "note", "off"
}

// Override applies path-scoped exclusions or rule adjustments.
type Override struct {
	Paths   []string              `json:"paths"`
	Exclude bool                  `json:"exclude,omitempty"`
	Rules   map[string]RuleConfig `json:"rules,omitempty"`
}

// Config is the complete Syubil verification configuration.
type Config struct {
	Profile      string                `json:"profile"`
	MaxWorkers   int                   `json:"max_workers"`
	TimeoutMS    int                   `json:"timeout_ms"`
	CacheDir     string                `json:"cache_dir"`
	NoCache      bool                  `json:"no_cache"`
	Baseline        string                `json:"baseline,omitempty"`
	BaselineRatchet bool                  `json:"baseline_ratchet,omitempty"`
	FailOn       string                `json:"fail_on"` // "error" or "warning"
	IncludeTests bool                  `json:"include_tests"`
	Exclude      []string              `json:"exclude,omitempty"`
	Rules        map[string]RuleConfig `json:"rules"`
	Overrides     []Override             `json:"overrides,omitempty"`
	Test          TestConfig             `json:"test"`
	Git           gitguard.Config        `json:"git"`
	LineGuard     lineguard.Config       `json:"lineguard"`
	Secrets       secretscan.Config      `json:"secrets"`
	Arch          archcheck.ArchRules    `json:"arch"`
	BinaryAudit   elfcheck.Config        `json:"binary_audit"`
	ExternalGates []extgate.ExternalGate `json:"external_gates,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

// DefaultConfig returns the "balanced" profile configuration.
func DefaultConfig() *Config {
	cfg, _ := ForProfile("balanced")
	return cfg
}

// ForProfile returns a pre-tuned configuration for one of:
// "strict", "balanced", "fast", "ci", or "security".
func ForProfile(profile string) (*Config, error) {
	name := strings.ToLower(strings.TrimSpace(profile))
	if name == "" {
		name = "balanced"
	}

	cfg := &Config{
		Profile:    name,
		MaxWorkers: 0, // 0 = runtime.GOMAXPROCS(0)
		TimeoutMS:  30000,
		CacheDir:   ".syubil-cache",
		FailOn:     "error",
		Exclude: []string{
			"vendor/**",
			"testdata/**",
			"**/*.pb.go",
			"**/*_gen.go",
		},
		Rules: make(map[string]RuleConfig, len(AllRuleIDs)),
		Test: TestConfig{
			Race:           true,
			Repeat:         1,
			Proptest:       true,
			FailFastStatic: true,
		},
		Git:       gitguard.DefaultConfig(),
		LineGuard: lineguard.DefaultConfig(),
		Secrets:   secretscan.DefaultConfig(),
		Arch:      archcheck.DefaultOptions().Rules,
	}

	switch name {
	case "balanced":
		for _, id := range AllRuleIDs {
			sev := "warning"
			switch id {
			case "SYUBIL001", "SYUBIL002", "SYUBIL003", "SYUBIL004", "SYUBIL005",
				"SYUBIL007", "SYUBIL009",
				"SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL016",
				"SYUBIL018", "SYUBIL019", "SYUBIL027",
				"SYUBIL030", "SYUBIL032", "SYUBIL033":
				sev = "error"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}
	case "strict":
		cfg.FailOn = "warning"
		cfg.IncludeTests = true
		cfg.Test.Repeat = 3
		for _, id := range AllRuleIDs {
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
		}
	case "fast":
		cfg.TimeoutMS = 5000
		cfg.Test.Race = false
		cfg.Test.Proptest = false
		for _, id := range AllRuleIDs {
			enabled := id == "SYUBIL001" || id == "SYUBIL002" || id == "SYUBIL003" || id == "SYUBIL004" || id == "SYUBIL005"
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(enabled), Severity: "error"}
		}
	case "ci":
		cfg.FailOn = "error"
		cfg.IncludeTests = true
		cfg.TimeoutMS = 60000
		for _, id := range AllRuleIDs {
			sev := "error"
			if id == "SYUBIL008" || id == "SYUBIL010" || id == "SYUBIL011" || id == "SYUBIL015" || id == "SYUBIL017" || id == "SYUBIL020" || id == "SYUBIL021" || id == "SYUBIL022" || id == "SYUBIL023" || id == "SYUBIL026" || id == "SYUBIL031" || id == "SYUBIL034" {
				sev = "warning"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}
	case "security":
		cfg.FailOn = "error"
		cfg.IncludeTests = false
		cfg.TimeoutMS = 30000
		for _, id := range AllRuleIDs {
			switch id {
			case "SYUBIL009", "SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL015", "SYUBIL016",
				"SYUBIL017", "SYUBIL018", "SYUBIL019", "SYUBIL020",
				"SYUBIL027", "SYUBIL028", "SYUBIL030", "SYUBIL032", "SYUBIL033":
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
			case "SYUBIL008":
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(false), Severity: "off"}
			default:
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "warning"}
			}
		}
	default:
		return nil, fmt.Errorf("unknown syubil profile %q (expected strict, balanced, fast, ci, or security)", profile)
	}

	return cfg, nil
}

// LoadFile reads and parses a syubil.toml file.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := ParseTOML(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, nil
}

// Discover walks upward from dir looking for syubil.toml or .syubil.toml.
// If none is found, it returns (DefaultConfig(), "", nil).
func Discover(dir string) (*Config, string, error) {
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return nil, "", err
		}
	}
	cur, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	for {
		for _, name := range []string{"syubil.toml", ".syubil.toml"} {
			cand := filepath.Join(cur, name)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				cfg, err := LoadFile(cand)
				if err != nil {
					return nil, cand, err
				}
				return cfg, cand, nil
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return DefaultConfig(), "", nil
}

// Validate checks that all configuration values are legal.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("nil config")
	}
	switch strings.ToLower(c.Profile) {
	case "", "strict", "balanced", "fast", "ci", "security":
	default:
		return fmt.Errorf("invalid profile %q", c.Profile)
	}
	switch strings.ToLower(c.FailOn) {
	case "", "error", "warning":
	default:
		return fmt.Errorf("invalid fail_on %q (expected error or warning)", c.FailOn)
	}
	if c.MaxWorkers < 0 {
		return fmt.Errorf("max_workers must be >= 0, got %d", c.MaxWorkers)
	}
	if c.TimeoutMS < 0 {
		return fmt.Errorf("timeout_ms must be >= 0, got %d", c.TimeoutMS)
	}
	if c.Test.Repeat < 0 {
		return fmt.Errorf("test.repeat must be >= 0, got %d", c.Test.Repeat)
	}
	for id, rc := range c.Rules {
		if err := validateSeverity(id, rc.Severity); err != nil {
			return err
		}
	}
	for i, ov := range c.Overrides {
		for id, rc := range ov.Rules {
			if err := validateSeverity(fmt.Sprintf("override[%d].%s", i, id), rc.Severity); err != nil {
				return err
			}
		}
	}
	if err := c.Git.Validate(); err != nil {
		return err
	}
	for _, g := range c.ExternalGates {
		if err := extgate.ValidateGate(g); err != nil {
			return err
		}
	}
	return nil
}

func validateSeverity(label, sev string) error {
	switch strings.ToLower(sev) {
	case "", "error", "warning", "note", "off":
		return nil
	default:
		return fmt.Errorf("invalid severity %q for %s (expected error, warning, note, or off)", sev, label)
	}
}

// IsExcluded reports whether relPath matches any top-level exclude pattern
// or an override with exclude = true.
func (c *Config) IsExcluded(relPath string) bool {
	if c == nil {
		return false
	}
	norm := filepath.ToSlash(filepath.Clean(relPath))
	for _, pat := range c.Exclude {
		if MatchGlob(pat, norm) {
			return true
		}
	}
	for _, ov := range c.Overrides {
		if ov.Exclude && matchAnyGlob(ov.Paths, norm) {
			return true
		}
	}
	return false
}

// RuleEnabled reports whether ruleID is enabled for relPath.
func (c *Config) RuleEnabled(ruleID, relPath string) bool {
	if c == nil {
		return true
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	enabled := true
	if rc, ok := c.Rules[id]; ok {
		if rc.Enabled != nil {
			enabled = *rc.Enabled
		}
		if strings.EqualFold(rc.Severity, "off") {
			enabled = false
		}
	}
	norm := filepath.ToSlash(filepath.Clean(relPath))
	for _, ov := range c.Overrides {
		if !matchAnyGlob(ov.Paths, norm) {
			continue
		}
		if rc, ok := ov.Rules[id]; ok {
			if rc.Enabled != nil {
				enabled = *rc.Enabled
			}
			if strings.EqualFold(rc.Severity, "off") {
				enabled = false
			}
		}
	}
	return enabled
}

// RuleSeverity returns the effective severity ("error", "warning", "note", "off")
// for ruleID on relPath.
func (c *Config) RuleSeverity(ruleID, relPath string) string {
	if c == nil {
		return "error"
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	sev := "error"
	if rc, ok := c.Rules[id]; ok && rc.Severity != "" {
		sev = strings.ToLower(rc.Severity)
	}
	norm := filepath.ToSlash(filepath.Clean(relPath))
	for _, ov := range c.Overrides {
		if !matchAnyGlob(ov.Paths, norm) {
			continue
		}
		if rc, ok := ov.Rules[id]; ok && rc.Severity != "" {
			sev = strings.ToLower(rc.Severity)
		}
	}
	if !c.RuleEnabled(id, relPath) {
		return "off"
	}
	return sev
}

// ConfigHash returns a deterministic SHA-256 hex digest of the effective
// configuration, used to invalidate incremental proof cache entries.
func (c *Config) ConfigHash() string {
	if c == nil {
		return ""
	}
	// Normalize slices/maps via canonical JSON encoding (encoding/json sorts map keys).
	cp := *c
	cp.Exclude = append([]string(nil), c.Exclude...)
	sort.Strings(cp.Exclude)
	raw, _ := json.Marshal(cp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Template returns a clean, commented syubil.toml starter configuration.
func Template() string {
	return `# Syubil (슈빌) configuration file
# Profiles: strict | balanced | fast | ci | security
profile = "balanced"

# Fail CI on "error" or "warning"
fail_on = "error"

# Concurrency and performance (0 = auto GOMAXPROCS)
max_workers = 0
timeout_ms = 30000
cache_dir = ".syubil-cache"
include_tests = false

# Optional baseline file for gradual adoption on legacy codebases
# baseline = ".syubil-baseline.json"

exclude = [
  "vendor/**",
  "testdata/**",
  "**/*.pb.go",
  "**/*_gen.go",
]

[test]
race = true
repeat = 1
proptest = true
fail_fast_static = true

[rules]
SYUBIL001 = { enabled = true, severity = "error" }   # Division by zero
SYUBIL002 = { enabled = true, severity = "error" }   # Math domain (Sqrt/Acos/Asin/Log)
SYUBIL003 = { enabled = true, severity = "error" }   # NaN-bypass clamp
SYUBIL004 = { enabled = true, severity = "error" }   # Slice out-of-bounds
SYUBIL005 = { enabled = true, severity = "error" }   # Nil pointer dereference
SYUBIL006 = { enabled = true, severity = "warning" } # Resource / goroutine leak
SYUBIL007 = { enabled = true, severity = "error" }   # Unsafe slice / aliasing
SYUBIL008 = { enabled = true, severity = "warning" } # Flaky wall-clock test assertion
SYUBIL009 = { enabled = true, severity = "error" }   # Integer overflow / unbounded alloc
SYUBIL010 = { enabled = true, severity = "warning" } # Panic-prone assertion / nil map
SYUBIL011 = { enabled = true, severity = "error" }   # Static //syubil:no_alloc violation
SYUBIL012 = { enabled = true, severity = "error" }   # Path traversal & Lstat->Open TOCTOU
SYUBIL013 = { enabled = true, severity = "error" }   # Command / SQL / HTML injection
SYUBIL014 = { enabled = true, severity = "error" }   # Weak crypto & timing leaks
SYUBIL015 = { enabled = true, severity = "warning" } # Network / HTTP DoS traps
SYUBIL016 = { enabled = true, severity = "error" }   # Hardcoded secrets / private keys
SYUBIL017 = { enabled = true, severity = "warning" } # Static data-race detector
SYUBIL018 = { enabled = true, severity = "error" }   # WaitGroup & channel bugs
SYUBIL019 = { enabled = true, severity = "error" }   # Copy-of-lock & defer Unlock in loop
SYUBIL020 = { enabled = true, severity = "warning" } # Resource / timer leaks
SYUBIL021 = { enabled = true, severity = "warning" } # Accidental O(N^2) & hot-loop traps
SYUBIL022 = { enabled = true, severity = "warning" } # Go hygiene (%w wrap, dropped ctx, defer in loop)
SYUBIL023 = { enabled = true, severity = "warning" } # SMT deadcode & unreachable branches
SYUBIL024 = { enabled = true, severity = "error" }   # Architecture DAG & layer boundaries
SYUBIL025 = { enabled = true, severity = "error" }   # Static shared-memory data-race prover
SYUBIL026 = { enabled = true, severity = "warning" } # Hot-loop alloc & //syubil:zero_alloc
SYUBIL027 = { enabled = true, severity = "error" }   # Crypto & secret hygiene
SYUBIL028 = { enabled = true, severity = "warning" } # Public API breaking-change diff
SYUBIL029 = { enabled = true, severity = "error" }   # SQL injection & DB resource safety
SYUBIL030 = { enabled = true, severity = "error" }   # HTTP/network hardening
SYUBIL031 = { enabled = true, severity = "error" }   # Supply-chain & module hygiene
SYUBIL032 = { enabled = true, severity = "warning" } # File line-count limit (lineguard)
SYUBIL033 = { enabled = true, severity = "error" }   # Polyglot secret & credential scanner

# Example Git guard, lineguard, secrets, binary-audit, and external gate sections:
# [git]
# protected_branches = ["main", "master"]
# require_stamp = true
#
# [lineguard]
# max_lines = 1000
# extensions = [".go"]
#
# [[binary]]
# name = "cli"
# pkg = "./cmd/mycli"
# trimpath = true
# check_home_path = true
#
# [[gate.external]]
# name = "lint-docs"
# command = "python3"
# args = ["scripts/check_docs.py"]
# path_regex = "\\.md$"
# modes = ["verify", "full", "release"]
# timeout_sec = 60

# Example path-scoped override:
# [[override]]
# paths = ["examples/**", "cmd/**"]
# SYUBIL008 = { enabled = false }
`
}

// WriteTemplate writes the starter syubil.toml to path (failing if it already exists
// unless overwrite is true).
func WriteTemplate(path string, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists", path)
		}
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(Template()), 0o644)
}
