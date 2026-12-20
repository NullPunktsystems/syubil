// Package config implements zero-dependency syubil.toml configuration loading,
// verification profiles, inheritance (extends), per-rule parameters and overrides,
// glob exclusions, env/--set overrides, validation, JSON Schema export, and
// deterministic config hashing for incremental caching.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/elfcheck"
	"github.com/NullPunktsystems/syubil/pkg/extgate"
	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

// MaxExtendsDepth bounds recursive syubil.toml extends chains.
const MaxExtendsDepth = 8

// AllRuleIDs lists all 40 orthogonal built-in Syubil rule identifiers in canonical order.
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
	"SYUBIL036", // Deviant-behavior & statistical consistency miner: locks, errors, nil, guards (deviance)
	"SYUBIL037", // Logic, symmetry, copy-paste, enum exhaustiveness & dead-field prover (logiccheck)
	"SYUBIL038", // Universal typestate & resource protocol automaton (typestate)
	"SYUBIL039", // Subtle Go semantics & niche pitfalls (pitfall)
	"SYUBIL040", // CFG dataflow anomalies: use-before-nil-check, overwritten err, single-iter loop, truncating int-div, defer-shadowed return (stateflow)
}

// TestConfig configures `syubil test` execution behavior.
type TestConfig struct {
	Race           bool `json:"race"`
	Repeat         int  `json:"repeat"`
	Proptest       bool `json:"proptest"`
	FailFastStatic bool `json:"fail_fast_static"`
}

// RuleConfig configures a single rule's enablement, severity, scoping, and parameters.
type RuleConfig struct {
	Enabled      *bool          `json:"enabled,omitempty"`
	Severity     string         `json:"severity,omitempty"` // "error", "warning", "note", "off"
	Params       map[string]any `json:"params,omitempty"`
	ExcludePaths []string       `json:"exclude_paths,omitempty"`
	IgnoreFuncs  []string       `json:"ignore_funcs,omitempty"`
	MaxFindings  int            `json:"max_findings,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
}

// ParamInt returns an integer parameter from rc.Params or fallback if absent/incompatible.
func (rc RuleConfig) ParamInt(key string, fallback int) int {
	if rc.Params == nil {
		return fallback
	}
	v, ok := rc.Params[key]
	if !ok {
		return fallback
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return parsed
		}
	}
	return fallback
}

// ParamFloat returns a float64 parameter from rc.Params or fallback if absent/incompatible.
func (rc RuleConfig) ParamFloat(key string, fallback float64) float64 {
	if rc.Params == nil {
		return fallback
	}
	v, ok := rc.Params[key]
	if !ok {
		return fallback
	}
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case string:
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(n), 64); err == nil {
			return parsed
		}
	}
	return fallback
}

// ParamBool returns a bool parameter from rc.Params or fallback if absent/incompatible.
func (rc RuleConfig) ParamBool(key string, fallback bool) bool {
	if rc.Params == nil {
		return fallback
	}
	v, ok := rc.Params[key]
	if !ok {
		return fallback
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		if parsed, err := strconv.ParseBool(strings.TrimSpace(b)); err == nil {
			return parsed
		}
	}
	return fallback
}

// ParamString returns a string parameter from rc.Params or fallback if absent/incompatible.
func (rc RuleConfig) ParamString(key, fallback string) string {
	if rc.Params == nil {
		return fallback
	}
	v, ok := rc.Params[key]
	if !ok {
		return fallback
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fallback
}

// ParamStringSlice returns a []string parameter from rc.Params or fallback if absent.
func (rc RuleConfig) ParamStringSlice(key string, fallback []string) []string {
	if rc.Params == nil {
		return fallback
	}
	v, ok := rc.Params[key]
	if !ok {
		return fallback
	}
	switch s := v.(type) {
	case []string:
		return append([]string(nil), s...)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return fallback
}

// Override applies path-scoped exclusions or rule adjustments.
type Override struct {
	Paths   []string              `json:"paths"`
	Exclude bool                  `json:"exclude,omitempty"`
	Rules   map[string]RuleConfig `json:"rules,omitempty"`
}

// Config is the complete Syubil verification configuration (v0.9 + v2).
type Config struct {
	Extends         []string               `json:"extends,omitempty"`
	Profile         string                 `json:"profile"`
	MaxWorkers      int                    `json:"max_workers"`
	TimeoutMS       int                    `json:"timeout_ms"`
	CacheDir        string                 `json:"cache_dir"`
	NoCache         bool                   `json:"no_cache"`
	Baseline        string                 `json:"baseline,omitempty"`
	BaselineRatchet bool                   `json:"baseline_ratchet,omitempty"`
	FailOn          string                 `json:"fail_on"` // "error" or "warning"
	IncludeTests    bool                   `json:"include_tests"`
	Exclude         []string               `json:"exclude,omitempty"`
	Rules           map[string]RuleConfig  `json:"rules"`
	Overrides       []Override             `json:"overrides,omitempty"`
	Test            TestConfig             `json:"test"`
	Git             gitguard.Config        `json:"git"`
	LineGuard       lineguard.Config       `json:"lineguard"`
	Secrets         secretscan.Config      `json:"secrets"`
	Arch            archcheck.ArchRules    `json:"arch"`
	BinaryAudit     elfcheck.Config        `json:"binary_audit"`
	ExternalGates   []extgate.ExternalGate `json:"external_gates,omitempty"`

	// v2 sections (v0.10.0)
	Autotest  AutotestConfig  `json:"autotest"`
	Perf      PerfConfig      `json:"perf"`
	Prover    ProverConfig    `json:"prover"`
	Deviance  DevianceConfig  `json:"deviance"`
	Typestate TypestateConfig `json:"typestate"`
	Taint     TaintConfig     `json:"taint"`
	Diff      DiffConfig      `json:"diff"`
	Fuzz      FuzzConfig      `json:"fuzz"`
	Mutate    MutateConfig    `json:"mutate"`
	Report    ReportConfig    `json:"report"`
	Verify    VerifyConfig    `json:"verify"`
	Suppress  SuppressConfig  `json:"suppress"`
	Workspace WorkspaceConfig `json:"workspace"`
	LSP       LSPConfig       `json:"lsp"`
}

func boolPtr(v bool) *bool { return &v }

// DefaultConfig returns the "balanced" profile configuration.
func DefaultConfig() *Config {
	cfg, _ := ForProfile("balanced")
	return cfg
}

// LoadFile reads and parses a syubil.toml file, resolving relative `extends`
// entries against the file's parent directory.
func LoadFile(path string) (*Config, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := ParseTOMLWithBaseDir(data, filepath.Dir(absPath))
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
	norm := filepath.ToSlash(filepath.Clean(relPath))
	enabled := true
	if rc, ok := c.Rules[id]; ok {
		if rc.Enabled != nil {
			enabled = *rc.Enabled
		}
		if strings.EqualFold(rc.Severity, "off") {
			enabled = false
		}
		if enabled && len(rc.ExcludePaths) > 0 && matchAnyGlob(rc.ExcludePaths, norm) {
			enabled = false
		}
	}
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
			if enabled && len(rc.ExcludePaths) > 0 && matchAnyGlob(rc.ExcludePaths, norm) {
				enabled = false
			}
		}
	}
	return enabled
}

// RuleFuncIgnored reports whether funcName is ignored for ruleID.
func (c *Config) RuleFuncIgnored(ruleID, funcName string) bool {
	if c == nil || funcName == "" {
		return false
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	rc, ok := c.Rules[id]
	if !ok || len(rc.IgnoreFuncs) == 0 {
		return false
	}
	for _, pat := range rc.IgnoreFuncs {
		if pat == funcName || MatchGlob(pat, funcName) {
			return true
		}
	}
	return false
}

// RuleMaxFindings returns the effective MaxFindings cap for ruleID on relPath (0 = unlimited).
func (c *Config) RuleMaxFindings(ruleID, relPath string) int {
	if c == nil {
		return 0
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	limit := 0
	if rc, ok := c.Rules[id]; ok && rc.MaxFindings > 0 {
		limit = rc.MaxFindings
	}
	norm := filepath.ToSlash(filepath.Clean(relPath))
	for _, ov := range c.Overrides {
		if !matchAnyGlob(ov.Paths, norm) {
			continue
		}
		if rc, ok := ov.Rules[id]; ok && rc.MaxFindings > 0 {
			limit = rc.MaxFindings
		}
	}
	return limit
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
// configuration across all v0.9 and v2 sections, used to invalidate
// incremental proof and auto-test cache entries.
func (c *Config) ConfigHash() string {
	if c == nil {
		return ""
	}
	cp := *c
	cp.Exclude = sortedCopy(c.Exclude)
	cp.Extends = append([]string(nil), c.Extends...)
	cp.Deviance.IgnoreSymbols = sortedCopy(c.Deviance.IgnoreSymbols)
	cp.Taint.Sources = sortedCopy(c.Taint.Sources)
	cp.Taint.Sinks = sortedCopy(c.Taint.Sinks)
	cp.Taint.Sanitizers = sortedCopy(c.Taint.Sanitizers)
	cp.Autotest.ExcludePaths = sortedCopy(c.Autotest.ExcludePaths)
	cp.Mutate.Operators = sortedCopy(c.Mutate.Operators)
	cp.Mutate.ExcludePaths = sortedCopy(c.Mutate.ExcludePaths)
	cp.Suppress.ForbidRules = sortedCopy(c.Suppress.ForbidRules)
	cp.Workspace.Members = sortedCopy(c.Workspace.Members)
	if len(c.Rules) > 0 {
		cp.Rules = make(map[string]RuleConfig, len(c.Rules))
		for k, v := range c.Rules {
			rc := v
			rc.ExcludePaths = sortedCopy(v.ExcludePaths)
			rc.IgnoreFuncs = sortedCopy(v.IgnoreFuncs)
			rc.Tags = sortedCopy(v.Tags)
			cp.Rules[k] = rc
		}
	}
	raw, _ := json.Marshal(cp)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

// Template returns a clean, commented syubil.toml v2 starter configuration.
func Template() string {
	return `# Syubil (슈빌) configuration file (v2)
# Profiles: balanced | strict | fast | ci | security | zero-test | aerospace | microservice | library
# extends = ["preset:balanced"]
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

[deviance]
enabled = true
min_samples = 3
min_confidence = 0.80

[typestate]
enabled = true
auto_discover = true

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
SYUBIL010 = { enabled = true, severity = "warning" } # Unchecked type assertion / writable Close
SYUBIL011 = { enabled = true, severity = "warning" } # Hot-loop alloc & //syubil:no_alloc
SYUBIL012 = { enabled = true, severity = "error" }   # Path traversal & Lstat->Open TOCTOU
SYUBIL013 = { enabled = true, severity = "error" }   # Command & HTML/template injection
SYUBIL014 = { enabled = true, severity = "error" }   # Weak crypto & timing leaks
SYUBIL015 = { enabled = true, severity = "warning" } # HTTP/network timeouts & SSRF
SYUBIL016 = { enabled = true, severity = "error" }   # Hardcoded secrets / private keys
SYUBIL017 = { enabled = true, severity = "warning" } # Static AB-BA deadlock cycle
SYUBIL018 = { enabled = true, severity = "error" }   # Recursive self-deadlock
SYUBIL019 = { enabled = true, severity = "error" }   # Lock held across blocking I/O
SYUBIL020 = { enabled = true, severity = "warning" } # Concurrency & timer leaks
SYUBIL021 = { enabled = true, severity = "warning" } # Accidental O(N^2) & hot-loop traps
SYUBIL022 = { enabled = true, severity = "warning" } # Go hygiene (%w wrap, dropped ctx, defer in loop)
SYUBIL023 = { enabled = true, severity = "warning" } # SMT deadcode & unreachable branches
SYUBIL024 = { enabled = true, severity = "warning" } # Architecture DAG & layer boundaries
SYUBIL025 = { enabled = true, severity = "warning" } # Static shared-memory data-race prover
SYUBIL026 = { enabled = true, severity = "warning" } # Public API breaking-change diff
SYUBIL027 = { enabled = true, severity = "error" }   # SQL injection & DB resource safety
SYUBIL028 = { enabled = true, severity = "warning" } # Supply-chain & module hygiene
SYUBIL029 = { enabled = true, severity = "warning" } # File line-count limit (lineguard)
SYUBIL030 = { enabled = true, severity = "error" }   # CGO/FFI pointer-pinning & C-heap leak
SYUBIL031 = { enabled = true, severity = "warning" } # Swallowed error & silent failure prover
SYUBIL032 = { enabled = true, severity = "error" }   # Project-wide hard-rules policy engine
SYUBIL033 = { enabled = true, severity = "error" }   # Nil-interface trap & nil-map write prover
SYUBIL034 = { enabled = true, severity = "warning" } # Shadowed err, unkeyed literals & range mutation
SYUBIL035 = { enabled = true, severity = "warning" } # Struct lifecycle & state-machine verifier
SYUBIL036 = { enabled = true, severity = "warning" } # Deviant-behavior & statistical consistency miner
SYUBIL037 = { enabled = true, severity = "warning" } # Logic, symmetry, copy-paste & enum exhaustiveness
SYUBIL038 = { enabled = true, severity = "error" }   # Universal typestate & resource protocol automaton
SYUBIL039 = { enabled = true, severity = "error" }   # Subtle Go semantics & niche pitfalls
SYUBIL040 = { enabled = true, severity = "error" }   # CFG dataflow anomalies (stateflow)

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
