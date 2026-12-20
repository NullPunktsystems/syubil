// SPDX-License-Identifier: Apache-2.0

package config

// AutotestConfig configures `syubil auto-test` synthesis, batching, and caching.
type AutotestConfig struct {
	Enabled         bool     `json:"enabled"`
	BatchOverlay    bool     `json:"batch_overlay"`
	Cache           bool     `json:"cache"`
	MaxCasesPerFunc int      `json:"max_cases_per_func"`
	TimeoutSec      int      `json:"timeout_sec"`
	Race            bool     `json:"race"`
	SMTBranches     bool     `json:"smt_branches"`
	RoundTrip       bool     `json:"round_trip"`
	Algebraic       bool     `json:"algebraic"`
	ZeroValue       bool     `json:"zero_value"`
	Lifecycle       bool     `json:"lifecycle"`
	ExcludePaths    []string `json:"exclude_paths,omitempty"`
}

// DefaultAutotestConfig returns sensible defaults for [autotest].
func DefaultAutotestConfig() AutotestConfig {
	return AutotestConfig{
		Enabled:         true,
		BatchOverlay:    true,
		Cache:           true,
		MaxCasesPerFunc: 16,
		TimeoutSec:      60,
		Race:            true,
		SMTBranches:     true,
		RoundTrip:       true,
		Algebraic:       true,
		ZeroValue:       true,
		Lifecycle:       true,
	}
}

// PerfConfig configures execution performance, caching, and profiling options.
type PerfConfig struct {
	MaxWorkers      int    `json:"max_workers"`
	UseFastParse    bool   `json:"use_fast_parse"`
	CacheVersion    int    `json:"cache_version"`
	MtimeShortcut   bool   `json:"mtime_shortcut"`
	DepInvalidation bool   `json:"dep_invalidation"`
	ShareWorkspace  bool   `json:"share_workspace"`
	ProfileCPU      string `json:"profile_cpu,omitempty"`
	ProfileMem      string `json:"profile_mem,omitempty"`
}

// DefaultPerfConfig returns sensible defaults for [perf].
func DefaultPerfConfig() PerfConfig {
	return PerfConfig{
		MaxWorkers:      0,
		UseFastParse:    true,
		CacheVersion:    2,
		MtimeShortcut:   true,
		DepInvalidation: true,
		ShareWorkspace:  true,
	}
}

// ProverConfig configures the zero-annotation SMT prover and inference engine.
type ProverConfig struct {
	MaxPathDepth    int  `json:"max_path_depth"`
	FuelLimit       int  `json:"fuel_limit"`
	CrossPkgInfer   bool `json:"cross_pkg_infer"`
	TypedMode       bool `json:"typed_mode"`
	SMTTimeoutMS    int  `json:"smt_timeout_ms"`
	StrictContracts bool `json:"strict_contracts"`
}

// DefaultProverConfig returns sensible defaults for [prover].
func DefaultProverConfig() ProverConfig {
	return ProverConfig{
		MaxPathDepth:    32,
		FuelLimit:       10000,
		CrossPkgInfer:   true,
		TypedMode:       false,
		SMTTimeoutMS:    5000,
		StrictContracts: false,
	}
}

// DevianceConfig configures SYUBIL036 statistical deviant-behavior mining.
type DevianceConfig struct {
	Enabled       bool     `json:"enabled"`
	MinSamples    int      `json:"min_samples"`
	MinConfidence float64  `json:"min_confidence"`
	CheckLocks    bool     `json:"check_locks"`
	CheckErrors   bool     `json:"check_errors"`
	CheckNil      bool     `json:"check_nil"`
	CheckGuards   bool     `json:"check_guards"`
	IgnoreSymbols []string `json:"ignore_symbols,omitempty"`
}

// DefaultDevianceConfig returns sensible defaults for [deviance].
func DefaultDevianceConfig() DevianceConfig {
	return DevianceConfig{
		Enabled:       true,
		MinSamples:    3,
		MinConfidence: 0.80,
		CheckLocks:    true,
		CheckErrors:   true,
		CheckNil:      true,
		CheckGuards:   true,
	}
}

// TypestatePair defines a custom acquire/release protocol pair for SYUBIL038.
type TypestatePair struct {
	Type    string   `json:"type,omitempty"`
	Acquire string   `json:"acquire"`
	Release string   `json:"release"`
	Use     []string `json:"use,omitempty"`
}

// TypestateConfig configures SYUBIL038 universal typestate & protocol checking.
type TypestateConfig struct {
	Enabled            bool            `json:"enabled"`
	AutoDiscover       bool            `json:"auto_discover"`
	CheckDoubleClose   bool            `json:"check_double_close"`
	CheckUseAfterClose bool            `json:"check_use_after_close"`
	CheckLeaks         bool            `json:"check_leaks"`
	Pairs              []TypestatePair `json:"pairs,omitempty"`
}

// DefaultTypestateConfig returns sensible defaults for [typestate].
func DefaultTypestateConfig() TypestateConfig {
	return TypestateConfig{
		Enabled:            true,
		AutoDiscover:       true,
		CheckDoubleClose:   true,
		CheckUseAfterClose: true,
		CheckLeaks:         true,
	}
}

// TaintCustomRule defines a custom taint flow rule in [[taint.rule]].
type TaintCustomRule struct {
	ID         string   `json:"id"`
	Sources    []string `json:"sources,omitempty"`
	Sinks      []string `json:"sinks,omitempty"`
	Sanitizers []string `json:"sanitizers,omitempty"`
	Severity   string   `json:"severity,omitempty"`
	Message    string   `json:"message,omitempty"`
}

// TaintConfig configures custom taint sources, sinks, and sanitizers.
type TaintConfig struct {
	Enabled     bool              `json:"enabled"`
	MaxDepth    int               `json:"max_depth"`
	Sources     []string          `json:"sources,omitempty"`
	Sinks       []string          `json:"sinks,omitempty"`
	Sanitizers  []string          `json:"sanitizers,omitempty"`
	CustomRules []TaintCustomRule `json:"custom_rules,omitempty"`
}

// DefaultTaintConfig returns sensible defaults for [taint].
func DefaultTaintConfig() TaintConfig {
	return TaintConfig{
		Enabled:  true,
		MaxDepth: 8,
	}
}

// DiffConfig configures `syubil diff` and changed-file analysis.
type DiffConfig struct {
	BaseRef       string `json:"base_ref"`
	EquivCheck    bool   `json:"equiv_check"`
	OnlyChanged   bool   `json:"only_changed"`
	ContextLines  int    `json:"context_lines"`
	FailOnNewOnly bool   `json:"fail_on_new_only"`
}

// DefaultDiffConfig returns sensible defaults for [diff].
func DefaultDiffConfig() DiffConfig {
	return DiffConfig{
		BaseRef:       "HEAD",
		EquivCheck:    false,
		OnlyChanged:   true,
		ContextLines:  3,
		FailOnNewOnly: true,
	}
}

// FuzzConfig configures `syubil fuzz` execution.
type FuzzConfig struct {
	DurationSec   int    `json:"duration_sec"`
	Workers       int    `json:"workers"`
	SeedDir       string `json:"seed_dir,omitempty"`
	MaxCorpusSize int    `json:"max_corpus_size"`
	Minimize      bool   `json:"minimize"`
}

// DefaultFuzzConfig returns sensible defaults for [fuzz].
func DefaultFuzzConfig() FuzzConfig {
	return FuzzConfig{
		DurationSec:   30,
		Workers:       0,
		MaxCorpusSize: 1000,
		Minimize:      true,
	}
}

// MutateConfig configures `syubil mutate` mutation testing.
type MutateConfig struct {
	Enabled      bool     `json:"enabled"`
	MinScore     float64  `json:"min_score"`
	TimeoutSec   int      `json:"timeout_sec"`
	Workers      int      `json:"workers"`
	Operators    []string `json:"operators,omitempty"`
	ExcludePaths []string `json:"exclude_paths,omitempty"`
}

// DefaultMutateConfig returns sensible defaults for [mutate].
func DefaultMutateConfig() MutateConfig {
	return MutateConfig{
		Enabled:    false,
		MinScore:   70.0,
		TimeoutSec: 30,
		Workers:    0,
	}
}

// ReportConfig configures output formatting and reporting limits.
type ReportConfig struct {
	Format        string `json:"format"` // "terminal", "json", "sarif", "markdown", "compact"
	Output        string `json:"output,omitempty"`
	ShowSnippets  bool   `json:"show_snippets"`
	Color         string `json:"color"` // "auto", "always", "never"
	MaxFindings   int    `json:"max_findings"`
	GroupBy       string `json:"group_by"` // "file", "rule", "severity"
	SARIFCategory string `json:"sarif_category,omitempty"`
}

// DefaultReportConfig returns sensible defaults for [report].
func DefaultReportConfig() ReportConfig {
	return ReportConfig{
		Format:        "terminal",
		ShowSnippets:  true,
		Color:         "auto",
		MaxFindings:   0,
		GroupBy:       "file",
		SARIFCategory: "syubil",
	}
}

// VerifyConfig configures `syubil verify` pipeline stages.
type VerifyConfig struct {
	Stages          []string `json:"stages,omitempty"`
	FailFast        bool     `json:"fail_fast"`
	RequireCleanGit bool     `json:"require_clean_git"`
	WriteStamp      bool     `json:"write_stamp"`
	StampPath       string   `json:"stamp_path,omitempty"`
	RunAutoTest     bool     `json:"run_auto_test"`
	RunTests        bool     `json:"run_tests"`
}

// DefaultVerifyConfig returns sensible defaults for [verify].
func DefaultVerifyConfig() VerifyConfig {
	return VerifyConfig{
		Stages:      []string{"check", "policy", "test"},
		FailFast:    false,
		WriteStamp:  true,
		RunAutoTest: false,
		RunTests:    true,
	}
}

// WorkspaceConfig configures multi-module / monorepo workspace execution.
type WorkspaceConfig struct {
	Members      []string `json:"members,omitempty"`
	SharedCache  bool     `json:"shared_cache"`
	FailFastRepo bool     `json:"fail_fast_repo"`
}

// DefaultWorkspaceConfig returns sensible defaults for [workspace].
func DefaultWorkspaceConfig() WorkspaceConfig {
	return WorkspaceConfig{
		SharedCache:  true,
		FailFastRepo: false,
	}
}

// LSPConfig configures `syubil lsp` editor language server behavior.
type LSPConfig struct {
	DebounceMS     int  `json:"debounce_ms"`
	HoverProofs    bool `json:"hover_proofs"`
	CodeActions    bool `json:"code_actions"`
	InlayContracts bool `json:"inlay_contracts"`
}

// DefaultLSPConfig returns sensible defaults for [lsp].
func DefaultLSPConfig() LSPConfig {
	return LSPConfig{
		DebounceMS:     150,
		HoverProofs:    true,
		CodeActions:    true,
		InlayContracts: true,
	}
}
