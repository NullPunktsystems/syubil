// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

// ProfileInfo summarizes a built-in profile for `syubil config profiles`.
type ProfileInfo struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	FailOn        string `json:"fail_on"`
	IncludeTests  bool   `json:"include_tests"`
	EnabledRules  int    `json:"enabled_rules"`
	ErrorRules    int    `json:"error_rules"`
	WarningRules  int    `json:"warning_rules"`
	TimeoutMS     int    `json:"timeout_ms"`
	RunAutoTest   bool   `json:"run_auto_test"`
	StrictProver  bool   `json:"strict_prover"`
}

var allProfileNames = []string{
	"balanced",
	"strict",
	"fast",
	"ci",
	"security",
	"zero-test",
	"aerospace",
	"microservice",
	"library",
}

var profileDescriptions = map[string]string{
	"balanced":     "Default pragmatic profile: errors on high-confidence bugs, warnings on heuristics",
	"strict":       "Fail-closed on all 40 rules as errors, includes tests, repeat=3, strict contracts",
	"fast":         "Sub-second inner-loop profile: core prover (SYUBIL001..005) + pitfalls, no race/proptest",
	"ci":           "CI/CD gate: all 40 rules enabled, includes tests, 60s timeout, SARIF-friendly",
	"security":     "Security & AppSec hardening: errors on injection, crypto, secrets, taint, net, SQL, CGO",
	"zero-test":    "Inline specs + batched auto-test enabled to replace boilerplate *_test.go suites",
	"aerospace":    "Safety-critical profile: strict prover, typestate, deviance, logiccheck, zero-alloc, no panic",
	"microservice": "Service & API focus: net/HTTP timeouts, SQL safety, concurrency, leaks, structured errors",
	"library":      "Reusable Go package focus: public API compat, nil/slice safety, zero-value & pure contracts",
}

// AllProfileNames returns the canonical list of all 9 built-in profile names.
func AllProfileNames() []string {
	out := make([]string, len(allProfileNames))
	copy(out, allProfileNames)
	return out
}

// ListProfiles returns summary metadata for all 9 built-in profiles.
func ListProfiles() []ProfileInfo {
	out := make([]ProfileInfo, 0, len(allProfileNames))
	for _, name := range allProfileNames {
		cfg, err := ForProfile(name)
		if err != nil {
			continue
		}
		var enabled, errs, warns int
		for _, id := range AllRuleIDs {
			if !cfg.RuleEnabled(id, "pkg/sample.go") {
				continue
			}
			enabled++
			switch cfg.RuleSeverity(id, "pkg/sample.go") {
			case "error":
				errs++
			case "warning":
				warns++
			}
		}
		out = append(out, ProfileInfo{
			Name:         name,
			Description:  profileDescriptions[name],
			FailOn:       cfg.FailOn,
			IncludeTests: cfg.IncludeTests,
			EnabledRules: enabled,
			ErrorRules:   errs,
			WarningRules: warns,
			TimeoutMS:    cfg.TimeoutMS,
			RunAutoTest:  cfg.Verify.RunAutoTest,
			StrictProver: cfg.Prover.StrictContracts,
		})
	}
	return out
}

// ForProfile returns a pre-tuned configuration for one of the 9 built-in profiles:
// balanced, strict, fast, ci, security, zero-test, aerospace, microservice, library.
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
		Autotest:  DefaultAutotestConfig(),
		Perf:      DefaultPerfConfig(),
		Prover:    DefaultProverConfig(),
		Deviance:  DefaultDevianceConfig(),
		Typestate: DefaultTypestateConfig(),
		Taint:     DefaultTaintConfig(),
		Diff:      DefaultDiffConfig(),
		Fuzz:      DefaultFuzzConfig(),
		Mutate:    DefaultMutateConfig(),
		Report:    DefaultReportConfig(),
		Verify:    DefaultVerifyConfig(),
		Suppress:  DefaultSuppressConfig(),
		Workspace: DefaultWorkspaceConfig(),
		LSP:       DefaultLSPConfig(),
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
				"SYUBIL030", "SYUBIL032", "SYUBIL033",
				"SYUBIL038", "SYUBIL039", "SYUBIL040":
				sev = "error"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}

	case "strict":
		cfg.FailOn = "warning"
		cfg.IncludeTests = true
		cfg.Test.Repeat = 3
		cfg.Prover.StrictContracts = true
		cfg.Prover.CrossPkgInfer = true
		cfg.Deviance.MinSamples = 3
		cfg.Deviance.MinConfidence = 0.75
		for _, id := range AllRuleIDs {
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
		}

	case "fast":
		cfg.TimeoutMS = 5000
		cfg.Test.Race = false
		cfg.Test.Proptest = false
		cfg.Prover.CrossPkgInfer = false
		cfg.Deviance.Enabled = false
		cfg.Typestate.Enabled = false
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
			switch id {
			case "SYUBIL008", "SYUBIL010", "SYUBIL011", "SYUBIL015", "SYUBIL017",
				"SYUBIL020", "SYUBIL021", "SYUBIL022", "SYUBIL023", "SYUBIL026",
				"SYUBIL031", "SYUBIL034", "SYUBIL036":
				sev = "warning"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}

	case "security":
		cfg.FailOn = "error"
		cfg.IncludeTests = false
		cfg.TimeoutMS = 30000
		cfg.Taint.Enabled = true
		cfg.Taint.MaxDepth = 12
		for _, id := range AllRuleIDs {
			switch id {
			case "SYUBIL009", "SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL015", "SYUBIL016",
				"SYUBIL017", "SYUBIL018", "SYUBIL019", "SYUBIL020",
				"SYUBIL027", "SYUBIL028", "SYUBIL030", "SYUBIL032", "SYUBIL033",
				"SYUBIL038", "SYUBIL039", "SYUBIL040":
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
			case "SYUBIL008":
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(false), Severity: "off"}
			default:
				cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "warning"}
			}
		}

	case "zero-test":
		cfg.FailOn = "error"
		cfg.IncludeTests = false
		cfg.TimeoutMS = 45000
		cfg.Autotest.Enabled = true
		cfg.Autotest.BatchOverlay = true
		cfg.Autotest.Cache = true
		cfg.Autotest.SMTBranches = true
		cfg.Autotest.RoundTrip = true
		cfg.Autotest.Algebraic = true
		cfg.Autotest.ZeroValue = true
		cfg.Autotest.Lifecycle = true
		cfg.Verify.RunAutoTest = true
		cfg.Verify.Stages = []string{"check", "policy", "autotest", "test"}
		for _, id := range AllRuleIDs {
			sev := "warning"
			switch id {
			case "SYUBIL001", "SYUBIL002", "SYUBIL003", "SYUBIL004", "SYUBIL005",
				"SYUBIL007", "SYUBIL009", "SYUBIL012", "SYUBIL013", "SYUBIL014",
				"SYUBIL016", "SYUBIL018", "SYUBIL019", "SYUBIL027", "SYUBIL032",
				"SYUBIL033", "SYUBIL035", "SYUBIL037", "SYUBIL038", "SYUBIL039", "SYUBIL040":
				sev = "error"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}

	case "aerospace":
		cfg.FailOn = "warning"
		cfg.IncludeTests = true
		cfg.TimeoutMS = 60000
		cfg.Test.Race = true
		cfg.Test.Repeat = 3
		cfg.Prover.MaxPathDepth = 64
		cfg.Prover.FuelLimit = 25000
		cfg.Prover.CrossPkgInfer = true
		cfg.Prover.TypedMode = true
		cfg.Prover.StrictContracts = true
		cfg.Deviance.MinSamples = 3
		cfg.Deviance.MinConfidence = 0.75
		cfg.Typestate.Enabled = true
		cfg.Typestate.AutoDiscover = true
		cfg.Mutate.Enabled = true
		cfg.Mutate.MinScore = 85.0
		for _, id := range AllRuleIDs {
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: "error"}
		}

	case "microservice":
		cfg.FailOn = "error"
		cfg.IncludeTests = false
		cfg.TimeoutMS = 30000
		cfg.Taint.Enabled = true
		cfg.Typestate.Enabled = true
		for _, id := range AllRuleIDs {
			sev := "warning"
			switch id {
			case "SYUBIL001", "SYUBIL004", "SYUBIL005", "SYUBIL006", "SYUBIL009",
				"SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL015", "SYUBIL016",
				"SYUBIL017", "SYUBIL018", "SYUBIL019", "SYUBIL020", "SYUBIL025",
				"SYUBIL027", "SYUBIL031", "SYUBIL032", "SYUBIL033",
				"SYUBIL038", "SYUBIL039", "SYUBIL040":
				sev = "error"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}

	case "library":
		cfg.FailOn = "error"
		cfg.IncludeTests = true
		cfg.TimeoutMS = 30000
		cfg.Prover.CrossPkgInfer = true
		cfg.Autotest.ZeroValue = true
		for _, id := range AllRuleIDs {
			sev := "warning"
			switch id {
			case "SYUBIL001", "SYUBIL002", "SYUBIL003", "SYUBIL004", "SYUBIL005",
				"SYUBIL007", "SYUBIL009", "SYUBIL012", "SYUBIL014", "SYUBIL016",
				"SYUBIL018", "SYUBIL019", "SYUBIL024", "SYUBIL025", "SYUBIL026",
				"SYUBIL032", "SYUBIL033", "SYUBIL035", "SYUBIL037", "SYUBIL038", "SYUBIL039", "SYUBIL040":
				sev = "error"
			}
			cfg.Rules[id] = RuleConfig{Enabled: boolPtr(true), Severity: sev}
		}

	default:
		hint := suggestClosest(name, allProfileNames, 3)
		if hint != "" {
			return nil, fmt.Errorf("unknown syubil profile %q; did you mean %q? (expected one of: %s)", profile, hint, strings.Join(allProfileNames, ", "))
		}
		return nil, fmt.Errorf("unknown syubil profile %q (expected one of: %s)", profile, strings.Join(allProfileNames, ", "))
	}

	return cfg, nil
}
