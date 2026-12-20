// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// DiffEntry describes a single non-default setting when comparing two Configs.
type DiffEntry struct {
	Key  string `json:"key"`
	Base any    `json:"base"`
	Curr any    `json:"current"`
}

// FormatJSON returns a deterministic, pretty-printed JSON view of c.
func (c *Config) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// FormatTOML renders the effective Config in clean, deterministic syubil.toml v2 syntax.
func (c *Config) FormatTOML() string {
	if c == nil {
		return ""
	}
	var b strings.Builder
	if len(c.Extends) > 0 {
		fmt.Fprintf(&b, "extends = %s\n", formatTOMLStringSlice(c.Extends))
	}
	fmt.Fprintf(&b, "profile = %q\n", c.Profile)
	fmt.Fprintf(&b, "fail_on = %q\n", c.FailOn)
	fmt.Fprintf(&b, "max_workers = %d\n", c.MaxWorkers)
	fmt.Fprintf(&b, "timeout_ms = %d\n", c.TimeoutMS)
	fmt.Fprintf(&b, "cache_dir = %q\n", c.CacheDir)
	fmt.Fprintf(&b, "no_cache = %t\n", c.NoCache)
	if c.Baseline != "" {
		fmt.Fprintf(&b, "baseline = %q\n", c.Baseline)
	}
	if c.BaselineRatchet {
		fmt.Fprintf(&b, "baseline_ratchet = %t\n", c.BaselineRatchet)
	}
	fmt.Fprintf(&b, "include_tests = %t\n", c.IncludeTests)
	if len(c.Exclude) > 0 {
		fmt.Fprintf(&b, "exclude = %s\n", formatTOMLStringSlice(c.Exclude))
	}

	fmt.Fprintf(&b, "\n[test]\nrace = %t\nrepeat = %d\nproptest = %t\nfail_fast_static = %t\n",
		c.Test.Race, c.Test.Repeat, c.Test.Proptest, c.Test.FailFastStatic)

	fmt.Fprintf(&b, "\n[autotest]\nenabled = %t\nbatch_overlay = %t\ncache = %t\nmax_cases_per_func = %d\ntimeout_sec = %d\nrace = %t\nsmt_branches = %t\nround_trip = %t\nalgebraic = %t\nzero_value = %t\nlifecycle = %t\n",
		c.Autotest.Enabled, c.Autotest.BatchOverlay, c.Autotest.Cache, c.Autotest.MaxCasesPerFunc,
		c.Autotest.TimeoutSec, c.Autotest.Race, c.Autotest.SMTBranches, c.Autotest.RoundTrip,
		c.Autotest.Algebraic, c.Autotest.ZeroValue, c.Autotest.Lifecycle)

	fmt.Fprintf(&b, "\n[perf]\nmax_workers = %d\nuse_fast_parse = %t\ncache_version = %d\nmtime_shortcut = %t\ndep_invalidation = %t\nshare_workspace = %t\n",
		c.Perf.MaxWorkers, c.Perf.UseFastParse, c.Perf.CacheVersion, c.Perf.MtimeShortcut,
		c.Perf.DepInvalidation, c.Perf.ShareWorkspace)

	fmt.Fprintf(&b, "\n[prover]\nmax_path_depth = %d\nfuel_limit = %d\ncross_pkg_infer = %t\ntyped_mode = %t\nsmt_timeout_ms = %d\nstrict_contracts = %t\n",
		c.Prover.MaxPathDepth, c.Prover.FuelLimit, c.Prover.CrossPkgInfer, c.Prover.TypedMode,
		c.Prover.SMTTimeoutMS, c.Prover.StrictContracts)

	fmt.Fprintf(&b, "\n[deviance]\nenabled = %t\nmin_samples = %d\nmin_confidence = %g\ncheck_locks = %t\ncheck_errors = %t\ncheck_nil = %t\ncheck_guards = %t\n",
		c.Deviance.Enabled, c.Deviance.MinSamples, c.Deviance.MinConfidence,
		c.Deviance.CheckLocks, c.Deviance.CheckErrors, c.Deviance.CheckNil, c.Deviance.CheckGuards)
	if len(c.Deviance.IgnoreSymbols) > 0 {
		fmt.Fprintf(&b, "ignore_symbols = %s\n", formatTOMLStringSlice(c.Deviance.IgnoreSymbols))
	}

	fmt.Fprintf(&b, "\n[typestate]\nenabled = %t\nauto_discover = %t\ncheck_double_close = %t\ncheck_use_after_close = %t\ncheck_leaks = %t\n",
		c.Typestate.Enabled, c.Typestate.AutoDiscover, c.Typestate.CheckDoubleClose,
		c.Typestate.CheckUseAfterClose, c.Typestate.CheckLeaks)

	fmt.Fprintf(&b, "\n[taint]\nenabled = %t\nmax_depth = %d\n", c.Taint.Enabled, c.Taint.MaxDepth)
	if len(c.Taint.Sources) > 0 {
		fmt.Fprintf(&b, "sources = %s\n", formatTOMLStringSlice(c.Taint.Sources))
	}
	if len(c.Taint.Sinks) > 0 {
		fmt.Fprintf(&b, "sinks = %s\n", formatTOMLStringSlice(c.Taint.Sinks))
	}
	if len(c.Taint.Sanitizers) > 0 {
		fmt.Fprintf(&b, "sanitizers = %s\n", formatTOMLStringSlice(c.Taint.Sanitizers))
	}

	fmt.Fprintf(&b, "\n[diff]\nbase_ref = %q\nequiv_check = %t\nonly_changed = %t\ncontext_lines = %d\nfail_on_new_only = %t\n",
		c.Diff.BaseRef, c.Diff.EquivCheck, c.Diff.OnlyChanged, c.Diff.ContextLines, c.Diff.FailOnNewOnly)

	fmt.Fprintf(&b, "\n[fuzz]\nduration_sec = %d\nworkers = %d\nmax_corpus_size = %d\nminimize = %t\n",
		c.Fuzz.DurationSec, c.Fuzz.Workers, c.Fuzz.MaxCorpusSize, c.Fuzz.Minimize)

	fmt.Fprintf(&b, "\n[mutate]\nenabled = %t\nmin_score = %g\ntimeout_sec = %d\nworkers = %d\n",
		c.Mutate.Enabled, c.Mutate.MinScore, c.Mutate.TimeoutSec, c.Mutate.Workers)

	fmt.Fprintf(&b, "\n[report]\nformat = %q\nshow_snippets = %t\ncolor = %q\nmax_findings = %d\ngroup_by = %q\nsarif_category = %q\n",
		c.Report.Format, c.Report.ShowSnippets, c.Report.Color, c.Report.MaxFindings,
		c.Report.GroupBy, c.Report.SARIFCategory)

	fmt.Fprintf(&b, "\n[verify]\nstages = %s\nfail_fast = %t\nrequire_clean_git = %t\nwrite_stamp = %t\nrun_auto_test = %t\nrun_tests = %t\n",
		formatTOMLStringSlice(c.Verify.Stages), c.Verify.FailFast, c.Verify.RequireCleanGit,
		c.Verify.WriteStamp, c.Verify.RunAutoTest, c.Verify.RunTests)

	fmt.Fprintf(&b, "\n[suppress]\nrequire_reason = %t\nmax_per_file = %d\nreport_unused = %t\n",
		c.Suppress.RequireReason, c.Suppress.MaxPerFile, c.Suppress.ReportUnused)
	if len(c.Suppress.ForbidRules) > 0 {
		fmt.Fprintf(&b, "forbid_rules = %s\n", formatTOMLStringSlice(c.Suppress.ForbidRules))
	}

	fmt.Fprintf(&b, "\n[workspace]\nshared_cache = %t\nfail_fast_repo = %t\n",
		c.Workspace.SharedCache, c.Workspace.FailFastRepo)
	if len(c.Workspace.Members) > 0 {
		fmt.Fprintf(&b, "members = %s\n", formatTOMLStringSlice(c.Workspace.Members))
	}

	fmt.Fprintf(&b, "\n[lsp]\ndebounce_ms = %d\nhover_proofs = %t\ncode_actions = %t\ninlay_contracts = %t\n",
		c.LSP.DebounceMS, c.LSP.HoverProofs, c.LSP.CodeActions, c.LSP.InlayContracts)

	b.WriteString("\n[rules]\n")
	ruleKeys := make([]string, 0, len(c.Rules))
	for k := range c.Rules {
		ruleKeys = append(ruleKeys, k)
	}
	sort.Strings(ruleKeys)
	for _, id := range ruleKeys {
		rc := c.Rules[id]
		enabled := true
		if rc.Enabled != nil {
			enabled = *rc.Enabled
		}
		var fields []string
		fields = append(fields, fmt.Sprintf("enabled = %t", enabled))
		if rc.Severity != "" {
			fields = append(fields, fmt.Sprintf("severity = %q", rc.Severity))
		}
		if rc.MaxFindings > 0 {
			fields = append(fields, fmt.Sprintf("max_findings = %d", rc.MaxFindings))
		}
		if len(rc.ExcludePaths) > 0 {
			fields = append(fields, "exclude_paths = "+formatTOMLStringSlice(rc.ExcludePaths))
		}
		if len(rc.IgnoreFuncs) > 0 {
			fields = append(fields, "ignore_funcs = "+formatTOMLStringSlice(rc.IgnoreFuncs))
		}
		if len(rc.Tags) > 0 {
			fields = append(fields, "tags = "+formatTOMLStringSlice(rc.Tags))
		}
		fmt.Fprintf(&b, "%s = { %s }\n", id, strings.Join(fields, ", "))
	}

	return b.String()
}

// DiffAgainst compares c against base and returns a sorted list of non-default settings.
func (c *Config) DiffAgainst(base *Config) []DiffEntry {
	if c == nil || base == nil {
		return nil
	}
	currMap := flattenConfig(c)
	baseMap := flattenConfig(base)

	seen := make(map[string]struct{}, len(currMap)+len(baseMap))
	for k := range currMap {
		seen[k] = struct{}{}
	}
	for k := range baseMap {
		seen[k] = struct{}{}
	}
	var out []DiffEntry
	for k := range seen {
		cv, cok := currMap[k]
		bv, bok := baseMap[k]
		if cok != bok || !reflect.DeepEqual(cv, bv) {
			out = append(out, DiffEntry{Key: k, Base: bv, Curr: cv})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func flattenConfig(c *Config) map[string]any {
	raw, _ := json.Marshal(c)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	flat := make(map[string]any)
	flattenMap("", m, flat)
	return flat
}

func flattenMap(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flattenMap(full, sub, out)
		} else {
			out[full] = v
		}
	}
}

func formatTOMLStringSlice(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
