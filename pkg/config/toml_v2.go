// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strconv"
	"strings"
)

type v2ParseState struct {
	curTypestatePair int
	curTaintRule     int
}

func (s *v2ParseState) beginArrayTable(cfg *Config, name string) (string, bool) {
	switch name {
	case "typestate.pair":
		cfg.Typestate.Pairs = append(cfg.Typestate.Pairs, TypestatePair{})
		s.curTypestatePair = len(cfg.Typestate.Pairs) - 1
		return "typestate.pair", true
	case "taint.rule":
		cfg.Taint.CustomRules = append(cfg.Taint.CustomRules, TaintCustomRule{})
		s.curTaintRule = len(cfg.Taint.CustomRules) - 1
		return "taint.rule", true
	default:
		return "", false
	}
}

func applyV2SectionKey(cfg *Config, section string, st *v2ParseState, key, val string, lineNum int) (bool, error) {
	switch section {
	case "autotest":
		return true, applyAutotestKey(&cfg.Autotest, key, val, lineNum)
	case "perf":
		return true, applyPerfKey(&cfg.Perf, key, val, lineNum)
	case "prover":
		return true, applyProverKey(&cfg.Prover, key, val, lineNum)
	case "deviance":
		return true, applyDevianceKey(&cfg.Deviance, key, val, lineNum)
	case "typestate":
		return true, applyTypestateKey(&cfg.Typestate, key, val, lineNum)
	case "typestate.pair":
		if st.curTypestatePair < 0 || st.curTypestatePair >= len(cfg.Typestate.Pairs) {
			return true, fmt.Errorf("line %d: key outside [[typestate.pair]]", lineNum)
		}
		return true, applyTypestatePairKey(&cfg.Typestate.Pairs[st.curTypestatePair], key, val, lineNum)
	case "taint":
		return true, applyTaintKey(&cfg.Taint, key, val, lineNum)
	case "taint.rule":
		if st.curTaintRule < 0 || st.curTaintRule >= len(cfg.Taint.CustomRules) {
			return true, fmt.Errorf("line %d: key outside [[taint.rule]]", lineNum)
		}
		return true, applyTaintRuleKey(&cfg.Taint.CustomRules[st.curTaintRule], key, val, lineNum)
	case "diff":
		return true, applyDiffKey(&cfg.Diff, key, val, lineNum)
	case "fuzz":
		return true, applyFuzzKey(&cfg.Fuzz, key, val, lineNum)
	case "mutate":
		return true, applyMutateKey(&cfg.Mutate, key, val, lineNum)
	case "report":
		return true, applyReportKey(&cfg.Report, key, val, lineNum)
	case "verify":
		return true, applyVerifyKey(&cfg.Verify, key, val, lineNum)
	case "suppress":
		return true, applySuppressKey(&cfg.Suppress, key, val, lineNum)
	case "workspace":
		return true, applyWorkspaceKey(&cfg.Workspace, key, val, lineNum)
	case "lsp":
		return true, applyLSPKey(&cfg.LSP, key, val, lineNum)
	default:
		return false, nil
	}
}

func unknownKeyErr(lineNum int, section, key string, known []string) error {
	hint := suggestClosest(key, known, 3)
	if hint != "" {
		return fmt.Errorf("line %d: unknown [%s] key %q (did you mean %q?)", lineNum, section, key, hint)
	}
	return fmt.Errorf("line %d: unknown [%s] key %q", lineNum, section, key)
}

func applyAutotestKey(a *AutotestConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.enabled: %w", lineNum, err)
		}
		a.Enabled = b
	case "batch_overlay":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.batch_overlay: %w", lineNum, err)
		}
		a.BatchOverlay = b
	case "cache":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.cache: %w", lineNum, err)
		}
		a.Cache = b
	case "max_cases_per_func":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: autotest.max_cases_per_func: %w", lineNum, err)
		}
		a.MaxCasesPerFunc = n
	case "timeout_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: autotest.timeout_sec: %w", lineNum, err)
		}
		a.TimeoutSec = n
	case "race":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.race: %w", lineNum, err)
		}
		a.Race = b
	case "smt_branches":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.smt_branches: %w", lineNum, err)
		}
		a.SMTBranches = b
	case "round_trip":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.round_trip: %w", lineNum, err)
		}
		a.RoundTrip = b
	case "algebraic":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.algebraic: %w", lineNum, err)
		}
		a.Algebraic = b
	case "zero_value":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.zero_value: %w", lineNum, err)
		}
		a.ZeroValue = b
	case "lifecycle":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.lifecycle: %w", lineNum, err)
		}
		a.Lifecycle = b
	case "exclude_paths":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: autotest.exclude_paths: %w", lineNum, err)
		}
		a.ExcludePaths = arr
	default:
		return unknownKeyErr(lineNum, "autotest", key, []string{
			"enabled", "batch_overlay", "cache", "max_cases_per_func", "timeout_sec",
			"race", "smt_branches", "round_trip", "algebraic", "zero_value", "lifecycle", "exclude_paths",
		})
	}
	return nil
}

func applyPerfKey(p *PerfConfig, key, val string, lineNum int) error {
	switch key {
	case "max_workers":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: perf.max_workers: %w", lineNum, err)
		}
		p.MaxWorkers = n
	case "use_fast_parse":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.use_fast_parse: %w", lineNum, err)
		}
		p.UseFastParse = b
	case "cache_version":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: perf.cache_version: %w", lineNum, err)
		}
		p.CacheVersion = n
	case "mtime_shortcut":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.mtime_shortcut: %w", lineNum, err)
		}
		p.MtimeShortcut = b
	case "dep_invalidation":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.dep_invalidation: %w", lineNum, err)
		}
		p.DepInvalidation = b
	case "share_workspace":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.share_workspace: %w", lineNum, err)
		}
		p.ShareWorkspace = b
	case "profile_cpu":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.profile_cpu: %w", lineNum, err)
		}
		p.ProfileCPU = s
	case "profile_mem":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: perf.profile_mem: %w", lineNum, err)
		}
		p.ProfileMem = s
	default:
		return unknownKeyErr(lineNum, "perf", key, []string{
			"max_workers", "use_fast_parse", "cache_version", "mtime_shortcut",
			"dep_invalidation", "share_workspace", "profile_cpu", "profile_mem",
		})
	}
	return nil
}

func applyProverKey(p *ProverConfig, key, val string, lineNum int) error {
	switch key {
	case "max_path_depth":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: prover.max_path_depth: %w", lineNum, err)
		}
		p.MaxPathDepth = n
	case "fuel_limit":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: prover.fuel_limit: %w", lineNum, err)
		}
		p.FuelLimit = n
	case "cross_pkg_infer":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: prover.cross_pkg_infer: %w", lineNum, err)
		}
		p.CrossPkgInfer = b
	case "typed_mode":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: prover.typed_mode: %w", lineNum, err)
		}
		p.TypedMode = b
	case "smt_timeout_ms":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: prover.smt_timeout_ms: %w", lineNum, err)
		}
		p.SMTTimeoutMS = n
	case "strict_contracts":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: prover.strict_contracts: %w", lineNum, err)
		}
		p.StrictContracts = b
	default:
		return unknownKeyErr(lineNum, "prover", key, []string{
			"max_path_depth", "fuel_limit", "cross_pkg_infer", "typed_mode", "smt_timeout_ms", "strict_contracts",
		})
	}
	return nil
}

func applyDevianceKey(d *DevianceConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.enabled: %w", lineNum, err)
		}
		d.Enabled = b
	case "min_samples":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: deviance.min_samples: %w", lineNum, err)
		}
		d.MinSamples = n
	case "min_confidence":
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return fmt.Errorf("line %d: deviance.min_confidence: %w", lineNum, err)
		}
		d.MinConfidence = f
	case "check_locks":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.check_locks: %w", lineNum, err)
		}
		d.CheckLocks = b
	case "check_errors":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.check_errors: %w", lineNum, err)
		}
		d.CheckErrors = b
	case "check_nil":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.check_nil: %w", lineNum, err)
		}
		d.CheckNil = b
	case "check_guards":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.check_guards: %w", lineNum, err)
		}
		d.CheckGuards = b
	case "ignore_symbols":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: deviance.ignore_symbols: %w", lineNum, err)
		}
		d.IgnoreSymbols = arr
	default:
		return unknownKeyErr(lineNum, "deviance", key, []string{
			"enabled", "min_samples", "min_confidence", "check_locks",
			"check_errors", "check_nil", "check_guards", "ignore_symbols",
		})
	}
	return nil
}

func applyTypestateKey(t *TypestateConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.enabled: %w", lineNum, err)
		}
		t.Enabled = b
	case "auto_discover":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.auto_discover: %w", lineNum, err)
		}
		t.AutoDiscover = b
	case "check_double_close":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.check_double_close: %w", lineNum, err)
		}
		t.CheckDoubleClose = b
	case "check_use_after_close":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.check_use_after_close: %w", lineNum, err)
		}
		t.CheckUseAfterClose = b
	case "check_leaks":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.check_leaks: %w", lineNum, err)
		}
		t.CheckLeaks = b
	default:
		return unknownKeyErr(lineNum, "typestate", key, []string{
			"enabled", "auto_discover", "check_double_close", "check_use_after_close", "check_leaks",
		})
	}
	return nil
}

func applyTypestatePairKey(p *TypestatePair, key, val string, lineNum int) error {
	switch key {
	case "type":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.pair.type: %w", lineNum, err)
		}
		p.Type = s
	case "acquire":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.pair.acquire: %w", lineNum, err)
		}
		p.Acquire = s
	case "release":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.pair.release: %w", lineNum, err)
		}
		p.Release = s
	case "use":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: typestate.pair.use: %w", lineNum, err)
		}
		p.Use = arr
	default:
		return unknownKeyErr(lineNum, "typestate.pair", key, []string{"type", "acquire", "release", "use"})
	}
	return nil
}

func applyTaintKey(t *TaintConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.enabled: %w", lineNum, err)
		}
		t.Enabled = b
	case "max_depth":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: taint.max_depth: %w", lineNum, err)
		}
		t.MaxDepth = n
	case "sources":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.sources: %w", lineNum, err)
		}
		t.Sources = arr
	case "sinks":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.sinks: %w", lineNum, err)
		}
		t.Sinks = arr
	case "sanitizers":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.sanitizers: %w", lineNum, err)
		}
		t.Sanitizers = arr
	default:
		return unknownKeyErr(lineNum, "taint", key, []string{"enabled", "max_depth", "sources", "sinks", "sanitizers"})
	}
	return nil
}

func applyTaintRuleKey(r *TaintCustomRule, key, val string, lineNum int) error {
	switch key {
	case "id":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.id: %w", lineNum, err)
		}
		r.ID = s
	case "sources":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.sources: %w", lineNum, err)
		}
		r.Sources = arr
	case "sinks":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.sinks: %w", lineNum, err)
		}
		r.Sinks = arr
	case "sanitizers":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.sanitizers: %w", lineNum, err)
		}
		r.Sanitizers = arr
	case "severity":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.severity: %w", lineNum, err)
		}
		r.Severity = strings.ToLower(s)
	case "message":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: taint.rule.message: %w", lineNum, err)
		}
		r.Message = s
	default:
		return unknownKeyErr(lineNum, "taint.rule", key, []string{"id", "sources", "sinks", "sanitizers", "severity", "message"})
	}
	return nil
}

func applyDiffKey(d *DiffConfig, key, val string, lineNum int) error {
	switch key {
	case "base_ref":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: diff.base_ref: %w", lineNum, err)
		}
		d.BaseRef = s
	case "equiv_check":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: diff.equiv_check: %w", lineNum, err)
		}
		d.EquivCheck = b
	case "only_changed":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: diff.only_changed: %w", lineNum, err)
		}
		d.OnlyChanged = b
	case "context_lines":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: diff.context_lines: %w", lineNum, err)
		}
		d.ContextLines = n
	case "fail_on_new_only":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: diff.fail_on_new_only: %w", lineNum, err)
		}
		d.FailOnNewOnly = b
	default:
		return unknownKeyErr(lineNum, "diff", key, []string{"base_ref", "equiv_check", "only_changed", "context_lines", "fail_on_new_only"})
	}
	return nil
}

func applyFuzzKey(f *FuzzConfig, key, val string, lineNum int) error {
	switch key {
	case "duration_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: fuzz.duration_sec: %w", lineNum, err)
		}
		f.DurationSec = n
	case "workers":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: fuzz.workers: %w", lineNum, err)
		}
		f.Workers = n
	case "seed_dir":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: fuzz.seed_dir: %w", lineNum, err)
		}
		f.SeedDir = s
	case "max_corpus_size":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: fuzz.max_corpus_size: %w", lineNum, err)
		}
		f.MaxCorpusSize = n
	case "minimize":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: fuzz.minimize: %w", lineNum, err)
		}
		f.Minimize = b
	default:
		return unknownKeyErr(lineNum, "fuzz", key, []string{"duration_sec", "workers", "seed_dir", "max_corpus_size", "minimize"})
	}
	return nil
}

func applyMutateKey(m *MutateConfig, key, val string, lineNum int) error {
	switch key {
	case "enabled":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: mutate.enabled: %w", lineNum, err)
		}
		m.Enabled = b
	case "min_score":
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		if err != nil {
			return fmt.Errorf("line %d: mutate.min_score: %w", lineNum, err)
		}
		m.MinScore = f
	case "timeout_sec":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: mutate.timeout_sec: %w", lineNum, err)
		}
		m.TimeoutSec = n
	case "workers":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: mutate.workers: %w", lineNum, err)
		}
		m.Workers = n
	case "operators":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: mutate.operators: %w", lineNum, err)
		}
		m.Operators = arr
	case "exclude_paths":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: mutate.exclude_paths: %w", lineNum, err)
		}
		m.ExcludePaths = arr
	default:
		return unknownKeyErr(lineNum, "mutate", key, []string{"enabled", "min_score", "timeout_sec", "workers", "operators", "exclude_paths"})
	}
	return nil
}

func applyReportKey(r *ReportConfig, key, val string, lineNum int) error {
	switch key {
	case "format":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: report.format: %w", lineNum, err)
		}
		r.Format = strings.ToLower(s)
	case "output":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: report.output: %w", lineNum, err)
		}
		r.Output = s
	case "show_snippets":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: report.show_snippets: %w", lineNum, err)
		}
		r.ShowSnippets = b
	case "color":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: report.color: %w", lineNum, err)
		}
		r.Color = strings.ToLower(s)
	case "max_findings":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: report.max_findings: %w", lineNum, err)
		}
		r.MaxFindings = n
	case "group_by":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: report.group_by: %w", lineNum, err)
		}
		r.GroupBy = strings.ToLower(s)
	case "sarif_category":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: report.sarif_category: %w", lineNum, err)
		}
		r.SARIFCategory = s
	default:
		return unknownKeyErr(lineNum, "report", key, []string{"format", "output", "show_snippets", "color", "max_findings", "group_by", "sarif_category"})
	}
	return nil
}

func applyVerifyKey(v *VerifyConfig, key, val string, lineNum int) error {
	switch key {
	case "stages":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.stages: %w", lineNum, err)
		}
		v.Stages = arr
	case "fail_fast":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.fail_fast: %w", lineNum, err)
		}
		v.FailFast = b
	case "require_clean_git":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.require_clean_git: %w", lineNum, err)
		}
		v.RequireCleanGit = b
	case "write_stamp":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.write_stamp: %w", lineNum, err)
		}
		v.WriteStamp = b
	case "stamp_path":
		s, err := parseTOMLString(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.stamp_path: %w", lineNum, err)
		}
		v.StampPath = s
	case "run_auto_test":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.run_auto_test: %w", lineNum, err)
		}
		v.RunAutoTest = b
	case "run_tests":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: verify.run_tests: %w", lineNum, err)
		}
		v.RunTests = b
	default:
		return unknownKeyErr(lineNum, "verify", key, []string{"stages", "fail_fast", "require_clean_git", "write_stamp", "stamp_path", "run_auto_test", "run_tests"})
	}
	return nil
}

func applySuppressKey(s *SuppressConfig, key, val string, lineNum int) error {
	switch key {
	case "require_reason":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: suppress.require_reason: %w", lineNum, err)
		}
		s.RequireReason = b
	case "forbid_rules":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: suppress.forbid_rules: %w", lineNum, err)
		}
		s.ForbidRules = arr
	case "max_per_file":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: suppress.max_per_file: %w", lineNum, err)
		}
		s.MaxPerFile = n
	case "report_unused":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: suppress.report_unused: %w", lineNum, err)
		}
		s.ReportUnused = b
	default:
		return unknownKeyErr(lineNum, "suppress", key, []string{"require_reason", "forbid_rules", "max_per_file", "report_unused"})
	}
	return nil
}

func applyWorkspaceKey(w *WorkspaceConfig, key, val string, lineNum int) error {
	switch key {
	case "members":
		arr, err := parseTOMLStringArray(val)
		if err != nil {
			return fmt.Errorf("line %d: workspace.members: %w", lineNum, err)
		}
		w.Members = arr
	case "shared_cache":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: workspace.shared_cache: %w", lineNum, err)
		}
		w.SharedCache = b
	case "fail_fast_repo":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: workspace.fail_fast_repo: %w", lineNum, err)
		}
		w.FailFastRepo = b
	default:
		return unknownKeyErr(lineNum, "workspace", key, []string{"members", "shared_cache", "fail_fast_repo"})
	}
	return nil
}

func applyLSPKey(l *LSPConfig, key, val string, lineNum int) error {
	switch key {
	case "debounce_ms":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil {
			return fmt.Errorf("line %d: lsp.debounce_ms: %w", lineNum, err)
		}
		l.DebounceMS = n
	case "hover_proofs":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: lsp.hover_proofs: %w", lineNum, err)
		}
		l.HoverProofs = b
	case "code_actions":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: lsp.code_actions: %w", lineNum, err)
		}
		l.CodeActions = b
	case "inlay_contracts":
		b, err := parseTOMLBool(val)
		if err != nil {
			return fmt.Errorf("line %d: lsp.inlay_contracts: %w", lineNum, err)
		}
		l.InlayContracts = b
	default:
		return unknownKeyErr(lineNum, "lsp", key, []string{"debounce_ms", "hover_proofs", "code_actions", "inlay_contracts"})
	}
	return nil
}
