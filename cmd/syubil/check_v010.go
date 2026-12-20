// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/token"
	"os"
	"path/filepath"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/deviance"
	"github.com/NullPunktsystems/syubil/pkg/fastparse"
	"github.com/NullPunktsystems/syubil/pkg/logiccheck"
	"github.com/NullPunktsystems/syubil/pkg/pitfall"
	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/stateflow"
	"github.com/NullPunktsystems/syubil/pkg/taint"
	"github.com/NullPunktsystems/syubil/pkg/typestate"
)

type v010Bundle struct {
	deviance       deviance.Options
	logic          logiccheck.Options
	typestate      typestate.Options
	pitfall        pitfall.Options
	stateflow      stateflow.Options
	taintOpts      taint.Options
	hasCustomTaint bool
}

func buildV010Bundle(cfg *config.Config, wd string) v010Bundle {
	devEn, devDis := ruleMapFor(cfg, deviance.AllRuleIDs())
	if !cfg.Deviance.Enabled {
		devDis[deviance.RuleDeviance] = true
	}
	devOpts := deviance.Options{
		Enabled:       devEn,
		Disabled:      devDis,
		MinSamples:    cfg.Deviance.MinSamples,
		MinConfidence: cfg.Deviance.MinConfidence,
		IgnoreSymbols: cfg.Deviance.IgnoreSymbols,
	}

	logEn, logDis := ruleMapFor(cfg, logiccheck.AllRuleIDs())
	logOpts := logiccheck.Options{Enabled: logEn, Disabled: logDis}

	tsEn, tsDis := ruleMapFor(cfg, typestate.AllRuleIDs())
	if !cfg.Typestate.Enabled {
		tsDis[typestate.RuleTypestate] = true
	}
	var pairs []typestate.PairSpec
	for _, p := range cfg.Typestate.Pairs {
		if p.Acquire != "" && p.Release != "" {
			pairs = append(pairs, typestate.PairSpec{
				Name:     p.Type,
				Acquire:  p.Acquire,
				Releases: []string{p.Release},
			})
		}
	}
	if wd != "" {
		if pol, err := policy.LoadDir(wd); err == nil && pol != nil {
			for _, cp := range pol.CustomTypestates {
				if cp.Acquire != "" && cp.Release != "" {
					name := cp.Type
					if name == "" {
						name = cp.ID
					}
					pairs = append(pairs, typestate.PairSpec{
						Name:     name,
						Acquire:  cp.Acquire,
						Releases: []string{cp.Release},
					})
				}
			}
		}
	}
	tsOpts := typestate.Options{
		Enabled:     tsEn,
		Disabled:    tsDis,
		CustomPairs: pairs,
	}

	pitEn, pitDis := ruleMapFor(cfg, pitfall.AllRuleIDs())
	pitOpts := pitfall.Options{Enabled: pitEn, Disabled: pitDis}

	sfEn, sfDis := ruleMapFor(cfg, stateflow.AllRuleIDs())
	sfOpts := stateflow.Options{Enabled: sfEn, Disabled: sfDis}

	var tOpts taint.Options
	tOpts.CustomSources = append(tOpts.CustomSources, cfg.Taint.Sources...)
	tOpts.CustomSanitizers = append(tOpts.CustomSanitizers, cfg.Taint.Sanitizers...)
	for _, s := range cfg.Taint.Sinks {
		if s != "" {
			tOpts.CustomSinks = append(tOpts.CustomSinks, taint.CustomSink{
				Pattern: s,
				Kind:    taint.SinkCommand,
			})
		}
	}
	for _, cr := range cfg.Taint.CustomRules {
		tOpts.CustomSources = append(tOpts.CustomSources, cr.Sources...)
		tOpts.CustomSanitizers = append(tOpts.CustomSanitizers, cr.Sanitizers...)
		for _, s := range cr.Sinks {
			if s != "" {
				tOpts.CustomSinks = append(tOpts.CustomSinks, taint.CustomSink{
					Pattern: s,
					Kind:    taint.SinkCommand,
				})
			}
		}
	}
	hasCustomTaint := cfg.Taint.Enabled && (len(tOpts.CustomSources) > 0 || len(tOpts.CustomSinks) > 0 || len(tOpts.CustomSanitizers) > 0)

	return v010Bundle{
		deviance:       devOpts,
		logic:          logOpts,
		typestate:      tsOpts,
		pitfall:        pitOpts,
		stateflow:      sfOpts,
		taintOpts:      tOpts,
		hasCustomTaint: hasCustomTaint,
	}
}

func runV010PackageAnalyzers(
	fset *token.FileSet,
	importPath string,
	nonTestAST []*ast.File,
	allAST []*ast.File,
	fpPkg *fastparse.ParsedPackage,
	v010 v010Bundle,
	addFiltered func([]report.Finding),
) {
	filterSyn := func(mask fastparse.SyntaxFlags) []*ast.File {
		if fpPkg != nil {
			files, _ := fpPkg.FilterFilesBySyntax(mask)
			return files
		}
		return allAST
	}

	// SYUBIL036: Deviant-behavior / statistical consistency miner.
	if len(nonTestAST) > 0 && v010.deviance.RuleEnabled(deviance.RuleDeviance) {
		addFiltered(deviance.CheckFiles(fset, importPath, nonTestAST, v010.deviance))
	}

	// SYUBIL037: Logic, symmetry, copy-paste, bitops & iota enum exhaustiveness.
	// Always pass allAST so cross-file struct field usage (checkDeadStructFields)
	// and self-assign/bitops/value-receiver mutations maintain 100% equivalence.
	if v010.logic.RuleEnabled(logiccheck.RuleLogicCheck) && len(allAST) > 0 {
		addFiltered(logiccheck.CheckFiles(fset, importPath, allAST, v010.logic))
	}

	// SYUBIL038: Universal typestate & protocol automaton.
	if len(nonTestAST) > 0 && v010.typestate.RuleEnabled(typestate.RuleTypestate) {
		if fpPkg == nil || fpPkg.SyntaxSet.Has(fastparse.SynClose|fastparse.SynDefer|fastparse.SynCall|fastparse.SynLock) {
			addFiltered(typestate.CheckFiles(fset, importPath, nonTestAST, v010.typestate))
		}
	}

	// SYUBIL039: Subtle Go semantics & runtime/stdlib pitfalls.
	if v010.pitfall.RuleEnabled(pitfall.RulePitfall) {
		if files := filterSyn(fastparse.SynCall | fastparse.SynCopy | fastparse.SynAppend | fastparse.SynRecover | fastparse.SynSelect | fastparse.SynChan | fastparse.SynJSONTag | fastparse.SynDefer | fastparse.SynLoop); len(files) > 0 {
			addFiltered(pitfall.CheckFiles(fset, importPath, files, v010.pitfall))
		}
	}

	// SYUBIL040: CFG dataflow, shadowing & concurrency anomalies.
	if v010.stateflow.RuleEnabled(stateflow.RuleStateflow) {
		if files := filterSyn(fastparse.SynIf | fastparse.SynSwitch | fastparse.SynLoop | fastparse.SynDefer | fastparse.SynDiv | fastparse.SynLock | fastparse.SynSliceIndex | fastparse.SynCall); len(files) > 0 {
			addFiltered(stateflow.CheckFiles(fset, importPath, files, v010.stateflow))
		}
	}

	// Custom taint sources/sinks/sanitizers from [taint] config.
	if v010.hasCustomTaint && len(allAST) > 0 {
		if tres := taint.AnalyzeFilesWithOptions(fset, importPath, allAST, v010.taintOpts); tres != nil && len(tres.Flows) > 0 {
			out := make([]report.Finding, 0, len(tres.Flows))
			for _, fl := range tres.Flows {
				out = append(out, fl.ToFinding())
			}
			addFiltered(out)
		}
	}
}

// applyV010PackageFilters applies rule filters and inline ignore suppressions
// per-package using already-loaded pkg.RawSources (zero extra disk reads)
// BEFORE caching, so warm runs skip file reads and suppression parsing.
func applyV010PackageFilters(findings []report.Finding, pkg *fastparse.ParsedPackage, cfg *config.Config) []report.Finding {
	if cfg == nil || len(findings) == 0 {
		return findings
	}
	filtered := cfg.ApplyRuleFilters(findings)
	if len(filtered) == 0 {
		return nil
	}
	fileSources := make(map[string][]byte, len(pkg.FilePaths))
	for i, fp := range pkg.FilePaths {
		if i < len(pkg.RawSources) {
			fileSources[fp] = pkg.RawSources[i]
		}
	}
	kept, violations := cfg.ApplySuppressions(filtered, fileSources)
	return append(kept, violations...)
}

func applyV010PostFilters(rep *report.Report, cfg *config.Config, wd string) {
	if rep == nil || cfg == nil || len(rep.Findings) == 0 {
		return
	}
	filtered := cfg.ApplyRuleFilters(rep.Findings)

	// Load raw source only for files that have findings to honor inline ignore directives.
	fileSources := make(map[string][]byte)
	for _, f := range filtered {
		if f.File == "" {
			continue
		}
		if _, seen := fileSources[f.File]; seen {
			continue
		}
		full := f.File
		if !filepath.IsAbs(full) && wd != "" {
			full = filepath.Join(wd, full)
		}
		if raw, err := os.ReadFile(full); err == nil {
			fileSources[f.File] = raw
		} else {
			fileSources[f.File] = nil
		}
	}
	kept, violations := cfg.ApplySuppressions(filtered, fileSources)
	kept = append(kept, violations...)

	pkgs := rep.Summary.Packages
	funcs := rep.Summary.Functions
	rep.Findings = nil
	rep.Summary = report.Summary{Packages: pkgs, Functions: funcs}
	for _, f := range kept {
		rep.Add(f)
	}
}
