// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/alloccheck"
	"github.com/NullPunktsystems/syubil/pkg/cache"
	"github.com/NullPunktsystems/syubil/pkg/cgocheck"
	"github.com/NullPunktsystems/syubil/pkg/complexity"
	"github.com/NullPunktsystems/syubil/pkg/concurrency"
	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/cryptocheck"
	"github.com/NullPunktsystems/syubil/pkg/deadcode"
	"github.com/NullPunktsystems/syubil/pkg/errcheck"
	"github.com/NullPunktsystems/syubil/pkg/hygiene"
	"github.com/NullPunktsystems/syubil/pkg/lifecycle"
	"github.com/NullPunktsystems/syubil/pkg/netcheck"
	"github.com/NullPunktsystems/syubil/pkg/nilflow"
	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/racecheck"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/safety"
	"github.com/NullPunktsystems/syubil/pkg/security"
	"github.com/NullPunktsystems/syubil/pkg/sqlcheck"
	"github.com/NullPunktsystems/syubil/pkg/structcheck"
)

func applyBaselineCached(rep *report.Report, basePath, wd string, store *cache.Store, checkCfgHash string, allWarmHit bool) error {
	baseDir := filepath.Dir(basePath)
	baseName := filepath.Base(basePath)
	cacheKey := "baseline:" + basePath

	if allWarmHit && store.Enabled() {
		if hit := store.LookupPackage(cacheKey, baseDir, []string{baseName}, checkCfgHash); hit.Hit && hit.Result != nil {
			// Replace findings with cached post-baseline findings and recompute summary counts.
			pkgs := rep.Summary.Packages
			funcs := rep.Summary.Functions
			rep.Findings = nil
			rep.Summary = report.Summary{Packages: pkgs, Functions: funcs}
			for _, f := range cachedFindingsToReport(hit.Result.Findings) {
				rep.Add(f)
			}
			rep.Normalize()
			return nil
		}
	}

	rep.Normalize()
	base, err := report.LoadBaseline(basePath)
	if err != nil {
		return err
	}
	rep.FilterBaseline(base, wd)

	if store.Enabled() {
		if stamps, serr := cache.ComputeFileStamps(baseDir, []string{baseName}, nil); serr == nil {
			store.PutPackage(&cache.PackageResult{
				PkgKey:     cacheKey,
				ConfigHash: checkCfgHash,
				Functions:  int32(rep.Summary.Functions),
				Findings:   reportFindingsToCached(rep.Findings),
				Files:      stamps,
			})
		}
	}
	return nil
}

func checkPolicyCached(wd string, store *cache.Store, checkCfgHash string, allWarmHit bool) ([]report.Finding, error) {
	polPath := filepath.Join(wd, "syubil.rules.json")
	if _, err := os.Stat(polPath); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	polKey := "policy:" + wd
	if allWarmHit && store.Enabled() {
		if hit := store.LookupPackage(polKey, wd, []string{"syubil.rules.json"}, checkCfgHash); hit.Hit && hit.Result != nil {
			return cachedFindingsToReport(hit.Result.Findings), nil
		}
	}
	pol, err := policy.LoadDir(wd)
	if err != nil || pol == nil {
		return nil, err
	}
	polFindings, err := policy.CheckDir(wd, pol)
	if err != nil {
		return nil, err
	}
	if store.Enabled() {
		if stamps, serr := cache.ComputeFileStamps(wd, []string{"syubil.rules.json"}, nil); serr == nil {
			store.PutPackage(&cache.PackageResult{
				PkgKey:     polKey,
				ConfigHash: checkCfgHash,
				Findings:   reportFindingsToCached(polFindings),
				Files:      stamps,
			})
		}
	}
	return polFindings, nil
}

func fastRelToWD(p, wd string) string {
	if wd == "" || p == "" {
		return p
	}
	if len(p) > len(wd) && p[len(wd)] == filepath.Separator && strings.HasPrefix(p, wd) {
		if filepath.Separator == '/' {
			return p[len(wd)+1:]
		}
		return filepath.ToSlash(p[len(wd)+1:])
	}
	return relToWD(p, wd)
}

func countFunctions(files []*ast.File) int {
	n := 0
	for _, f := range files {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				n++
			}
		}
	}
	return n
}

func reportFindingsToCached(in []report.Finding) []cache.CachedFinding {
	if len(in) == 0 {
		return nil
	}
	out := make([]cache.CachedFinding, len(in))
	for i, f := range in {
		out[i] = cache.CachedFinding{
			RuleID:   f.RuleID,
			Kind:     f.Kind,
			Status:   string(f.Status),
			Severity: string(f.Severity),
			Package:  f.Package,
			Function: f.Function,
			File:     f.File,
			Line:     int32(f.Line),
			Col:      int32(f.Col),
			Message:  f.Message,
			Witness:  f.Counterexample["witness"],
		}
	}
	return out
}

func cachedFindingsToReport(in []cache.CachedFinding) []report.Finding {
	if len(in) == 0 {
		return nil
	}
	out := make([]report.Finding, len(in))
	for i, c := range in {
		var ce map[string]string
		if c.Witness != "" {
			ce = map[string]string{"witness": c.Witness}
		}
		out[i] = report.Finding{
			RuleID:         c.RuleID,
			Kind:           c.Kind,
			Status:         report.Status(c.Status),
			Severity:       report.Severity(c.Severity),
			Package:        c.Package,
			Function:       c.Function,
			File:           c.File,
			Line:           int(c.Line),
			Col:            int(c.Col),
			Message:        c.Message,
			Counterexample: ce,
		}
	}
	return out
}

func safetyOptionsFromConfig(cfg *config.Config) safety.Options {
	en, dis := ruleMapFor(cfg, safety.AllRuleIDs())
	return safety.Options{Enabled: en, Disabled: dis}
}

func securityOptionsFromConfig(cfg *config.Config) security.Options {
	en, dis := ruleMapFor(cfg, security.AllRuleIDs())
	return security.Options{Enabled: en, Disabled: dis}
}

func concurrencyOptionsFromConfig(cfg *config.Config) concurrency.Options {
	en, dis := ruleMapFor(cfg, concurrency.AllRuleIDs())
	return concurrency.Options{Enabled: en, Disabled: dis}
}

func complexityOptionsFromConfig(cfg *config.Config) complexity.Options {
	en, dis := ruleMapFor(cfg, complexity.AllRuleIDs())
	return complexity.Options{Enabled: en, Disabled: dis}
}

func hygieneOptionsFromConfig(cfg *config.Config) hygiene.Options {
	en, dis := ruleMapFor(cfg, hygiene.AllRuleIDs())
	return hygiene.Options{Enabled: en, Disabled: dis}
}

func cryptoOptionsFromConfig(cfg *config.Config) cryptocheck.Options {
	en, dis := ruleMapFor(cfg, cryptocheck.AllRuleIDs())
	return cryptocheck.Options{Enabled: en, Disabled: dis}
}

func deadcodeOptionsFromConfig(cfg *config.Config) deadcode.Options {
	opts := deadcode.DefaultOptions()
	opts.Enabled, opts.Disabled = ruleMapFor(cfg, deadcode.AllRuleIDs())
	return opts
}

func racecheckOptionsFromConfig(cfg *config.Config) racecheck.Options {
	en, dis := ruleMapFor(cfg, racecheck.AllRuleIDs())
	return racecheck.Options{Enabled: en, Disabled: dis}
}

func alloccheckOptionsFromConfig(cfg *config.Config) alloccheck.Options {
	en, dis := ruleMapFor(cfg, alloccheck.AllRuleIDs())
	return alloccheck.Options{Enabled: en, Disabled: dis}
}

func sqlOptionsFromConfig(cfg *config.Config) sqlcheck.Options {
	en, dis := ruleMapFor(cfg, sqlcheck.AllRuleIDs())
	return sqlcheck.Options{Enabled: en, Disabled: dis}
}

func netOptionsFromConfig(cfg *config.Config) netcheck.Options {
	en, dis := ruleMapFor(cfg, netcheck.AllRuleIDs())
	return netcheck.Options{Enabled: en, Disabled: dis}
}

func cgocheckOptionsFromConfig(cfg *config.Config) cgocheck.Options {
	en, dis := ruleMapFor(cfg, cgocheck.AllRuleIDs())
	return cgocheck.Options{Enabled: en, Disabled: dis}
}

func errcheckOptionsFromConfig(cfg *config.Config) errcheck.Options {
	en, dis := ruleMapFor(cfg, errcheck.AllRuleIDs())
	return errcheck.Options{Enabled: en, Disabled: dis, AllowReadOnlyClose: true}
}

func nilflowOptionsFromConfig(cfg *config.Config) nilflow.Options {
	en, dis := ruleMapFor(cfg, nilflow.AllRuleIDs())
	return nilflow.Options{Enabled: en, Disabled: dis}
}

func structcheckOptionsFromConfig(cfg *config.Config) structcheck.Options {
	en, dis := ruleMapFor(cfg, structcheck.AllRuleIDs())
	return structcheck.Options{Enabled: en, Disabled: dis}
}

func lifecycleOptionsFromConfig(cfg *config.Config) lifecycle.Options {
	en, dis := ruleMapFor(cfg, lifecycle.AllRuleIDs())
	return lifecycle.Options{Enabled: en, Disabled: dis}
}

func ruleMapFor(cfg *config.Config, ids []string) (map[string]bool, map[string]bool) {
	enabled := make(map[string]bool, len(ids))
	disabled := make(map[string]bool)
	for _, id := range ids {
		if cfg.RuleEnabled(id, "") {
			enabled[id] = true
		} else {
			disabled[id] = true
		}
	}
	return enabled, disabled
}
