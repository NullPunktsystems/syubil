package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/htmlreport"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/scaffold"
)

type checkFlags struct {
	configPath   string
	profile      string
	enableRules  string
	disableRules string
	excludeGlobs string
	cacheDir     string
	noCache      bool
	baselinePath string
	noBaseline   bool
	jsonOut      bool
	sarifOut     bool
	htmlOut      bool
	formatFlag   string
	ghaOut       bool
	junitOut     bool
	summaryOut   bool
	verbose      bool
	includeTests bool
	workers      int
	failOn       string
	outPath      string
	typed        bool
	setOverrides stringSliceFlag
	groupBy      string
	maxFindings  int
	showFixes    bool
	noColor      bool
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func bindCheckFlags(fs *flag.FlagSet, cf *checkFlags, forBaseline bool) {
	fs.StringVar(&cf.configPath, "config", "", "path to syubil.toml configuration file")
	fs.StringVar(&cf.profile, "profile", "", "verification profile: strict|balanced|fast|ci|security")
	fs.StringVar(&cf.enableRules, "enable", "", "comma-separated rule IDs to enable (e.g. SYUBIL001,SYUBIL006)")
	fs.StringVar(&cf.disableRules, "disable", "", "comma-separated rule IDs to disable")
	fs.StringVar(&cf.excludeGlobs, "exclude", "", "comma-separated exclude path globs")
	fs.StringVar(&cf.cacheDir, "cache-dir", "", "directory for incremental proof cache")
	fs.BoolVar(&cf.noCache, "no-cache", false, "disable incremental disk cache")
	fs.StringVar(&cf.baselinePath, "baseline", "", "path to baseline JSON file for suppressing known findings")
	fs.BoolVar(&cf.jsonOut, "json", false, "emit deterministic JSON report")
	fs.BoolVar(&cf.sarifOut, "sarif", false, "emit GitHub Code Scanning SARIF 2.1.0 report")
	fs.BoolVar(&cf.htmlOut, "html", false, "emit standalone Precision-Dark interactive HTML audit report")
	fs.StringVar(&cf.formatFlag, "format", "", "output format: terminal|json|sarif|html|junit|summary|github-actions")
	fs.BoolVar(&cf.ghaOut, "github-actions", false, "emit GitHub Actions workflow annotations")
	fs.BoolVar(&cf.junitOut, "junit", false, "emit JUnit XML report")
	fs.BoolVar(&cf.summaryOut, "summary", false, "emit per-rule ASCII summary table")
	fs.BoolVar(&cf.verbose, "v", false, "show proved checks in terminal output")
	fs.BoolVar(&cf.includeTests, "include-tests", false, "include *_test.go files in analysis")
	fs.IntVar(&cf.workers, "workers", 0, "number of parallel workers (0 = auto)")
	fs.StringVar(&cf.failOn, "fail-on", "", "exit non-zero on severity: error|warning")
	fs.BoolVar(&cf.typed, "typed", false, "enable tiered go/types semantic resolution (generics, interfaces, aliases)")
	fs.Var(&cf.setOverrides, "set", "override config key=value (repeatable, e.g. --set fail_on=warning)")
	fs.StringVar(&cf.groupBy, "group-by", "", "group terminal findings by: file|rule|severity")
	fs.IntVar(&cf.maxFindings, "max-findings", 0, "limit displayed findings (0 = unlimited)")
	fs.BoolVar(&cf.showFixes, "show-fixes", false, "display fix suggestions in terminal output")
	fs.BoolVar(&cf.noColor, "no-color", false, "disable ANSI colors in terminal output")
	if forBaseline {
		fs.StringVar(&cf.outPath, "out", ".syubil-baseline.json", "output baseline file path ('-' for stdout)")
	}
}

func runInit(args []string) int {
	fs := flag.NewFlagSet("syubil init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing syubil.toml (and CI workflow)")
	withCI := fs.Bool("ci", false, "also generate .github/workflows/syubil.yml SARIF CI gate")
	profile := fs.String("profile", "ci", "profile to use in generated GitHub Actions workflow")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *withCI {
		dir := "."
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		res, err := scaffold.Init(scaffold.Options{
			Dir:       dir,
			Profile:   *profile,
			IncludeCI: true,
			Force:     *force,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil init: %v\n", err)
			return 2
		}
		for _, p := range res.Written {
			fmt.Printf("Created %s\n", p)
		}
		for _, p := range res.Skipped {
			fmt.Printf("Skipped %s (already exists; pass --force to overwrite)\n", p)
		}
		return 0
	}
	target := "syubil.toml"
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if err := config.WriteTemplate(target, *force); err != nil {
		fmt.Fprintf(os.Stderr, "syubil init: %v\n", err)
		return 2
	}
	fmt.Printf("Created %s\n", target)
	return 0
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("syubil check", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, false)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep, cfg, wd, err := executeCheck(fs.Args(), cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil check: %v\n", err)
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(cf.formatFlag)) {
	case "html":
		cf.htmlOut = true
	case "json":
		cf.jsonOut = true
	case "sarif":
		cf.sarifOut = true
	case "junit":
		cf.junitOut = true
	case "summary":
		cf.summaryOut = true
	case "github-actions", "gha":
		cf.ghaOut = true
	}

	switch {
	case cf.htmlOut:
		if err := htmlreport.Render(os.Stdout, "Syubil v"+version+" Audit Report", nil, rep.Findings); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: html: %v\n", err)
			return 2
		}
	case cf.sarifOut:
		if err := report.WriteSARIF(os.Stdout, rep, report.SARIFOptions{
			BaseDir:     wd,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: sarif: %v\n", err)
			return 2
		}
	case cf.jsonOut:
		if err := report.WriteJSON(os.Stdout, rep, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: json: %v\n", err)
			return 2
		}
	case cf.ghaOut:
		if err := report.WriteGitHubActions(os.Stdout, rep, wd); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: github-actions: %v\n", err)
			return 2
		}
	case cf.junitOut:
		if err := report.WriteJUnit(os.Stdout, rep, report.JUnitOptions{
			SuiteName:     "syubil-check",
			BaseDir:       wd,
			FailOnWarning: strings.EqualFold(cfg.FailOn, "warning"),
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: junit: %v\n", err)
			return 2
		}
	case cf.summaryOut:
		if err := report.WriteSummaryTable(os.Stdout, rep, report.SummaryTableOptions{
			IncludeProved: cf.verbose,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: summary: %v\n", err)
			return 2
		}
	default:
		colorMode := cfg.Report.Color
		if cf.noColor {
			colorMode = "never"
		}
		groupBy := cfg.Report.GroupBy
		if cf.groupBy != "" {
			groupBy = cf.groupBy
		}
		maxFindings := cfg.Report.MaxFindings
		if cf.maxFindings > 0 {
			maxFindings = cf.maxFindings
		}
		showFixes := cf.showFixes
		if err := report.WriteTerminalWithOptions(os.Stdout, rep, report.FormatOptions{
			GroupBy:      groupBy,
			MaxFindings:  maxFindings,
			ShowFixes:    showFixes,
			ShowSnippets: cfg.Report.ShowSnippets,
			ShowProved:   cf.verbose,
			Color:        colorMode,
			BaseDir:      wd,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "syubil check: %v\n", err)
			return 2
		}
	}

	failOn := strings.ToLower(cfg.FailOn)
	if failOn == "warning" {
		if rep.Summary.Failed > 0 || rep.Summary.Warnings > 0 {
			return 1
		}
		return 0
	}
	if rep.Summary.Failed > 0 {
		return 1
	}
	return 0
}

func runBaseline(args []string) int {
	fs := flag.NewFlagSet("syubil baseline", flag.ContinueOnError)
	var cf checkFlags
	bindCheckFlags(fs, &cf, true)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// Baseline generation ignores any existing baseline filter so it captures current state.
	cf.baselinePath = ""
	cf.noBaseline = true

	rep, _, wd, err := executeCheck(fs.Args(), cf)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	base := report.BuildBaseline(rep, wd)

	if cf.outPath == "-" {
		if err := report.WriteBaseline(os.Stdout, base); err != nil {
			fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
			return 2
		}
		return 0
	}
	f, err := os.Create(cf.outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	if err := report.WriteBaseline(f, base); err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "syubil baseline: %v\n", err)
		return 2
	}
	fmt.Printf("Wrote %d baseline entries to %s\n", len(base.Entries), cf.outPath)
	return 0
}

func resolveConfig(wd string, cf checkFlags) (*config.Config, error) {
	var cfg *config.Config
	var err error

	switch {
	case cf.configPath != "":
		cfg, err = config.LoadFile(cf.configPath)
	case cf.profile != "":
		cfg, err = config.ForProfile(cf.profile)
	default:
		cfg, _, err = config.Discover(wd)
	}
	if err != nil {
		return nil, err
	}

	if cf.profile != "" && cf.configPath != "" {
		profCfg, err := config.ForProfile(cf.profile)
		if err != nil {
			return nil, err
		}
		cfg.Profile = profCfg.Profile
		cfg.Rules = profCfg.Rules
	}
	if cf.enableRules != "" {
		for _, id := range splitCSV(cf.enableRules) {
			u := strings.ToUpper(id)
			rc := cfg.Rules[u]
			t := true
			rc.Enabled = &t
			if rc.Severity == "" || rc.Severity == "off" {
				rc.Severity = "error"
			}
			cfg.Rules[u] = rc
		}
	}
	if cf.disableRules != "" {
		for _, id := range splitCSV(cf.disableRules) {
			u := strings.ToUpper(id)
			rc := cfg.Rules[u]
			f := false
			rc.Enabled = &f
			rc.Severity = "off"
			cfg.Rules[u] = rc
		}
	}
	if cf.excludeGlobs != "" {
		cfg.Exclude = append(cfg.Exclude, splitCSV(cf.excludeGlobs)...)
	}
	if cf.cacheDir != "" {
		cfg.CacheDir = cf.cacheDir
	}
	if cf.noCache {
		cfg.NoCache = true
	}
	if cf.noBaseline {
		cfg.Baseline = ""
	} else if cf.baselinePath != "" {
		cfg.Baseline = cf.baselinePath
	}
	if cf.includeTests {
		cfg.IncludeTests = true
	}
	if cf.workers > 0 {
		cfg.MaxWorkers = cf.workers
	}
	if cf.failOn != "" {
		cfg.FailOn = strings.ToLower(strings.TrimSpace(cf.failOn))
	}
	if err := config.ApplyEnv(cfg); err != nil {
		return nil, err
	}
	if len(cf.setOverrides) > 0 {
		if err := config.ApplySets(cfg, cf.setOverrides); err != nil {
			return nil, err
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func applyRuleConfig(f report.Finding, wd string, cfg *config.Config) (report.Finding, bool) {
	rel := relToWD(f.File, wd)
	if cfg.IsExcluded(rel) || !cfg.RuleEnabled(f.RuleID, rel) {
		return f, false
	}
	sev := mapSeverity(cfg.RuleSeverity(f.RuleID, rel))
	f.Severity = sev
	if sev == report.SeverityError {
		f.Status = report.StatusFailed
	} else {
		f.Status = report.StatusWarning
	}
	return f, true
}

func mapSeverity(s string) report.Severity {
	switch strings.ToLower(s) {
	case "error":
		return report.SeverityError
	case "note":
		return report.SeverityNote
	default:
		return report.SeverityWarning
	}
}

func relToWD(path, wd string) string {
	if wd == "" || path == "" {
		return path
	}
	if rel, err := filepath.Rel(wd, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	sort.Strings(out)
	return out
}
