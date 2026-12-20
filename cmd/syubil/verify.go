package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/elfcheck"
	"github.com/NullPunktsystems/syubil/pkg/extgate"
	"github.com/NullPunktsystems/syubil/pkg/fastparse"
	"github.com/NullPunktsystems/syubil/pkg/fuzzgen"
	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

type verifyStepResult struct {
	Name       string  `json:"name"`
	Status     string  `json:"status"` // PASS, FAIL, SKIP
	DurationMs float64 `json:"duration_ms"`
	Summary    string  `json:"summary"`
	Details    string  `json:"details,omitempty"`
}

type verifyReport struct {
	Mode       string             `json:"mode"`
	Passed     bool               `json:"passed"`
	ElapsedMs  float64            `json:"elapsed_ms"`
	StampPath  string             `json:"stamp_path,omitempty"`
	ArchiveLog string             `json:"archive_log,omitempty"`
	Steps      []verifyStepResult `json:"steps"`
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("syubil verify", flag.ContinueOnError)
	modeFlag := fs.String("mode", "verify", "verification mode: pre-commit|verify|full|release")
	configPath := fs.String("config", "", "path to syubil.toml configuration file")
	fuzzTime := fs.Duration("fuzztime", 2*time.Second, "per-target fuzz duration for full/release modes")
	fuzzWorkers := fs.Int("fuzz-workers", 0, "parallel fuzz worker cap (0 = auto)")
	skipTests := fs.Bool("skip-tests", false, "skip go test execution")
	noStamp := fs.Bool("no-stamp", false, "do not write .git/syubil-stamps/<HEAD>.json on PASS")
	allowProtected := fs.Bool("allow-protected", false, "authorize protected path edits when accompanied by --reason")
	reason := fs.String("reason", "", "non-placeholder rationale for protected path edits")
	timeout := fs.Duration("timeout", 15*time.Minute, "overall verification timeout")
	jsonOut := fs.Bool("json", false, "emit JSON verification report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	switch mode {
	case "pre-commit", "verify", "full", "release":
	default:
		fmt.Fprintf(os.Stderr, "syubil verify: invalid --mode %q (expected pre-commit, verify, full, or release)\n", *modeFlag)
		return 2
	}

	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil verify: %v\n", err)
		return 2
	}

	cfg, err := loadV07Config(absDir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil verify: %v\n", err)
		return 2
	}

	overallStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	auth := resolveAuthOverride(*allowProtected, *reason)
	changedFiles := collectVerifyChangedFiles(absDir, mode)

	type stepJob struct {
		name string
		fn   func() verifyStepResult
	}

	jobs := []stepJob{
		{
			name: "gitguard",
			fn:   func() verifyStepResult { return runVerifyGitGuard(absDir, cfg, changedFiles, auth) },
		},
		{
			name: "lineguard",
			fn:   func() verifyStepResult { return runVerifyLineGuard(absDir, cfg) },
		},
		{
			name: "secretscan",
			fn:   func() verifyStepResult { return runVerifySecretScan(absDir, cfg) },
		},
		{
			name: "policy",
			fn:   func() verifyStepResult { return runVerifyPolicy(absDir, cfg) },
		},
	}

	if mode != "pre-commit" {
		// Pre-discover Go packages once when needed by verify stages so in-process
		// static-check avoids redundant walks and subprocess startup overhead.
		var sharedWS *fastparse.ParsedWorkspace
		if discovered, derr := fastparse.DiscoverPackages(absDir, fastparse.Options{
			IncludeTests: cfg.IncludeTests,
			ExcludeGlobs: cfg.Exclude,
		}); derr == nil {
			sharedWS = &fastparse.ParsedWorkspace{
				RootDir:    absDir,
				Discovered: discovered,
			}
		}
		jobs = append(jobs,
			stepJob{
				name: "archcheck",
				fn:   func() verifyStepResult { return runVerifyArchCheck(absDir, cfg) },
			},
			stepJob{
				name: "static-check",
				fn:   func() verifyStepResult { return runVerifyStaticCheck(absDir, *configPath, sharedWS) },
			},
			stepJob{
				name: "go-test",
				fn: func() verifyStepResult {
					if *skipTests {
						return verifyStepResult{Name: "go-test", Status: "SKIP", Summary: "skipped via --skip-tests"}
					}
					return runVerifyGoTest(ctx, absDir, cfg)
				},
			},
			stepJob{
				name: "binary-audit",
				fn:   func() verifyStepResult { return runVerifyBinaryAudit(ctx, absDir, cfg) },
			},
		)
	}

	if mode == "full" || mode == "release" {
		jobs = append(jobs, stepJob{
			name: "fuzz-burst",
			fn:   func() verifyStepResult { return runVerifyFuzzBurst(ctx, absDir, *fuzzTime, *fuzzWorkers) },
		})
	}

	if len(cfg.ExternalGates) > 0 {
		jobs = append(jobs, stepJob{
			name: "ext-gates",
			fn:   func() verifyStepResult { return runVerifyExtGates(ctx, absDir, cfg, mode, changedFiles) },
		})
	}

	results := make([]verifyStepResult, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(idx int, fn func() verifyStepResult) {
			defer wg.Done()
			results[idx] = fn()
		}(i, j.fn)
	}
	wg.Wait()

	passed := true
	var passedStepNames []string
	for _, r := range results {
		if r.Status == "FAIL" {
			passed = false
		} else if r.Status == "PASS" {
			passedStepNames = append(passedStepNames, r.Name)
		}
	}

	rep := verifyReport{
		Mode:      mode,
		Passed:    passed,
		ElapsedMs: msSince(overallStart),
		Steps:     results,
	}

	// Write fail-closed verification stamp on PASS (outside pre-commit mode).
	if passed && !*noStamp && mode != "pre-commit" {
		if stampPath, err := gitguard.WriteRepoStamp(absDir, gitguard.StampStatusPass, mode, passedStepNames); err == nil {
			rep.StampPath = stampPath
		}
	}

	// Optional redacted run-log archiving.
	if strings.TrimSpace(cfg.Git.LogArchiveDir) != "" {
		logText := formatVerifyTable(rep)
		logName := fmt.Sprintf("syubil-%s-%s.log", mode, time.Now().UTC().Format("20060102-150405"))
		if archived, err := gitguard.WriteRedactedLog(cfg.Git.LogArchiveDir, logName, logText, cfg.Git.RedactPatterns); err == nil {
			rep.ArchiveLog = archived
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		if !passed {
			return 1
		}
		return 0
	}

	fmt.Print(formatVerifyTable(rep))
	if !passed {
		return 1
	}
	return 0
}

func runVerifyGitGuard(dir string, cfg *config.Config, changedFiles []string, auth gitguard.AuthOverride) verifyStepResult {
	start := time.Now()
	if len(cfg.Git.ProtectedPathPatterns) == 0 {
		return verifyStepResult{
			Name:       "gitguard",
			Status:     "PASS",
			DurationMs: msSince(start),
			Summary:    "policy clean (0 protected path rules)",
		}
	}
	res, err := gitguard.CheckProtectedPaths(changedFiles, cfg.Git, auth)
	if err != nil {
		return verifyStepResult{Name: "gitguard", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if !res.Allowed {
		return verifyStepResult{Name: "gitguard", Status: "FAIL", DurationMs: msSince(start), Summary: res.Err().Error()}
	}
	return verifyStepResult{
		Name:       "gitguard",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("protected paths clean (%d changed file(s))", len(changedFiles)),
	}
}

func runVerifyLineGuard(dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	if !cfg.RuleEnabled(lineguard.RuleMaxFileLines, "") {
		return verifyStepResult{Name: "lineguard", Status: "SKIP", DurationMs: msSince(start), Summary: "SYUBIL029 disabled"}
	}
	findings, err := lineguard.AnalyzeDir(dir, lineguard.Options{Config: cfg.LineGuard})
	if err != nil {
		return verifyStepResult{Name: "lineguard", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if len(findings) > 0 {
		var details strings.Builder
		for _, f := range findings {
			fmt.Fprintf(&details, "%s:%d: %s\n", f.File, f.Line, f.Message)
		}
		return verifyStepResult{
			Name:       "lineguard",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d file(s) exceeded line limit (SYUBIL029)", len(findings)),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "lineguard",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("0 violations (max_lines=%d, SYUBIL029)", cfg.LineGuard.MaxLines),
	}
}

func runVerifyPolicy(dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	if !cfg.RuleEnabled(policy.RulePolicy, "") {
		return verifyStepResult{Name: "policy", Status: "SKIP", DurationMs: msSince(start), Summary: "SYUBIL032 disabled"}
	}
	pol, err := policy.LoadDir(dir)
	if err != nil {
		return verifyStepResult{Name: "policy", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if pol == nil {
		return verifyStepResult{Name: "policy", Status: "PASS", DurationMs: msSince(start), Summary: "no syubil.rules.json (0 policy violations)"}
	}
	findings, err := policy.CheckDir(dir, pol)
	if err != nil {
		return verifyStepResult{Name: "policy", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	var errCount int
	var details strings.Builder
	for _, f := range findings {
		if f.Severity == report.SeverityError {
			errCount++
		}
		fmt.Fprintf(&details, "%s:%d: [%s] %s\n", f.File, f.Line, f.Kind, f.Message)
	}
	if errCount > 0 {
		return verifyStepResult{
			Name:       "policy",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d policy violation(s) (SYUBIL032)", errCount),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "policy",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("syubil.rules.json clean (%d warning(s), SYUBIL032)", len(findings)),
	}
}

func runVerifySecretScan(dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	if !cfg.RuleEnabled(secretscan.RuleSecretLeak, "") {
		return verifyStepResult{Name: "secretscan", Status: "SKIP", DurationMs: msSince(start), Summary: "SYUBIL016 disabled"}
	}
	findings, err := secretscan.AnalyzeDir(dir, secretscan.Options{Config: cfg.Secrets})
	if err != nil {
		return verifyStepResult{Name: "secretscan", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if len(findings) > 0 {
		var details strings.Builder
		for _, f := range findings {
			fmt.Fprintf(&details, "%s:%d: %s\n", f.File, f.Line, f.Message)
		}
		return verifyStepResult{
			Name:       "secretscan",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d potential secret(s) found (SYUBIL016)", len(findings)),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "secretscan",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    "0 secrets found (SYUBIL016)",
	}
}

func runVerifyArchCheck(dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	if !cfg.RuleEnabled(archcheck.RuleArchBoundary, "") {
		return verifyStepResult{Name: "archcheck", Status: "SKIP", DurationMs: msSince(start), Summary: "SYUBIL024 disabled"}
	}
	rules := cfg.Arch
	if !rules.CheckCycles && !rules.ForbidReplace && len(rules.Forbidden) == 0 && len(rules.Layers) == 0 && len(rules.Isolation) == 0 {
		return verifyStepResult{Name: "archcheck", Status: "SKIP", DurationMs: msSince(start), Summary: "no [arch] rules configured"}
	}
	findings, err := archcheck.CheckDir(dir, archcheck.Options{Rules: rules})
	if err != nil {
		return verifyStepResult{Name: "archcheck", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if len(findings) > 0 {
		var details strings.Builder
		for _, f := range findings {
			fmt.Fprintf(&details, "%s:%d: %s\n", f.File, f.Line, f.Message)
		}
		return verifyStepResult{
			Name:       "archcheck",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d architecture violation(s) (SYUBIL024)", len(findings)),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "archcheck",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("0 violations (check_cycles=%t, forbid_replace=%t, SYUBIL024)", rules.CheckCycles, rules.ForbidReplace),
	}
}

func runVerifyStaticCheck(dir, configPath string, sharedWS *fastparse.ParsedWorkspace) verifyStepResult {
	start := time.Now()
	// Run `go vet ./...` and in-process `executeCheckInDir` concurrently so
	// verify avoids subprocess startup and sequential waiting.
	var (
		vetOut []byte
		vetErr error
		chkRep *report.Report
		chkCfg *config.Config
		chkErr error
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cmd := exec.Command("go", "vet", "./...")
		cmd.Dir = dir
		vetOut, vetErr = cmd.CombinedOutput()
	}()
	go func() {
		defer wg.Done()
		cf := checkFlags{configPath: configPath}
		chkRep, chkCfg, _, chkErr = executeCheckInDir(dir, []string{"./..."}, cf, sharedWS)
	}()
	wg.Wait()

	if vetErr != nil {
		return verifyStepResult{
			Name:       "static-check",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    "go vet failed",
			Details:    strings.TrimSpace(string(vetOut)),
		}
	}
	if chkErr != nil {
		return verifyStepResult{
			Name:       "static-check",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    "syubil check failed: " + chkErr.Error(),
		}
	}
	if chkRep != nil && chkCfg != nil && shouldFailCheck(chkRep, chkCfg.FailOn) {
		return verifyStepResult{
			Name:       "static-check",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("syubil check reported %d error(s), %d warning(s)", chkRep.Summary.Failed, chkRep.Summary.Warnings),
		}
	}
	return verifyStepResult{
		Name:       "static-check",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    "go vet + syubil check clean",
	}
}

func shouldFailCheck(rep *report.Report, failOn string) bool {
	if rep == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "warning", "warn":
		return rep.Summary.Failed > 0 || rep.Summary.Warnings > 0
	case "none", "never":
		return false
	default:
		return rep.Summary.Failed > 0
	}
}

func runVerifyGoTest(ctx context.Context, dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	testArgs := []string{"test", "-count=1"}
	if cfg.Test.Race {
		testArgs = append(testArgs, "-race")
	}
	if cfg.MaxWorkers > 0 {
		testArgs = append(testArgs, fmt.Sprintf("-p=%d", cfg.MaxWorkers))
	}
	testArgs = append(testArgs, "./...")
	cmd := exec.CommandContext(ctx, "go", testArgs...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return verifyStepResult{
			Name:       "go-test",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    "go test failed",
			Details:    strings.TrimSpace(string(out)),
		}
	}
	label := "go test passed"
	if cfg.Test.Race {
		label = "go test -race passed"
	}
	return verifyStepResult{
		Name:       "go-test",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    label,
	}
}

func runVerifyBinaryAudit(ctx context.Context, dir string, cfg *config.Config) verifyStepResult {
	start := time.Now()
	if len(cfg.BinaryAudit.Targets) == 0 {
		return verifyStepResult{
			Name:       "binary-audit",
			Status:     "SKIP",
			DurationMs: msSince(start),
			Summary:    "no [[binary]] targets configured",
		}
	}
	res := elfcheck.Audit(ctx, dir, cfg.BinaryAudit)
	if !res.Passed {
		var details strings.Builder
		for _, tr := range res.Targets {
			for _, v := range tr.Violations {
				fmt.Fprintf(&details, "[%s] %s: %s\n", tr.Name, v.Kind, v.Message)
			}
		}
		return verifyStepResult{
			Name:       "binary-audit",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d violation(s) across %d target(s)", res.TotalViolations, len(res.Targets)),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "binary-audit",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("%d binary target(s) clean", len(res.Targets)),
	}
}

func runVerifyFuzzBurst(ctx context.Context, dir string, fuzzTime time.Duration, workers int) verifyStepResult {
	start := time.Now()
	rep, err := fuzzgen.RunBurst(ctx, dir, fuzzgen.BurstOptions{
		FuzzTime: fuzzTime,
		Workers:  workers,
		Parallel: 1,
	})
	if err != nil {
		return verifyStepResult{Name: "fuzz-burst", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	if len(rep.Results) == 0 {
		return verifyStepResult{
			Name:       "fuzz-burst",
			Status:     "SKIP",
			DurationMs: msSince(start),
			Summary:    "0 native fuzz targets discovered",
		}
	}
	if !rep.OK() {
		var details strings.Builder
		for _, r := range rep.Results {
			if !r.Passed {
				fmt.Fprintf(&details, "%s/%s: %s\n", r.Target.RelDir, r.Target.FuncName, r.Error)
			}
		}
		return verifyStepResult{
			Name:       "fuzz-burst",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d/%d fuzz targets failed", rep.Failed, len(rep.Results)),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	return verifyStepResult{
		Name:       "fuzz-burst",
		Status:     "PASS",
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("%d/%d fuzz targets passed (fuzztime=%s)", rep.Passed, len(rep.Results), rep.FuzzTime),
	}
}

func runVerifyExtGates(ctx context.Context, dir string, cfg *config.Config, mode string, changedFiles []string) verifyStepResult {
	start := time.Now()
	res, err := extgate.Run(ctx, cfg.ExternalGates, extgate.RunOptions{
		WorkDir:      dir,
		Mode:         mode,
		ChangedFiles: changedFiles,
		MaxWorkers:   cfg.MaxWorkers,
	})
	if err != nil {
		return verifyStepResult{Name: "ext-gates", Status: "FAIL", DurationMs: msSince(start), Summary: err.Error()}
	}
	ran, skipped, failed := 0, 0, 0
	var details strings.Builder
	for _, r := range res {
		switch r.Status {
		case extgate.StatusPass:
			ran++
		case extgate.StatusSkipped:
			skipped++
		default:
			failed++
			fmt.Fprintf(&details, "%s [%s]: %s\n", r.Name, r.Status, strings.TrimSpace(r.Stderr+" "+r.Err))
		}
	}
	if failed > 0 {
		return verifyStepResult{
			Name:       "ext-gates",
			Status:     "FAIL",
			DurationMs: msSince(start),
			Summary:    fmt.Sprintf("%d failed, %d passed, %d skipped", failed, ran, skipped),
			Details:    strings.TrimSpace(details.String()),
		}
	}
	status := "PASS"
	if ran == 0 && skipped > 0 {
		status = "SKIP"
	}
	return verifyStepResult{
		Name:       "ext-gates",
		Status:     status,
		DurationMs: msSince(start),
		Summary:    fmt.Sprintf("%d passed, %d skipped", ran, skipped),
	}
}

func collectVerifyChangedFiles(dir, mode string) []string {
	if mode == "pre-commit" {
		if files, err := gitChangedFiles(dir, "diff", "--cached", "--name-only", "--diff-filter=ACMR"); err == nil {
			return files
		}
	}
	if files, err := gitChangedFiles(dir, "status", "--porcelain"); err == nil && len(files) > 0 {
		var out []string
		for _, line := range files {
			if len(line) > 3 {
				out = append(out, strings.TrimSpace(line[3:]))
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if files, err := gitChangedFiles(dir, "diff", "--name-only", "@{u}..HEAD"); err == nil && len(files) > 0 {
		return files
	}
	return nil
}

func formatVerifyTable(rep verifyReport) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Syubil Verify (mode=%s)\n", rep.Mode)
	fmt.Fprintf(&b, "%-16s %-6s %10s  %s\n", "STEP", "STATUS", "DURATION", "SUMMARY")
	b.WriteString(strings.Repeat("-", 76) + "\n")
	for _, s := range rep.Steps {
		fmt.Fprintf(&b, "%-16s %-6s %8.1f ms  %s\n", s.Name, s.Status, s.DurationMs, s.Summary)
		if s.Status == "FAIL" && s.Details != "" {
			for _, line := range strings.Split(s.Details, "\n") {
				fmt.Fprintf(&b, "    %s\n", line)
			}
		}
	}
	b.WriteString(strings.Repeat("-", 76) + "\n")
	verdict := "PASS"
	if !rep.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "%s verify (mode=%s) in %.1f ms\n", verdict, rep.Mode, rep.ElapsedMs)
	if rep.StampPath != "" {
		fmt.Fprintf(&b, "STAMP written: %s\n", rep.StampPath)
	}
	if rep.ArchiveLog != "" {
		fmt.Fprintf(&b, "LOG archived: %s\n", rep.ArchiveLog)
	}
	return b.String()
}
