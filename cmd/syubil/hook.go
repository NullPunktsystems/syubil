package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/gitguard"
	"github.com/NullPunktsystems/syubil/pkg/lineguard"
	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/secretscan"
)

func runHook(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: syubil hook <pre-commit|pre-push> [flags]\n")
		return 2
	}
	switch args[0] {
	case "pre-commit":
		return runHookPreCommit(args[1:])
	case "pre-push":
		return runHookPrePush(args[1:], os.Stdin)
	default:
		fmt.Fprintf(os.Stderr, "syubil hook: unknown hook %q (expected pre-commit or pre-push)\n", args[0])
		return 2
	}
}

func runHookPreCommit(args []string) int {
	fs := flag.NewFlagSet("syubil hook pre-commit", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to syubil.toml configuration file")
	dir := fs.String("dir", ".", "repository root directory")
	allowProtected := fs.Bool("allow-protected", false, "authorize protected path edits when accompanied by --reason")
	reason := fs.String("reason", "", "non-placeholder rationale for protected path edits")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	start := time.Now()
	cfg, err := loadV07Config(*dir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil hook pre-commit: %v\n", err)
		return 2
	}

	staged, err := gitChangedFiles(*dir, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil hook pre-commit: staged files: %v\n", err)
		return 2
	}
	if len(staged) == 0 {
		fmt.Printf("PASS pre-commit: 0 staged files (%.1f ms)\n", msSince(start))
		return 0
	}

	auth := resolveAuthOverride(*allowProtected, *reason)
	if res, err := gitguard.CheckProtectedPaths(staged, cfg.Git, auth); err != nil {
		fmt.Fprintf(os.Stderr, "syubil hook pre-commit: %v\n", err)
		return 2
	} else if !res.Allowed {
		fmt.Fprintf(os.Stderr, "FAIL pre-commit: %v\n", res.Err())
		return 1
	}

	if cfg.RuleEnabled(lineguard.RuleMaxFileLines, "") {
		lgOpts := lineguard.Options{Config: cfg.LineGuard}
		findings, err := lineguard.AnalyzeFiles(*dir, staged, lgOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil hook pre-commit: lineguard: %v\n", err)
			return 2
		}
		if len(findings) > 0 {
			for _, f := range findings {
				fmt.Fprintf(os.Stderr, "FAIL %s:%d: [%s] %s\n", f.File, f.Line, f.RuleID, f.Message)
			}
			return 1
		}
	}

	if cfg.RuleEnabled(secretscan.RuleSecretLeak, "") {
		scOpts := secretscan.Options{Config: cfg.Secrets}
		findings, err := secretscan.AnalyzeFiles(*dir, staged, scOpts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil hook pre-commit: secretscan: %v\n", err)
			return 2
		}
		if len(findings) > 0 {
			for _, f := range findings {
				fmt.Fprintf(os.Stderr, "FAIL %s:%d: [%s] %s\n", f.File, f.Line, f.RuleID, f.Message)
			}
			return 1
		}
	}

	if cfg.RuleEnabled(policy.RulePolicy, "") {
		pol, err := policy.LoadDir(*dir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil hook pre-commit: policy: %v\n", err)
			return 1
		}
		if pol != nil {
			findings, err := policy.CheckDir(*dir, pol)
			if err != nil {
				fmt.Fprintf(os.Stderr, "syubil hook pre-commit: policy: %v\n", err)
				return 2
			}
			stagedSet := make(map[string]bool, len(staged))
			for _, sf := range staged {
				stagedSet[sf] = true
			}
			var blocking []report.Finding
			for _, f := range findings {
				if f.Severity != report.SeverityError {
					continue
				}
				if f.File == "" || stagedSet[f.File] {
					blocking = append(blocking, f)
				}
			}
			if len(blocking) > 0 {
				for _, f := range blocking {
					fmt.Fprintf(os.Stderr, "FAIL %s:%d: [%s] %s\n", f.File, f.Line, f.RuleID, f.Message)
				}
				return 1
			}
		}
	}

	fmt.Printf("PASS pre-commit: %d staged file(s) clean in %.1f ms\n", len(staged), msSince(start))
	return 0
}

func runHookPrePush(args []string, stdin io.Reader) int {
	fs := flag.NewFlagSet("syubil hook pre-push", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to syubil.toml configuration file")
	dir := fs.String("dir", ".", "repository root directory")
	allowProtected := fs.Bool("allow-protected", false, "authorize protected path edits when accompanied by --reason")
	reason := fs.String("reason", "", "non-placeholder rationale for protected path edits")
	noStamp := fs.Bool("no-stamp", false, "skip verification stamp check")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	start := time.Now()
	cfg, err := loadV07Config(*dir, *configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil hook pre-push: %v\n", err)
		return 2
	}

	refs, err := gitguard.ParsePushRefs(stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil hook pre-push: %v\n", err)
		return 2
	}

	// Gate 0a: branch & push-ref policy guard.
	if len(refs) > 0 {
		polRes, err := gitguard.CheckPushRefs(refs, cfg.Git)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil hook pre-push: %v\n", err)
			return 2
		}
		if !polRes.Allowed {
			fmt.Fprintf(os.Stderr, "FAIL pre-push: %v\n", polRes.Err())
			return 1
		}
	}

	// Gate 0b: protected-path guard against files changed since upstream or HEAD~1.
	if len(cfg.Git.ProtectedPathPatterns) > 0 {
		changed := collectPushChangedFiles(*dir, refs)
		auth := resolveAuthOverride(*allowProtected, *reason)
		pathRes, err := gitguard.CheckProtectedPaths(changed, cfg.Git, auth)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil hook pre-push: %v\n", err)
			return 2
		}
		if !pathRes.Allowed {
			fmt.Fprintf(os.Stderr, "FAIL pre-push: %v\n", pathRes.Err())
			return 1
		}
	}

	// Gate 0c: millisecond fail-closed verification stamp check (never re-runs tests on push).
	if cfg.Git.RequireStamp && !*noStamp {
		maxAge := time.Duration(cfg.Git.StampMaxAgeSec) * time.Second
		st, err := gitguard.CheckRepoStamp(*dir, maxAge)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL pre-push: %v\nRun 'syubil verify' to generate a fresh verification stamp before pushing.\n", err)
			return 1
		}
		fmt.Printf("PASS pre-push: stamp verified (head=%.12s mode=%s) in %.1f ms\n", st.HeadSHA, st.Mode, msSince(start))
		return 0
	}

	fmt.Printf("PASS pre-push: policy checks passed in %.1f ms\n", msSince(start))
	return 0
}

func resolveAuthOverride(allowFlag bool, reasonFlag string) gitguard.AuthOverride {
	authorized := allowFlag || strings.EqualFold(strings.TrimSpace(os.Getenv("SYUBIL_ALLOW_PROTECTED")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("SYUBIL_ALLOW_PROTECTED")), "true")
	reason := strings.TrimSpace(reasonFlag)
	if reason == "" {
		reason = strings.TrimSpace(os.Getenv("SYUBIL_OVERRIDE_REASON"))
	}
	return gitguard.AuthOverride{
		Authorized: authorized,
		Reason:     reason,
	}
}

func collectPushChangedFiles(dir string, refs []gitguard.PushRef) []string {
	for _, ref := range refs {
		if ref.IsDelete() || ref.LocalSHA == "" {
			continue
		}
		if ref.RemoteSHA != "" && !strings.HasPrefix(ref.RemoteSHA, "00000000") {
			if files, err := gitChangedFiles(dir, "diff", "--name-only", ref.RemoteSHA+".."+ref.LocalSHA); err == nil && len(files) > 0 {
				return files
			}
		}
	}
	if files, err := gitChangedFiles(dir, "diff", "--name-only", "@{u}..HEAD"); err == nil && len(files) > 0 {
		return files
	}
	if files, err := gitChangedFiles(dir, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"); err == nil {
		return files
	}
	return nil
}

func gitChangedFiles(dir string, gitArgs ...string) ([]string, error) {
	cmd := exec.Command("git", gitArgs...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			files = append(files, line)
		}
	}
	return files, nil
}

func msSince(start time.Time) float64 {
	return float64(time.Since(start).Microseconds()) / 1000.0
}
