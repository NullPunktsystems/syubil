package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/policy"
)

type doctorReport struct {
	Dir              string
	ModulePath       string
	GoVersion        string
	HasGoWork        bool
	HasGit           bool
	HasConfig        bool
	HasPolicy        bool
	HasPreCommitHook bool
	GoFiles          int
	TestFiles        int
	Packages         int
	UsesHTTPOrSQL    bool
	UsesConcurrency  bool
	UsesCGo          bool
	RecommendedProf  string
	ConfigErrors     []string
	PolicyError      string
	PolicyVersion    string
	PolicyRules      int
	GeneratedTOML    string
	GeneratedHook    string
}

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("syubil doctor", flag.ContinueOnError)
	install := fs.Bool("install", false, "write recommended syubil.toml and .git/hooks/pre-commit")
	force := fs.Bool("force", false, "overwrite existing syubil.toml or pre-commit hook when --install is set")
	strict := fs.Bool("strict", false, "exit non-zero if syubil.toml or syubil.rules.json validation fails")
	dir := fs.String("dir", ".", "repository root directory to inspect")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		*dir = fs.Arg(0)
	}

	absDir, err := filepath.Abs(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil doctor: %v\n", err)
		return 2
	}

	rep, err := inspectRepo(absDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil doctor: %v\n", err)
		return 2
	}

	fmt.Printf("Syubil Doctor (v%s)\n", version)
	fmt.Printf("  Repository:   %s\n", rep.Dir)
	if rep.ModulePath != "" {
		fmt.Printf("  Go Module:    %s (go %s)\n", rep.ModulePath, rep.GoVersion)
	} else {
		fmt.Printf("  Go Module:    (none detected)\n")
	}
	fmt.Printf("  Workspace:    %d package(s), %d .go file(s) (%d test files), go.work=%v, cgo=%v\n",
		rep.Packages, rep.GoFiles, rep.TestFiles, rep.HasGoWork, rep.UsesCGo)
	fmt.Printf("  Signals:      http/sql/exec=%v, concurrency=%v\n", rep.UsesHTTPOrSQL, rep.UsesConcurrency)
	fmt.Printf("  Git Repo:     %v (pre-commit hook present=%v)\n", rep.HasGit, rep.HasPreCommitHook)

	if rep.HasConfig {
		if len(rep.ConfigErrors) == 0 {
			fmt.Printf("  syubil.toml:  present=true (VALID v2 strict)\n")
		} else {
			fmt.Printf("  syubil.toml:  present=true (INVALID: %d issue(s))\n", len(rep.ConfigErrors))
			for _, msg := range rep.ConfigErrors {
				fmt.Printf("    - %s\n", msg)
			}
		}
	} else {
		fmt.Printf("  syubil.toml:  present=false\n")
	}

	if rep.HasPolicy {
		if rep.PolicyError == "" {
			fmt.Printf("  syubil.rules: present=true (VALID v%s, %d active rules)\n", rep.PolicyVersion, rep.PolicyRules)
		} else {
			fmt.Printf("  syubil.rules: present=true (INVALID: %s)\n", rep.PolicyError)
		}
	} else {
		fmt.Printf("  syubil.rules: present=false\n")
	}

	fmt.Printf("  Recommended:  profile = %q\n", rep.RecommendedProf)

	if !*install {
		if !rep.HasConfig {
			fmt.Println("\n--- Recommended syubil.toml ---")
			fmt.Print(rep.GeneratedTOML)
			fmt.Println("\n--- Recommended .git/hooks/pre-commit ---")
			fmt.Print(rep.GeneratedHook)
			fmt.Println("\nRun `syubil doctor --install` to write syubil.toml and install the git pre-commit hook.")
		}
		if *strict && (len(rep.ConfigErrors) > 0 || rep.PolicyError != "") {
			return 1
		}
		return 0
	}

	cfgPath := filepath.Join(absDir, "syubil.toml")
	if rep.HasConfig && !*force {
		fmt.Printf("Skipped %s (already exists; pass --force to overwrite)\n", cfgPath)
	} else {
		if err := os.WriteFile(cfgPath, []byte(rep.GeneratedTOML), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "syubil doctor: write %s: %v\n", cfgPath, err)
			return 2
		}
		fmt.Printf("Wrote %s\n", cfgPath)
	}

	if rep.HasGit {
		hookDir := filepath.Join(absDir, ".git", "hooks")
		hookPath := filepath.Join(hookDir, "pre-commit")
		if rep.HasPreCommitHook && !*force {
			fmt.Printf("Skipped %s (already exists; pass --force to overwrite)\n", hookPath)
		} else {
			if err := os.MkdirAll(hookDir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "syubil doctor: mkdir %s: %v\n", hookDir, err)
				return 2
			}
			if err := os.WriteFile(hookPath, []byte(rep.GeneratedHook), 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "syubil doctor: write %s: %v\n", hookPath, err)
				return 2
			}
			fmt.Printf("Installed %s (0755)\n", hookPath)
		}
	} else {
		fmt.Println("Skipped git pre-commit hook (.git directory not found)")
	}
	return 0
}

func inspectRepo(dir string) (*doctorReport, error) {
	rep := &doctorReport{Dir: dir}

	if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "module ") {
				rep.ModulePath = strings.TrimSpace(strings.TrimPrefix(line, "module "))
			} else if strings.HasPrefix(line, "go ") {
				rep.GoVersion = strings.TrimSpace(strings.TrimPrefix(line, "go "))
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
		rep.HasGoWork = true
	}
	if info, err := os.Stat(filepath.Join(dir, ".git")); err == nil && info.IsDir() {
		rep.HasGit = true
	}
	cfgPath := filepath.Join(dir, "syubil.toml")
	if _, err := os.Stat(cfgPath); err == nil {
		rep.HasConfig = true
		cfg, err := config.LoadFile(cfgPath)
		if err != nil {
			rep.ConfigErrors = append(rep.ConfigErrors, err.Error())
		} else {
			for _, iss := range cfg.ValidateStrict() {
				rep.ConfigErrors = append(rep.ConfigErrors, iss.String())
			}
		}
	}
	polPath := filepath.Join(dir, policy.DefaultFilename)
	if _, err := os.Stat(polPath); err == nil {
		rep.HasPolicy = true
		pol, err := policy.LoadFile(polPath)
		if err != nil {
			rep.PolicyError = err.Error()
		} else {
			rep.PolicyVersion = pol.Version
			rep.PolicyRules = len(pol.ActiveRules())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil {
		rep.HasPreCommitHook = true
	}

	pkgDirs := make(map[string]bool)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "node_modules" || name == ".syubil-cache" || (strings.HasPrefix(name, ".") && p != dir) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rep.GoFiles++
		pkgDirs[filepath.Dir(p)] = true
		if strings.HasSuffix(d.Name(), "_test.go") {
			rep.TestFiles++
			return nil
		}
		if data, err := os.ReadFile(p); err == nil {
			sample := string(data)
			if len(sample) > 8192 {
				sample = sample[:8192]
			}
			if strings.Contains(sample, `"net/http"`) || strings.Contains(sample, `"database/sql"`) || strings.Contains(sample, `"os/exec"`) {
				rep.UsesHTTPOrSQL = true
			}
			if strings.Contains(sample, `"sync"`) || strings.Contains(sample, "go func(") {
				rep.UsesConcurrency = true
			}
			if strings.Contains(sample, `import "C"`) {
				rep.UsesCGo = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	rep.Packages = len(pkgDirs)

	rep.RecommendedProf = "balanced"
	if rep.UsesHTTPOrSQL {
		rep.RecommendedProf = "microservice"
	} else if rep.UsesCGo {
		rep.RecommendedProf = "security"
	}

	rep.GeneratedTOML = fmt.Sprintf(`# Generated by syubil doctor (v%s)
profile = %q
fail_on = "error"
cache_dir = ".syubil-cache"
exclude = ["**/vendor/**", "**/*_gen.go", "**/testdata/**"]

[test]
race = true
proptest = true
`, version, rep.RecommendedProf)

	rep.GeneratedHook = fmt.Sprintf(`#!/usr/bin/env sh
# Installed by syubil doctor (v%s)
set -e
if command -v syubil >/dev/null 2>&1; then
  exec syubil check --profile %s ./...
fi
echo "syubil: binary not found on PATH (skipping pre-commit check)" >&2
exit 0
`, version, rep.RecommendedProf)

	return rep, nil
}
