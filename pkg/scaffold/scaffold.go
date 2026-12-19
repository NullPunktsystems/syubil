// Package scaffold generates ready-to-use Syubil project configuration
// (`syubil.toml`) and GitHub Actions SARIF 2.1.0 CI workflow files
// (`.github/workflows/syubil.yml`) with zero external dependencies.
package scaffold

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
)

// Options configures project scaffolding.
type Options struct {
	Dir        string
	Profile    string // defaults to "ci" for GitHub Actions workflow
	GoVersion  string // defaults to "1.24"
	IncludeCI  bool   // generate .github/workflows/syubil.yml
	Force      bool   // overwrite existing files
}

// Result lists all files written or skipped during scaffolding.
type Result struct {
	Written []string
	Skipped []string
}

// GitHubWorkflow returns a deterministic GitHub Actions workflow YAML that
// runs `syubil check --profile <profile> --sarif` and uploads SARIF 2.1.0
// results to GitHub Code Scanning.
func GitHubWorkflow(profile, goVersion string) string {
	if strings.TrimSpace(profile) == "" {
		profile = "ci"
	}
	if strings.TrimSpace(goVersion) == "" {
		goVersion = "1.24"
	}
	return fmt.Sprintf(`name: Syubil Static Verification

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  syubil:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Go
        uses: actions/setup-go@v5
        with:
          go-version: %q

      - name: Install Syubil (pure Go, CGO_ENABLED=0)
        run: CGO_ENABLED=0 go install github.com/NullPunktsystems/syubil/cmd/syubil@latest

      - name: Run Syubil check (SARIF 2.1.0)
        run: syubil check --profile %s --sarif ./... > syubil.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: syubil.sarif
          category: syubil
`, goVersion, profile)
}

// Init writes `syubil.toml` (and `.github/workflows/syubil.yml` when
// opts.IncludeCI is true) into opts.Dir.
func Init(opts Options) (*Result, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("scaffold: abs %s: %w", dir, err)
	}

	res := &Result{}

	// 1. Write syubil.toml
	tomlPath := filepath.Join(absDir, "syubil.toml")
	if _, err := os.Stat(tomlPath); err == nil && !opts.Force {
		res.Skipped = append(res.Skipped, tomlPath)
	} else {
		if err := os.WriteFile(tomlPath, []byte(config.Template()), 0o644); err != nil {
			return nil, fmt.Errorf("scaffold: write %s: %w", tomlPath, err)
		}
		res.Written = append(res.Written, tomlPath)
	}

	// 2. Optionally write .github/workflows/syubil.yml
	if opts.IncludeCI {
		wfDir := filepath.Join(absDir, ".github", "workflows")
		wfPath := filepath.Join(wfDir, "syubil.yml")
		if _, err := os.Stat(wfPath); err == nil && !opts.Force {
			res.Skipped = append(res.Skipped, wfPath)
		} else {
			if err := os.MkdirAll(wfDir, 0o755); err != nil {
				return nil, fmt.Errorf("scaffold: mkdir %s: %w", wfDir, err)
			}
			goVer := opts.GoVersion
			if goVer == "" {
				goVer = detectGoVersion(absDir)
			}
			wf := GitHubWorkflow(opts.Profile, goVer)
			if err := os.WriteFile(wfPath, []byte(wf), 0o644); err != nil {
				return nil, fmt.Errorf("scaffold: write %s: %w", wfPath, err)
			}
			res.Written = append(res.Written, wfPath)
		}
	}

	return res, nil
}

func detectGoVersion(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return "1.24"
	}
	for _, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "go ") {
			v := strings.TrimSpace(strings.TrimPrefix(trim, "go "))
			if v != "" {
				return v
			}
		}
	}
	return "1.24"
}
