// Package scaffold generates ready-to-use Syubil project configuration
// (`syubil.toml` v2), policy files (`syubil.rules.json` v3), and GitHub Actions
// SARIF 2.1.0 CI workflow files (`.github/workflows/syubil.yml`) with zero external dependencies.
package scaffold

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/policy"
)

// Options configures project scaffolding.
type Options struct {
	Dir       string
	Profile   string   // profile for syubil.toml (defaults to "balanced", or "zero-test" when ZeroTest=true)
	GoVersion string   // defaults to detected go.mod version or "1.24"
	IncludeCI bool     // generate .github/workflows/syubil.yml
	RulesV3   bool     // generate syubil.rules.json v3
	Presets   []string // built-in policy presets for RulesV3 (e.g. "nullpunkt", "preset:web-api")
	ZeroTest  bool     // configure zero-test profile + autotest + zero-boilerplate preset
	Force     bool     // overwrite existing files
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

// Init writes `syubil.toml` (and optionally `syubil.rules.json` v3 and
// `.github/workflows/syubil.yml`) into opts.Dir.
func Init(opts Options) (*Result, error) {
	dir := opts.Dir
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("scaffold: abs %s: %w", dir, err)
	}

	profileName := strings.TrimSpace(opts.Profile)
	if opts.ZeroTest && profileName == "" {
		profileName = "zero-test"
	}
	if profileName != "" {
		if _, err := config.ForProfile(profileName); err != nil {
			return nil, fmt.Errorf("scaffold: %w", err)
		}
	}

	res := &Result{}

	// 1. Write syubil.toml
	tomlPath := filepath.Join(absDir, "syubil.toml")
	if _, err := os.Stat(tomlPath); err == nil && !opts.Force {
		res.Skipped = append(res.Skipped, tomlPath)
	} else {
		content := renderConfigTOML(profileName, opts.ZeroTest)
		if err := os.WriteFile(tomlPath, []byte(content), 0o644); err != nil {
			return nil, fmt.Errorf("scaffold: write %s: %w", tomlPath, err)
		}
		res.Written = append(res.Written, tomlPath)
	}

	// 2. Optionally write syubil.rules.json v3
	if opts.RulesV3 || len(opts.Presets) > 0 {
		rulesPath := filepath.Join(absDir, policy.DefaultFilename)
		if _, err := os.Stat(rulesPath); err == nil && !opts.Force {
			res.Skipped = append(res.Skipped, rulesPath)
		} else {
			presets := normalizePresets(opts.Presets, opts.ZeroTest)
			for _, pr := range presets {
				if _, ok := policy.BuiltinPreset(pr); !ok {
					return nil, fmt.Errorf("scaffold: unknown policy preset %q (available: %s)", pr, strings.Join(policy.BuiltinPresetNames(), ", "))
				}
			}
			data := policy.StarterV3JSON(presets)
			if err := os.WriteFile(rulesPath, data, 0o644); err != nil {
				return nil, fmt.Errorf("scaffold: write %s: %w", rulesPath, err)
			}
			res.Written = append(res.Written, rulesPath)
		}
	}

	// 3. Optionally write .github/workflows/syubil.yml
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
			wfProf := profileName
			if wfProf == "" {
				wfProf = "ci"
			}
			wf := GitHubWorkflow(wfProf, goVer)
			if err := os.WriteFile(wfPath, []byte(wf), 0o644); err != nil {
				return nil, fmt.Errorf("scaffold: write %s: %w", wfPath, err)
			}
			res.Written = append(res.Written, wfPath)
		}
	}

	return res, nil
}

func renderConfigTOML(profileName string, zeroTest bool) string {
	if profileName == "" && !zeroTest {
		return config.Template()
	}
	if profileName == "" {
		profileName = "zero-test"
	}
	base := strings.Replace(config.Template(), `profile = "balanced"`, fmt.Sprintf(`profile = %q`, profileName), 1)
	if zeroTest || profileName == "zero-test" {
		base += `
[autotest]
enabled = true
batch_overlay = true
cache = true
smt_branches = true
round_trip = true
algebraic = true
zero_value = true
lifecycle = true

[verify]
stages = ["check", "policy", "autotest", "test"]
run_auto_test = true
`
	}
	return base
}

func normalizePresets(raw []string, zeroTest bool) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if !strings.HasPrefix(p, "preset:") {
			p = "preset:" + p
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range raw {
		add(p)
	}
	if zeroTest {
		add("preset:zero-boilerplate")
	}
	if len(out) == 0 {
		add("preset:nullpunkt")
		add("preset:zero-boilerplate")
	}
	return out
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
