// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/scaffold"
)

// runInitV2 implements `syubil init` v2 scaffolding with --profile, --rules-v3,
// --preset, --zero-test, --ci, and --force.
func runInitV2(args []string) int {
	fs := flag.NewFlagSet("syubil init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing syubil.toml, syubil.rules.json, and CI workflow")
	withCI := fs.Bool("ci", false, "also generate .github/workflows/syubil.yml SARIF CI gate")
	profile := fs.String("profile", "", "profile for syubil.toml (balanced|strict|fast|ci|security|zero-test|aerospace|microservice|library)")
	rulesV3 := fs.Bool("rules-v3", false, "also generate syubil.rules.json v3 policy file")
	presetFlag := fs.String("preset", "", "comma-separated v3 policy presets (e.g. nullpunkt,web-api,systems-cgo,zero-boilerplate)")
	zeroTest := fs.Bool("zero-test", false, "scaffold zero-test profile with [autotest] and zero-boilerplate preset")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
		if strings.HasSuffix(strings.ToLower(dir), ".toml") {
			dir = filepath.Dir(dir)
		}
	}

	var presets []string
	for _, p := range strings.Split(*presetFlag, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			presets = append(presets, trimmed)
		}
	}

	res, err := scaffold.Init(scaffold.Options{
		Dir:       dir,
		Profile:   *profile,
		IncludeCI: *withCI,
		RulesV3:   *rulesV3,
		Presets:   presets,
		ZeroTest:  *zeroTest,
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
