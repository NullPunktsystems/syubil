// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/NullPunktsystems/syubil/pkg/policy"
)

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Usage:\n  syubil policy validate [--file syubil.rules.json] [--json] [dir]\n  syubil policy init [--force] [path]\n")
		return 2
	}
	switch args[0] {
	case "validate":
		return runPolicyValidate(args[1:])
	case "init":
		return runPolicyInit(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "syubil policy: unknown subcommand %q (expected validate or init)\n", args[0])
		return 2
	}
}

func runPolicyValidate(args []string) int {
	fs := flag.NewFlagSet("syubil policy validate", flag.ContinueOnError)
	fileFlag := fs.String("file", "", "path to syubil.rules.json policy file")
	jsonOut := fs.Bool("json", false, "emit JSON validation summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := *fileFlag
	if target == "" {
		dir := "."
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		if st, err := os.Stat(dir); err == nil && !st.IsDir() {
			target = dir
		} else {
			target = filepath.Join(dir, policy.DefaultFilename)
		}
	}

	pol, err := policy.LoadFile(target)
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"valid": false,
				"file":  target,
				"error": err.Error(),
			})
		} else {
			fmt.Fprintf(os.Stderr, "FAIL policy validate (%s): %v\n", target, err)
		}
		return 1
	}

	hasDAG := pol.LayerDAG != nil && (len(pol.LayerDAG.Layers) > 0 || pol.LayerDAG.ForbidCycles)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid":           true,
			"file":            target,
			"version":         pol.Version,
			"import_rules":    len(pol.ImportRules),
			"forbid_calls":    len(pol.ForbidCalls),
			"forbid_patterns": len(pol.ForbidPatterns),
			"file_rules":      len(pol.FileRules),
			"layer_dag":       hasDAG,
		})
		return 0
	}

	fmt.Printf("VALID %s (v%s): %d import_rules, %d forbid_calls, %d forbid_patterns, %d file_rules, layer_dag=%v\n",
		target, pol.Version, len(pol.ImportRules), len(pol.ForbidCalls), len(pol.ForbidPatterns), len(pol.FileRules), hasDAG)
	return 0
}

func runPolicyInit(args []string) int {
	fs := flag.NewFlagSet("syubil policy init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing syubil.rules.json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	outPath := policy.DefaultFilename
	if fs.NArg() > 0 {
		outPath = fs.Arg(0)
	}
	if st, err := os.Stat(outPath); err == nil && st.IsDir() {
		outPath = filepath.Join(outPath, policy.DefaultFilename)
	}

	if !*force {
		if _, err := os.Stat(outPath); err == nil {
			fmt.Fprintf(os.Stderr, "syubil policy init: %s already exists (use --force to overwrite)\n", outPath)
			return 1
		}
	}

	data := policy.StarterJSON()
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "syubil policy init: write %s: %v\n", outPath, err)
		return 1
	}
	fmt.Printf("Created %s (%d bytes)\n", outPath, len(data))
	return 0
}
