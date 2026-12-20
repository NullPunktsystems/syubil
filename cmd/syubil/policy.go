// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/policy"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(os.Stderr, "Usage:\n  syubil policy validate [--file syubil.rules.json] [--json] [dir]\n  syubil policy check [--file syubil.rules.json] [--json|--sarif] [dir]\n  syubil policy explain [--file syubil.rules.json] [--json] [rule-id]\n  syubil policy schema\n  syubil policy init [--v2|--v3] [--preset preset:nullpunkt,...] [--force] [path]\n")
		return 2
	}
	switch args[0] {
	case "validate":
		return runPolicyValidate(args[1:])
	case "check":
		return runPolicyCheck(args[1:])
	case "explain":
		return runPolicyExplain(args[1:])
	case "schema":
		return runPolicySchema(args[1:])
	case "init":
		return runPolicyInit(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "syubil policy: unknown subcommand %q (expected validate, check, explain, schema, or init)\n", args[0])
		return 2
	}
}

func resolvePolicyTarget(fileFlag string, positional []string) (policyFile, targetDir string) {
	targetDir = "."
	if len(positional) > 0 {
		targetDir = positional[0]
	}
	if fileFlag != "" {
		return fileFlag, targetDir
	}
	if st, err := os.Stat(targetDir); err == nil && !st.IsDir() {
		return targetDir, filepath.Dir(targetDir)
	}
	return filepath.Join(targetDir, policy.DefaultFilename), targetDir
}

func runPolicyValidate(args []string) int {
	fs := flag.NewFlagSet("syubil policy validate", flag.ContinueOnError)
	fileFlag := fs.String("file", "", "path to syubil.rules.json policy file")
	jsonOut := fs.Bool("json", false, "emit JSON validation summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	target, _ := resolvePolicyTarget(*fileFlag, fs.Args())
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
			"valid":             true,
			"file":              target,
			"version":           pol.Version,
			"extends":           pol.Extends,
			"import_rules":      len(pol.ImportRules),
			"forbid_calls":      len(pol.ForbidCalls),
			"forbid_types":      len(pol.ForbidTypes),
			"forbid_patterns":   len(pol.ForbidPatterns),
			"require_patterns":  len(pol.RequirePatterns),
			"required_files":    len(pol.RequiredFiles),
			"naming_rules":      len(pol.NamingRules),
			"doc_rules":         len(pol.DocRules),
			"complexity_limits": len(pol.ComplexityLimits),
			"struct_tag_rules":  len(pol.StructTagRules),
			"forbid_directives": len(pol.ForbidDirectives),
			"file_rules":          len(pol.FileRules),
			"layer_dag":           hasDAG,
			"custom_typestates":   len(pol.CustomTypestates),
			"custom_taint":        len(pol.CustomTaint),
			"must_follow":         len(pol.MustFollow),
			"forbid_ast_patterns": len(pol.ForbidASTPatterns),
			"active_rules":        len(pol.ActiveRules()),
		})
		return 0
	}

	fmt.Printf("VALID %s (v%s): %d active rules (%d import_rules, %d forbid_calls, %d forbid_types, %d forbid_patterns, %d require_patterns, %d required_files, %d naming_rules, %d doc_rules, %d complexity_limits, %d struct_tag_rules, %d forbid_directives, %d file_rules, layer_dag=%v)\n",
		target, pol.Version, len(pol.ActiveRules()),
		len(pol.ImportRules), len(pol.ForbidCalls), len(pol.ForbidTypes), len(pol.ForbidPatterns),
		len(pol.RequirePatterns), len(pol.RequiredFiles), len(pol.NamingRules), len(pol.DocRules),
		len(pol.ComplexityLimits), len(pol.StructTagRules), len(pol.ForbidDirectives), len(pol.FileRules), hasDAG)
	return 0
}

func runPolicyCheck(args []string) int {
	fs := flag.NewFlagSet("syubil policy check", flag.ContinueOnError)
	fileFlag := fs.String("file", "", "path to syubil.rules.json policy file")
	jsonOut := fs.Bool("json", false, "emit JSON report")
	sarifOut := fs.Bool("sarif", false, "emit SARIF 2.1.0 report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	policyFile, dir := resolvePolicyTarget(*fileFlag, fs.Args())
	pol, err := policy.LoadFile(policyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil policy check: %v\n", err)
		return 2
	}

	start := time.Now()
	findings, err := policy.CheckDir(dir, pol)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil policy check: %v\n", err)
		return 2
	}
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0

	rep := report.New(version)
	rep.Summary.ElapsedMs = elapsedMs
	for _, f := range findings {
		rep.Add(f)
	}
	rep.Normalize()

	switch {
	case *sarifOut:
		_ = report.WriteSARIF(os.Stdout, rep, report.SARIFOptions{
			BaseDir:     dir,
			ToolName:    "Syubil",
			ToolVersion: version,
			Indent:      true,
		})
	case *jsonOut:
		_ = report.WriteJSON(os.Stdout, rep, true)
	default:
		_ = report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{
			ShowSnippets: true,
			BaseDir:      dir,
		})
		if rep.Summary.Failed == 0 {
			fmt.Printf("PASS policy check (%s): %d active rules, 0 errors, %d warnings in %.2f ms\n",
				policyFile, len(pol.ActiveRules()), rep.Summary.Warnings, elapsedMs)
		} else {
			fmt.Printf("FAIL policy check (%s): %d errors, %d warnings in %.2f ms\n",
				policyFile, rep.Summary.Failed, rep.Summary.Warnings, elapsedMs)
		}
	}

	if rep.Summary.Failed > 0 {
		return 1
	}
	return 0
}

func runPolicyExplain(args []string) int {
	fs := flag.NewFlagSet("syubil policy explain", flag.ContinueOnError)
	fileFlag := fs.String("file", "", "path to syubil.rules.json policy file")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := *fileFlag
	if target == "" {
		target = policy.DefaultFilename
	}
	pol, err := policy.LoadFile(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil policy explain: %v\n", err)
		return 2
	}

	if fs.NArg() == 0 {
		rules := pol.ActiveRules()
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"file":    target,
				"version": pol.Version,
				"chain":   pol.InheritanceChain(),
				"rules":   rules,
			})
			return 0
		}
		fmt.Printf("Policy: %s (v%s)\nInheritance: %s\nActive rules (%d):\n",
			target, pol.Version, strings.Join(pol.InheritanceChain(), " -> "), len(rules))
		for _, r := range rules {
			fmt.Printf("  [%s] %-18s %s (from %s)\n", r.Severity, r.Category, r.ID, strings.Join(r.Chain, " -> "))
		}
		return 0
	}

	ruleID := fs.Arg(0)
	exp, ok := pol.ExplainRule(ruleID)
	if !ok {
		fmt.Fprintf(os.Stderr, "syubil policy explain: rule %q not found in %s\n", ruleID, target)
		return 1
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(exp)
		return 0
	}
	fmt.Printf("Rule:      %s\nCategory:  %s\nSeverity:  %s\nChain:     %s\n",
		exp.ID, exp.Category, exp.Severity, strings.Join(exp.Chain, " -> "))
	if exp.Message != "" {
		fmt.Printf("Message:   %s\n", exp.Message)
	}
	if exp.Rationale != "" {
		fmt.Printf("Rationale: %s\n", exp.Rationale)
	}
	if exp.AutofixHint != "" {
		fmt.Printf("Autofix:   %s\n", exp.AutofixHint)
	}
	return 0
}

func runPolicySchema(_ []string) int {
	_, _ = os.Stdout.Write(policy.JSONSchema())
	return 0
}

func runPolicyInit(args []string) int {
	fs := flag.NewFlagSet("syubil policy init", flag.ContinueOnError)
	force := fs.Bool("force", false, "overwrite existing syubil.rules.json")
	v2 := fs.Bool("v2", false, "generate syubil.rules.json v2 with presets and v2 rule families")
	v3 := fs.Bool("v3", false, "generate syubil.rules.json v3 with custom_typestates, must_follow, and v3 presets")
	presetFlag := fs.String("preset", "", "comma-separated built-in presets (e.g. preset:nullpunkt,preset:web-api)")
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

	var data []byte
	if *v3 {
		var presets []string
		for _, p := range strings.Split(*presetFlag, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				if !strings.HasPrefix(p, "preset:") {
					p = "preset:" + p
				}
				presets = append(presets, p)
			}
		}
		data = policy.StarterV3JSON(presets)
	} else if *v2 || strings.TrimSpace(*presetFlag) != "" {
		var presets []string
		for _, p := range strings.Split(*presetFlag, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				if !strings.HasPrefix(p, "preset:") {
					p = "preset:" + p
				}
				presets = append(presets, p)
			}
		}
		data = policy.StarterV2JSON(presets)
	} else {
		data = policy.StarterJSON()
	}

	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "syubil policy init: write %s: %v\n", outPath, err)
		return 1
	}
	fmt.Printf("Created %s (%d bytes)\n", outPath, len(data))
	return 0
}
