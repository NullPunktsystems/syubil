// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/NullPunktsystems/syubil/pkg/config"
)

type setFlagList []string

func (s *setFlagList) String() string {
	return strings.Join(*s, ",")
}

func (s *setFlagList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runConfig(args []string) int {
	if len(args) == 0 {
		printConfigUsage()
		return 2
	}
	switch args[0] {
	case "show":
		return runConfigShow(args[1:])
	case "validate":
		return runConfigValidate(args[1:])
	case "schema":
		return runConfigSchema(args[1:])
	case "profiles":
		return runConfigProfiles(args[1:])
	case "diff":
		return runConfigDiff(args[1:])
	case "-h", "--help", "help":
		printConfigUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "syubil config: unknown subcommand %q (expected show, validate, schema, profiles, or diff)\n", args[0])
		return 2
	}
}

func printConfigUsage() {
	fmt.Fprintf(os.Stderr, `Usage:
  syubil config show [--config path] [--profile name] [--format toml|json] [--no-env] [--set k=v ...]
  syubil config validate [--config path] [--strict] [--json]
  syubil config schema
  syubil config profiles [--json]
  syubil config diff [--config path] [--against balanced] [--json]
`)
}

func loadEffectiveConfig(cfgPath, profileOverride string, applyEnv bool, sets []string) (*config.Config, string, error) {
	var cfg *config.Config
	var foundPath string
	var err error

	if strings.TrimSpace(cfgPath) != "" {
		cfg, err = config.LoadFile(cfgPath)
		foundPath = cfgPath
	} else {
		cfg, foundPath, err = config.Discover(".")
	}
	if err != nil {
		return nil, foundPath, err
	}
	if strings.TrimSpace(profileOverride) != "" {
		cfg, err = config.ForProfile(profileOverride)
		if err != nil {
			return nil, foundPath, err
		}
	}
	if applyEnv {
		if err := config.ApplyEnv(cfg); err != nil {
			return nil, foundPath, err
		}
	}
	if len(sets) > 0 {
		if err := config.ApplySets(cfg, sets); err != nil {
			return nil, foundPath, err
		}
	}
	return cfg, foundPath, nil
}

func runConfigShow(args []string) int {
	fs := flag.NewFlagSet("syubil config show", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to syubil.toml")
	profile := fs.String("profile", "", "override profile name")
	format := fs.String("format", "toml", "output format: toml or json")
	noEnv := fs.Bool("no-env", false, "do not overlay SYUBIL_* environment variables")
	var sets setFlagList
	fs.Var(&sets, "set", "override key=value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, _, err := loadEffectiveConfig(*cfgPath, *profile, !*noEnv, sets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil config show: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		raw, err := cfg.FormatJSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil config show: %v\n", err)
			return 1
		}
		_, _ = os.Stdout.Write(raw)
		_, _ = os.Stdout.WriteString("\n")
	case "toml", "":
		_, _ = os.Stdout.WriteString(cfg.FormatTOML())
	default:
		fmt.Fprintf(os.Stderr, "syubil config show: unsupported format %q (expected toml or json)\n", *format)
		return 2
	}
	return 0
}

func runConfigValidate(args []string) int {
	fs := flag.NewFlagSet("syubil config validate", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to syubil.toml")
	strict := fs.Bool("strict", false, "enable strict validation (unknown rule IDs, verify stages, empty overrides)")
	jsonOut := fs.Bool("json", false, "emit JSON validation summary")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	target := *cfgPath
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	var cfg *config.Config
	var found string
	var err error
	if target != "" {
		cfg, err = config.LoadFile(target)
		found = target
	} else {
		cfg, found, err = config.Discover(".")
	}
	if err != nil {
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"valid": false,
				"file":  found,
				"error": err.Error(),
			})
		} else {
			fmt.Fprintf(os.Stderr, "FAIL config validate (%s): %v\n", found, err)
		}
		return 1
	}

	var issues []config.ValidationIssue
	if *strict {
		issues = cfg.ValidateStrict()
	} else if err := cfg.Validate(); err != nil {
		issues = []config.ValidationIssue{{Path: "config", Message: err.Error()}}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"valid":   len(issues) == 0,
			"file":    found,
			"profile": cfg.Profile,
			"hash":    cfg.ConfigHash(),
			"issues":  issues,
		})
		if len(issues) > 0 {
			return 1
		}
		return 0
	}

	if len(issues) > 0 {
		fmt.Fprintf(os.Stderr, "FAIL config validate (%s): %d issue(s)\n", found, len(issues))
		for _, iss := range issues {
			fmt.Fprintf(os.Stderr, "  - %s\n", iss.String())
		}
		return 1
	}

	label := found
	if label == "" {
		label = "<defaults>"
	}
	fmt.Printf("VALID %s (profile=%s, rules=%d, hash=%s)\n", label, cfg.Profile, len(cfg.Rules), cfg.ConfigHash()[:12])
	return 0
}

func runConfigSchema(_ []string) int {
	_, _ = os.Stdout.Write(config.JSONSchema())
	return 0
}

func runConfigProfiles(args []string) int {
	fs := flag.NewFlagSet("syubil config profiles", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	profiles := config.ListProfiles()
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(profiles)
		return 0
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PROFILE\tFAIL_ON\tENABLED\tERRORS\tWARNINGS\tTESTS\tAUTOTEST\tDESCRIPTION")
	for _, p := range profiles {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%t\t%t\t%s\n",
			p.Name, p.FailOn, p.EnabledRules, p.ErrorRules, p.WarningRules,
			p.IncludeTests, p.RunAutoTest, p.Description)
	}
	_ = tw.Flush()
	return 0
}

func runConfigDiff(args []string) int {
	fs := flag.NewFlagSet("syubil config diff", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to syubil.toml")
	against := fs.String("against", "balanced", "base profile to diff against")
	jsonOut := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	curr, found, err := loadEffectiveConfig(*cfgPath, "", false, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil config diff: %v\n", err)
		return 1
	}
	base, err := config.ForProfile(*against)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil config diff: %v\n", err)
		return 1
	}

	diffs := curr.DiffAgainst(base)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"file":    found,
			"against": *against,
			"changes": diffs,
		})
		return 0
	}

	if len(diffs) == 0 {
		fmt.Printf("No differences against profile %q.\n", *against)
		return 0
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "KEY\t%s\tCURRENT\n", strings.ToUpper(*against))
	for _, d := range diffs {
		fmt.Fprintf(tw, "%s\t%v\t%v\n", d.Key, d.Base, d.Curr)
	}
	_ = tw.Flush()
	return 0
}
