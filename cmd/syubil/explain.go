package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/explain"
)

func runExplain(args []string) int {
	fs := flag.NewFlagSet("syubil explain", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON rule documentation")
	listAll := fs.Bool("list", false, "list all documented Syubil rules")
	category := fs.String("category", "", "filter listed rules by category (case-insensitive substring)")
	cfgPath := fs.String("config", "", "optional syubil.toml path to display effective [rules.<ID>] configuration")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *listAll || fs.NArg() == 0 {
		cat := strings.ToLower(strings.TrimSpace(*category))
		if cat == "" {
			if *jsonOut {
				out, err := explain.FormatListJSON()
				if err != nil {
					fmt.Fprintf(os.Stderr, "syubil explain: %v\n", err)
					return 2
				}
				fmt.Println(string(out))
				return 0
			}
			fmt.Print(explain.FormatListTerminal())
			return 0
		}

		var filtered []explain.RuleDoc
		for _, doc := range explain.All() {
			if strings.Contains(strings.ToLower(doc.Category), cat) {
				filtered = append(filtered, doc)
			}
		}
		if *jsonOut {
			out, err := json.MarshalIndent(filtered, "", "  ")
			if err != nil {
				fmt.Fprintf(os.Stderr, "syubil explain: %v\n", err)
				return 2
			}
			fmt.Println(string(out))
			return 0
		}
		fmt.Printf("Syubil Rules (category=%q, %d matches)\n%s\n", *category, len(filtered), strings.Repeat("-", 72))
		for _, doc := range filtered {
			fmt.Printf("%-10s [%-12s %-7s] %s\n", doc.ID, doc.Category, doc.DefaultSeverity, doc.Title)
		}
		return 0
	}

	id := fs.Arg(0)
	doc, ok := explain.Lookup(id)
	if !ok {
		fmt.Fprintf(os.Stderr, "syubil explain: unknown rule %q (run `syubil explain --list` to see all rules)\n", id)
		return 2
	}

	var ruleCfg *config.RuleConfig
	if *cfgPath != "" {
		if cfg, err := config.LoadFile(*cfgPath); err == nil {
			if rc, ok := cfg.Rules[doc.ID]; ok {
				ruleCfg = &rc
			}
		}
	} else if cfg, found, err := config.Discover("."); err == nil && found != "" {
		if rc, ok := cfg.Rules[doc.ID]; ok {
			ruleCfg = &rc
		}
	}

	if *jsonOut {
		if ruleCfg == nil {
			out, err := explain.FormatJSON(doc)
			if err != nil {
				fmt.Fprintf(os.Stderr, "syubil explain: %v\n", err)
				return 2
			}
			fmt.Println(string(out))
			return 0
		}
		out, err := json.MarshalIndent(map[string]any{
			"rule":   doc,
			"config": ruleCfg,
		}, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil explain: %v\n", err)
			return 2
		}
		fmt.Println(string(out))
		return 0
	}

	fmt.Print(explain.FormatTerminal(doc))
	if ruleCfg != nil {
		fmt.Printf("\nEFFECTIVE CONFIG ([rules.%s])\n", doc.ID)
		enabled := true
		if ruleCfg.Enabled != nil {
			enabled = *ruleCfg.Enabled
		}
		fmt.Printf("  enabled = %t | severity = %q", enabled, ruleCfg.Severity)
		if ruleCfg.MaxFindings > 0 {
			fmt.Printf(" | max_findings = %d", ruleCfg.MaxFindings)
		}
		fmt.Println()
		if len(ruleCfg.ExcludePaths) > 0 {
			fmt.Printf("  exclude_paths = %v\n", ruleCfg.ExcludePaths)
		}
		if len(ruleCfg.IgnoreFuncs) > 0 {
			fmt.Printf("  ignore_funcs = %v\n", ruleCfg.IgnoreFuncs)
		}
		if len(ruleCfg.Params) > 0 {
			keys := make([]string, 0, len(ruleCfg.Params))
			for k := range ruleCfg.Params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Println("  params:")
			for _, k := range keys {
				fmt.Printf("    %s = %v\n", k, ruleCfg.Params[k])
			}
		}
	}
	return 0
}
