package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/apiwatch"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func runCompat(args []string) int {
	fs := flag.NewFlagSet("syubil compat", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON compatibility report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "Usage: syubil compat [--json] <old-dir> <new-dir>")
		return 2
	}
	oldDir, newDir := fs.Arg(0), fs.Arg(1)
	findings, err := apiwatch.DiffDirs(oldDir, newDir, apiwatch.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil compat: %v\n", err)
		return 2
	}

	rep := report.New(version)
	for _, f := range findings {
		rep.Add(f)
	}
	rep.Normalize()

	if *jsonOut {
		if err := report.WriteJSON(os.Stdout, rep, true); err != nil {
			fmt.Fprintf(os.Stderr, "syubil compat: %v\n", err)
			return 2
		}
	} else if len(findings) == 0 {
		fmt.Printf("COMPATIBLE: 0 public API breaking changes between %s and %s\n", oldDir, newDir)
	} else {
		_ = report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{ShowSnippets: false})
	}
	if len(findings) > 0 {
		return 1
	}
	return 0
}
