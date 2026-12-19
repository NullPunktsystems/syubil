package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/covcheck"
	"github.com/NullPunktsystems/syubil/pkg/prover"
)

func runCov(args []string) int {
	fs := flag.NewFlagSet("syubil cov", flag.ContinueOnError)
	profilePath := fs.String("profile", "coverage.out", "path to Go coverprofile file")
	badgeOut := fs.String("badge", "", "optional output path for SVG assurance badge (e.g. syubil-badge.svg)")
	badgeLabel := fs.String("badge-label", "syubil assurance", "label for SVG assurance badge")
	minAssurance := fs.Float64("min", 0, "minimum required Proof-Backed Assurance % (0..100)")
	jsonOut := fs.Bool("json", false, "emit JSON assurance report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	f, err := os.Open(*profilePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil cov: open %s: %v\n", *profilePath, err)
		return 2
	}
	prof, err := covcheck.ParseCoverProfile(f)
	_ = f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil cov: parse %s: %v\n", *profilePath, err)
		return 2
	}

	patterns := fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	wd, _ := os.Getwd()
	proverRep, _ := prover.VerifyPackages(patterns, wd)

	rep := covcheck.Compute(prof, proverRep, nil)
	if *badgeOut != "" {
		svg := covcheck.RenderBadgeSVG(*badgeLabel, rep.AssurancePct)
		if err := os.WriteFile(*badgeOut, []byte(svg), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "syubil cov: write badge %s: %v\n", *badgeOut, err)
			return 2
		}
	}

	if *jsonOut {
		out, err := rep.FormatJSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil cov: %v\n", err)
			return 2
		}
		fmt.Println(string(out))
	} else {
		fmt.Print(rep.FormatTerminal())
	}

	if *minAssurance > 0 && rep.AssurancePct < *minAssurance {
		return 1
	}
	return 0
}
