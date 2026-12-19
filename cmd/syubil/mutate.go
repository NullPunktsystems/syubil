package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/NullPunktsystems/syubil/pkg/mutation"
)

func runMutate(args []string) int {
	fs := flag.NewFlagSet("syubil mutate", flag.ContinueOnError)
	workers := fs.Int("workers", 0, "parallel workers (0 = auto)")
	maxMutants := fs.Int("max", 0, "maximum mutants to evaluate (0 = all)")
	timeout := fs.Duration("timeout", 15*time.Second, "per-mutant go test timeout")
	staticOnly := fs.Bool("static-only", false, "evaluate mutants using Syubil static prover only (skip go test)")
	minScore := fs.Float64("min-score", 0, "minimum required mutation kill score percentage (0..100)")
	jsonOut := fs.Bool("json", false, "emit JSON mutation testing report")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}

	rep, err := mutation.RunDir(context.Background(), dir, mutation.Options{
		Workers:    *workers,
		MaxMutants: *maxMutants,
		Timeout:    *timeout,
		StaticOnly: *staticOnly,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "syubil mutate: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("Syubil Mutation Report (v%s) - %s\n", version, rep.Dir)
		fmt.Printf("  Mutants:       %d total (killed=%d [static=%d, test=%d, timeout=%d], survived=%d, compile_err=%d)\n",
			rep.Total, rep.Killed, rep.KilledStatic, rep.KilledTest, rep.Timeouts, rep.Survived, rep.CompileErrors)
		fmt.Printf("  Kill Score:    %.1f%% in %.1f ms\n", rep.KillScorePct, rep.DurationMs)
		survivors := rep.Survivors()
		if len(survivors) > 0 {
			fmt.Printf("\nSurviving Mutants (%d):\n", len(survivors))
			for _, s := range survivors {
				m := s.Mutant
				fmt.Printf("  SURVIVED %s:%d (%s) [%s]: %q -> %q\n",
					m.RelFile, m.Line, m.Function, m.Kind, m.Original, m.Replacement)
			}
		}
	}

	if *minScore > 0 && rep.KillScorePct < *minScore {
		return 1
	}
	return 0
}
