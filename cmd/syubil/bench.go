package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/benchgate"
)

func runBench(args []string) int {
	fs := flag.NewFlagSet("syubil bench", flag.ContinueOnError)
	basePath := fs.String("baseline", "", "path to baseline `go test -bench -benchmem` output file")
	currPath := fs.String("current", "", "path to current `go test -bench -benchmem` output file (defaults to stdin)")
	policyPath := fs.String("policy", "", "optional syubil.toml containing [benchgate] budgets")
	maxReg := fs.Float64("max-regression", 10.0, "maximum allowed median ns/op regression percentage")
	jsonOut := fs.Bool("json", false, "emit JSON benchmark gate result")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	policy := benchgate.DefaultPolicy()
	if *policyPath != "" {
		raw, err := os.ReadFile(*policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: read policy: %v\n", err)
			return 2
		}
		p, err := benchgate.ParseTOMLPolicy(string(raw))
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: parse policy: %v\n", err)
			return 2
		}
		policy = p
	}
	if *maxReg > 0 {
		policy.MaxRegressionPct = *maxReg
	}

	var baseSeries map[string]*benchgate.Series
	if *basePath != "" {
		f, err := os.Open(*basePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: open baseline: %v\n", err)
			return 2
		}
		baseSeries, err = benchgate.Parse(f)
		_ = f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: parse baseline: %v\n", err)
			return 2
		}
	}

	var currSeries map[string]*benchgate.Series
	if *currPath != "" {
		f, err := os.Open(*currPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: open current: %v\n", err)
			return 2
		}
		currSeries, err = benchgate.Parse(f)
		_ = f.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: parse current: %v\n", err)
			return 2
		}
	} else {
		var err error
		currSeries, err = benchgate.Parse(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: parse stdin: %v\n", err)
			return 2
		}
	}

	res := benchgate.Evaluate(baseSeries, currSeries, policy)
	if *jsonOut {
		out, err := res.FormatJSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil bench: %v\n", err)
			return 2
		}
		fmt.Println(string(out))
	} else {
		fmt.Print(res.FormatTerminal())
	}

	if !res.Passed {
		return 1
	}
	return 0
}
