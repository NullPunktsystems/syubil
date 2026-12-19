package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/explain"
)

func runExplain(args []string) int {
	fs := flag.NewFlagSet("syubil explain", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "emit JSON rule documentation")
	listAll := fs.Bool("list", false, "list all documented Syubil rules")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *listAll || fs.NArg() == 0 {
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

	id := fs.Arg(0)
	doc, ok := explain.Lookup(id)
	if !ok {
		fmt.Fprintf(os.Stderr, "syubil explain: unknown rule %q (run `syubil explain --list` to see all rules)\n", id)
		return 2
	}
	if *jsonOut {
		out, err := explain.FormatJSON(doc)
		if err != nil {
			fmt.Fprintf(os.Stderr, "syubil explain: %v\n", err)
			return 2
		}
		fmt.Println(string(out))
		return 0
	}
	fmt.Print(explain.FormatTerminal(doc))
	return 0
}
