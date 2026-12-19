package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/lsp"
)

func runLSP(args []string) int {
	fs := flag.NewFlagSet("syubil lsp", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	srv := lsp.NewServer(os.Stdin, os.Stdout)
	if err := srv.Serve(); err != nil {
		fmt.Fprintf(os.Stderr, "syubil lsp: %v\n", err)
		return 1
	}
	return 0
}
