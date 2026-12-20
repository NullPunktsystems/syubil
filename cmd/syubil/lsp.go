package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/lsp"
)

func runLSP(args []string) int {
	fs := flag.NewFlagSet("syubil lsp", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional path to syubil.toml")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var cfg *config.Config
	var err error
	if *cfgPath != "" {
		cfg, err = config.LoadFile(*cfgPath)
	} else {
		wd, _ := os.Getwd()
		cfg, _, err = config.Discover(wd)
	}
	if err != nil || cfg == nil {
		cfg = config.DefaultConfig()
	}

	srv := lsp.NewServerWithConfig(os.Stdin, os.Stdout, lsp.ConfigFromLSP(cfg.LSP))
	if err := srv.Serve(); err != nil {
		fmt.Fprintf(os.Stderr, "syubil lsp: %v\n", err)
		return 1
	}
	return 0
}
