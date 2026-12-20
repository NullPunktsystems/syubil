// SPDX-License-Identifier: Apache-2.0

package autotest

import "time"

// ConfigInput mirrors syubil.toml `[autotest]` fields without importing
// `pkg/config`, so CLI wiring stays decoupled and concise.
type ConfigInput struct {
	Enabled   bool
	Race      bool
	MaxCases  int
	TimeoutMS int
	CacheDir  string
	NoCache   bool
	NoInline  bool
}

// OptionsFromConfig converts a ConfigInput into Options with safe defaults.
func OptionsFromConfig(workDir string, patterns []string, cfg ConfigInput) Options {
	opts := Options{
		WorkDir:  workDir,
		Patterns: patterns,
		Race:     cfg.Race,
		MaxCases: cfg.MaxCases,
		CacheDir: cfg.CacheDir,
		NoCache:  cfg.NoCache,
		NoInline: cfg.NoInline,
	}
	if cfg.TimeoutMS > 0 {
		opts.Timeout = time.Duration(cfg.TimeoutMS) * time.Millisecond
	}
	return opts
}
