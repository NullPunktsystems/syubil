// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

// Package gitguard implements domain-agnostic Git policy enforcement,
// fail-closed verification stamps, and redacted run-log archiving.
package gitguard

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultMinReasonLength is the default minimum character length for a
// protected-path override reason.
const DefaultMinReasonLength = 12

// Config holds the [git] policy settings parsed from syubil.toml.
type Config struct {
	ProtectedBranches     []string `json:"protected_branches"`
	AllowedBranchPattern  string   `json:"allowed_branch_pattern"`
	ProtectedPathPatterns []string `json:"protected_path_patterns"`
	MinReasonLength       int      `json:"min_reason_length"`
	PlaceholderReasons    []string `json:"placeholder_reasons"`
	RequireStamp          bool     `json:"require_stamp"`
	StampMaxAgeSec        int      `json:"stamp_max_age_sec"`
	RedactPatterns        []string `json:"redact_patterns"`
	LogArchiveDir         string   `json:"log_archive_dir"`
}

// DefaultConfig returns a domain-agnostic baseline Git guard configuration.
func DefaultConfig() Config {
	return Config{
		ProtectedBranches: []string{"main", "master"},
		MinReasonLength:   DefaultMinReasonLength,
		PlaceholderReasons: []string{
			"todo",
			"tbd",
			"wip",
			"fix",
			"test",
			"none",
			"n/a",
			"na",
			"placeholder",
			"reason",
			"bypass",
			"override",
			"update",
			"change",
		},
		RequireStamp: true,
	}
}

// Validate checks that all configured regular expressions and numeric bounds are valid.
func (c Config) Validate() error {
	if c.MinReasonLength < 0 {
		return fmt.Errorf("gitguard: min_reason_length must be >= 0, got %d", c.MinReasonLength)
	}
	if c.StampMaxAgeSec < 0 {
		return fmt.Errorf("gitguard: stamp_max_age_sec must be >= 0, got %d", c.StampMaxAgeSec)
	}
	if strings.TrimSpace(c.AllowedBranchPattern) != "" {
		if _, err := regexp.Compile(c.AllowedBranchPattern); err != nil {
			return fmt.Errorf("gitguard: invalid allowed_branch_pattern %q: %w", c.AllowedBranchPattern, err)
		}
	}
	for i, pat := range c.ProtectedPathPatterns {
		if err := validateRegexPattern("protected_path_patterns", i, pat, false); err != nil {
			return err
		}
	}
	for i, pat := range c.RedactPatterns {
		if err := validateRegexPattern("redact_patterns", i, pat, true); err != nil {
			return err
		}
	}
	return nil
}

func validateRegexPattern(field string, idx int, pat string, allowEmpty bool) error {
	if strings.TrimSpace(pat) == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("gitguard: %s[%d] is empty", field, idx)
	}
	if _, err := regexp.Compile(pat); err != nil {
		return fmt.Errorf("gitguard: invalid %s[%d] %q: %w", field, idx, pat, err)
	}
	return nil
}
