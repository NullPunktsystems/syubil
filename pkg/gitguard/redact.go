// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

package gitguard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	pemKeyPattern = `(?s)-----` + `BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----` + `END [A-Z0-9 ]*PRIVATE KEY-----`
	rePEMKey      = regexp.MustCompile(pemKeyPattern)
	reBearer      = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*`)
	reEmail       = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reLinuxHome   = regexp.MustCompile(`/home/[A-Za-z0-9._-]+/`)
	reDarwinHome  = regexp.MustCompile(`/Users/[A-Za-z0-9._-]+/`)
)

// Redact strips sensitive artifacts from text:
//   - PEM private key blocks
//   - HTTP Bearer tokens
//   - Email addresses
//   - User home directory paths (/home/<user>/ and /Users/<user>/)
//   - Any caller-provided custom regular expression patterns
func Redact(text string, customPatterns []string) (string, error) {
	out := rePEMKey.ReplaceAllString(text, "[REDACTED:PEM_KEY]")
	out = reBearer.ReplaceAllString(out, "${1}[REDACTED:BEARER_TOKEN]")
	out = reEmail.ReplaceAllString(out, "[REDACTED:EMAIL]")
	out = reLinuxHome.ReplaceAllString(out, "/home/[REDACTED]/")
	out = reDarwinHome.ReplaceAllString(out, "/Users/[REDACTED]/")

	for i, pat := range customPatterns {
		if strings.TrimSpace(pat) == "" {
			continue
		}
		var err error
		out, err = applyCustomRedact(out, i, pat)
		if err != nil {
			return "", err
		}
	}
	return out, nil
}

func applyCustomRedact(text string, idx int, pat string) (string, error) {
	re, err := regexp.Compile(pat)
	if err != nil {
		return "", fmt.Errorf("gitguard: invalid custom redact pattern[%d] %q: %w", idx, pat, err)
	}
	return re.ReplaceAllString(text, "[REDACTED:CUSTOM]"), nil
}

// LogArchiver writes redacted verification run logs into a configured archive directory.
type LogArchiver struct {
	ArchiveDir     string
	CustomPatterns []string
}

// Write redacts content and writes it to <ArchiveDir>/<filename>.
// Filename must be a single path segment without directory separators or "..".
func (a LogArchiver) Write(filename, content string) (string, error) {
	return WriteRedactedLog(a.ArchiveDir, filename, content, a.CustomPatterns)
}

// WriteRedactedLog redacts content and writes it safely to archiveDir/filename.
func WriteRedactedLog(archiveDir, filename, content string, customPatterns []string) (string, error) {
	if strings.TrimSpace(archiveDir) == "" {
		return "", fmt.Errorf("gitguard: archive dir is empty")
	}
	name := strings.TrimSpace(filename)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("gitguard: invalid log filename %q", filename)
	}

	redacted, err := Redact(content, customPatterns)
	if err != nil {
		return "", err
	}

	cleanDir := filepath.Clean(archiveDir)
	if err := os.MkdirAll(cleanDir, 0o755); err != nil {
		return "", fmt.Errorf("gitguard: create log archive dir %s: %w", cleanDir, err)
	}

	dest := filepath.Join(cleanDir, name)
	if err := os.WriteFile(dest, []byte(redacted), 0o600); err != nil {
		return "", fmt.Errorf("gitguard: write redacted log %s: %w", dest, err)
	}
	return dest, nil
}
