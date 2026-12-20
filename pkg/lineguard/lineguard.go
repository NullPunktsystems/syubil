// SPDX-License-Identifier: Apache-2.0

// Package lineguard implements SYUBIL029, a configurable pure-Go file line-count
// enforcer with extension filtering, path exclusions, and per-file overrides.
package lineguard

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleMaxFileLines flags source files that exceed their configured line-count budget.
	RuleMaxFileLines = "SYUBIL029"

	// DefaultMaxLines is the default maximum allowed lines per file.
	DefaultMaxLines = 1000
)

// AllRuleIDs returns all rule IDs implemented by pkg/lineguard in canonical order.
func AllRuleIDs() []string {
	return []string{RuleMaxFileLines}
}

// Override configures a custom line-count limit for a specific relative file path
// or glob pattern. A MaxLines value of 0 exempts matching files from the limit.
type Override struct {
	Pattern  string `json:"pattern" toml:"pattern"`
	MaxLines int    `json:"max_lines" toml:"max_lines"`
}

// Config configures SYUBIL032 file-line-count enforcement.
type Config struct {
	// MaxLines is the default maximum allowed lines per file (defaults to 1000 if <= 0).
	MaxLines int `json:"max_lines" toml:"max_lines"`
	// Extensions restricts scanning to files with matching extensions (e.g. ".go", ".ts").
	// Leading dots are optional. When empty, all non-excluded files are checked.
	Extensions []string `json:"extensions,omitempty" toml:"extensions"`
	// ExcludePaths lists relative glob patterns to skip (e.g. "vendor/**", "**/*.pb.go").
	ExcludePaths []string `json:"exclude_paths,omitempty" toml:"exclude_paths"`
	// SkipGenerated skips files whose header contains a standard generated-file marker.
	SkipGenerated bool `json:"skip_generated,omitempty" toml:"skip_generated"`
	// Overrides defines per-file or glob line-limit overrides.
	Overrides []Override `json:"overrides,omitempty" toml:"override"`
}

// Options configures SYUBIL032 execution.
type Options struct {
	// Enabled maps rule ID -> enabled. If nil, all rules are enabled.
	Enabled map[string]bool
	// Disabled explicitly turns off specific rule IDs (takes precedence over Enabled).
	Disabled map[string]bool
	// Config holds the line-count enforcement settings.
	Config Config
}

// DefaultConfig returns sensible defaults for Go repositories.
func DefaultConfig() Config {
	return Config{
		MaxLines:   DefaultMaxLines,
		Extensions: []string{".go"},
		ExcludePaths: []string{
			".git/**",
			"vendor/**",
			"node_modules/**",
			"**/*.pb.go",
			"**/*_generated.go",
		},
		SkipGenerated: true,
	}
}

// DefaultOptions returns Options initialized with DefaultConfig.
func DefaultOptions() Options {
	return Options{
		Config: DefaultConfig(),
	}
}

// RuleEnabled reports whether ruleID is active under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		return o.Enabled[ruleID]
	}
	return true
}

// CountLines returns the number of lines in data.
// Empty input has 0 lines. A trailing newline does not add an extra blank line.
func CountLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// CheckFile evaluates a single file's contents against cfg and returns a finding
// if the file exceeds its effective line limit.
func CheckFile(relPath string, data []byte, cfg Config) *report.Finding {
	normPath := normalizeRelPath(relPath)
	if normPath == "" {
		return nil
	}
	if matchesAnyPattern(normPath, cfg.ExcludePaths) {
		return nil
	}
	if !matchesExtensions(normPath, cfg.Extensions) {
		return nil
	}
	if cfg.SkipGenerated && isGeneratedHeader(data) {
		return nil
	}

	limit := effectiveLimit(normPath, cfg)
	if limit <= 0 {
		return nil
	}

	lines := CountLines(data)
	if lines <= limit {
		return nil
	}

	return &report.Finding{
		RuleID:     RuleMaxFileLines,
		Kind:       "max_file_lines",
		Status:     report.StatusFailed,
		Severity:   report.SeverityError,
		File:       normPath,
		Line:       limit + 1,
		EndLine:    lines,
		Message:    fmt.Sprintf("file %s has %d lines, exceeding limit of %d lines", normPath, lines, limit),
		Suggestion: fmt.Sprintf("Split %s into smaller focused files (<= %d lines each) or add a per-file override in [lineguard]", normPath, limit),
	}
}

// AnalyzeDir walks root and checks all matching files against opts.
func AnalyzeDir(root string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleMaxFileLines) {
		return nil, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("lineguard: resolve root %q: %w", root, err)
	}

	var files []string
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == absRoot {
			return nil
		}
		rel, err := filepath.Rel(absRoot, p)
		if err != nil {
			return err
		}
		normRel := filepath.ToSlash(rel)
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			if matchesAnyPattern(normRel, opts.Config.ExcludePaths) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if matchesAnyPattern(normRel, opts.Config.ExcludePaths) {
			return nil
		}
		if !matchesExtensions(normRel, opts.Config.Extensions) {
			return nil
		}
		files = append(files, normRel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("lineguard: walk %q: %w", root, err)
	}

	sort.Strings(files)
	return AnalyzeFiles(absRoot, files, opts)
}

// AnalyzeFiles checks a specific set of file paths (relative to root, or absolute)
// against opts and returns deterministically sorted findings.
func AnalyzeFiles(root string, files []string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleMaxFileLines) {
		return nil, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("lineguard: resolve root %q: %w", root, err)
	}

	var findings []report.Finding
	checkOne := func(f string) (*report.Finding, error) {
		fullPath := f
		relPath := f
		if filepath.IsAbs(f) {
			if r, err := filepath.Rel(absRoot, f); err == nil {
				relPath = r
			}
		} else {
			fullPath = filepath.Join(absRoot, f)
		}
		normRel := normalizeRelPath(relPath)
		if matchesAnyPattern(normRel, opts.Config.ExcludePaths) {
			return nil, nil
		}
		if !matchesExtensions(normRel, opts.Config.Extensions) {
			return nil, nil
		}
		data, err := os.ReadFile(fullPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, nil
			}
			return nil, fmt.Errorf("lineguard: read %q: %w", fullPath, err)
		}
		return CheckFile(normRel, data, opts.Config), nil
	}

	if len(files) < 16 {
		for _, f := range files {
			finding, err := checkOne(f)
			if err != nil {
				return nil, err
			}
			if finding != nil {
				findings = append(findings, *finding)
			}
		}
	} else {
		workers := runtime.NumCPU()
		if workers > len(files) {
			workers = len(files)
		}
		if workers < 1 {
			workers = 1
		}
		perFile := make([]*report.Finding, len(files))
		errs := make([]error, len(files))
		jobs := make(chan int, len(files))
		for i := range files {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					perFile[idx], errs[idx] = checkOne(files[idx])
				}
			}()
		}
		wg.Wait()
		for i := range files {
			if errs[i] != nil {
				return nil, errs[i]
			}
			if perFile[i] != nil {
				findings = append(findings, *perFile[i])
			}
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	return findings, nil
}

// ParseTOML parses [lineguard], [lineguard.overrides], and [[lineguard.override]]
// sections from a syubil.toml document with zero external dependencies.
// Unrelated sections are ignored.
func ParseTOML(data []byte) (Config, error) {
	cfg := DefaultConfig()
	section := ""
	var curOverride *Override

	flushOverride := func() {
		if curOverride != nil {
			if curOverride.Pattern != "" {
				cfg.Overrides = append(cfg.Overrides, *curOverride)
			}
			curOverride = nil
		}
	}

	lines := strings.Split(string(data), "\n")
	for i := 0; i < len(lines); i++ {
		lineNum := i + 1
		line := strings.TrimSpace(stripTOMLComment(lines[i]))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			flushOverride()
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "lineguard.override" || section == "lineguard.overrides" {
				curOverride = &Override{MaxLines: -1}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushOverride()
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "lineguard" && section != "lineguard.overrides" && section != "lineguard.override" {
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])

		if strings.HasPrefix(val, "[") && !isBalancedBrackets(val) {
			var buf strings.Builder
			buf.WriteString(val)
			for i+1 < len(lines) && !isBalancedBrackets(buf.String()) {
				i++
				next := strings.TrimSpace(stripTOMLComment(lines[i]))
				if next != "" {
					buf.WriteByte(' ')
					buf.WriteString(next)
				}
			}
			val = buf.String()
			if !isBalancedBrackets(val) {
				return cfg, fmt.Errorf("lineguard toml line %d: unterminated array for key %q", lineNum, key)
			}
		}

		switch section {
		case "lineguard":
			switch key {
			case "max_lines":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return cfg, fmt.Errorf("lineguard toml line %d: invalid max_lines %q", lineNum, val)
				}
				cfg.MaxLines = n
			case "extensions":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("lineguard toml line %d: %w", lineNum, err)
				}
				cfg.Extensions = arr
			case "exclude_paths":
				arr, err := parseTOMLStringArray(val)
				if err != nil {
					return cfg, fmt.Errorf("lineguard toml line %d: %w", lineNum, err)
				}
				cfg.ExcludePaths = arr
			case "skip_generated":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return cfg, fmt.Errorf("lineguard toml line %d: invalid bool for skip_generated: %w", lineNum, err)
				}
				cfg.SkipGenerated = b
			}
		case "lineguard.override":
			if curOverride == nil {
				continue
			}
			switch key {
			case "pattern", "path", "file":
				s, err := parseTOMLString(val)
				if err != nil {
					return cfg, fmt.Errorf("lineguard toml line %d: %w", lineNum, err)
				}
				curOverride.Pattern = s
			case "max_lines":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return cfg, fmt.Errorf("lineguard toml line %d: invalid max_lines %q", lineNum, val)
				}
				curOverride.MaxLines = n
			}
		case "lineguard.overrides":
			if curOverride != nil {
				switch key {
				case "pattern", "path", "file":
					s, err := parseTOMLString(val)
					if err != nil {
						return cfg, fmt.Errorf("lineguard toml line %d: %w", lineNum, err)
					}
					curOverride.Pattern = s
				case "max_lines":
					n, err := strconv.Atoi(val)
					if err != nil || n < 0 {
						return cfg, fmt.Errorf("lineguard toml line %d: invalid max_lines %q", lineNum, val)
					}
					curOverride.MaxLines = n
				}
				continue
			}
			// Key-value map style under [lineguard.overrides]: "path/to/file.go" = 1500
			pat := key
			if unq, err := parseTOMLString(key); err == nil {
				pat = unq
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return cfg, fmt.Errorf("lineguard toml line %d: invalid override limit %q for %q", lineNum, val, pat)
			}
			cfg.Overrides = append(cfg.Overrides, Override{Pattern: pat, MaxLines: n})
		}
	}
	flushOverride()
	return cfg, nil
}

func effectiveLimit(normPath string, cfg Config) int {
	limit := cfg.MaxLines
	if limit <= 0 {
		limit = DefaultMaxLines
	}

	// Exact match takes precedence over glob patterns; last matching entry wins.
	matchedExact := false
	for _, ov := range cfg.Overrides {
		pat := normalizeRelPath(ov.Pattern)
		if pat == "" {
			continue
		}
		if pat == normPath {
			limit = ov.MaxLines
			matchedExact = true
		}
	}
	if matchedExact {
		return limit
	}
	for _, ov := range cfg.Overrides {
		pat := normalizeRelPath(ov.Pattern)
		if pat == "" {
			continue
		}
		if matchPattern(pat, normPath) {
			limit = ov.MaxLines
		}
	}
	return limit
}

func normalizeRelPath(p string) string {
	p = filepath.ToSlash(strings.TrimSpace(p))
	p = strings.TrimPrefix(p, "./")
	return p
}

func matchesExtensions(normPath string, exts []string) bool {
	if len(exts) == 0 {
		return true
	}
	fileExt := strings.ToLower(path.Ext(normPath))
	for _, raw := range exts {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if fileExt == e {
			return true
		}
	}
	return false
}

var (
	codeGenMarker   = []byte("Code generated")
	doNotEditMarker = []byte("DO NOT EDIT")
)

func isGeneratedHeader(data []byte) bool {
	limit := len(data)
	if limit > 1024 {
		limit = 1024
	}
	head := data[:limit]
	if !bytes.Contains(head, doNotEditMarker) || !bytes.Contains(head, codeGenMarker) {
		return false
	}
	rem := head
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line = rem
			rem = nil
		} else {
			line = rem[:nl]
			rem = rem[nl+1:]
		}
		if bytes.Contains(line, codeGenMarker) && bytes.Contains(line, doNotEditMarker) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(target string, patterns []string) bool {
	for _, pat := range patterns {
		if matchPattern(pat, target) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, target string) bool {
	pattern = normalizeRelPath(pattern)
	if pattern == "" {
		return false
	}
	if pattern == target || pattern == "**" {
		return true
	}
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return target == prefix || strings.HasPrefix(target, prefix+"/")
	}
	if strings.Contains(pattern, "**") {
		return matchDoubleStar(strings.Split(pattern, "/"), strings.Split(target, "/"))
	}
	ok, err := path.Match(pattern, target)
	if err == nil && ok {
		return true
	}
	// If pattern has no slash, also allow matching against basename.
	if !strings.Contains(pattern, "/") {
		ok, err := path.Match(pattern, path.Base(target))
		return err == nil && ok
	}
	return false
}

func matchDoubleStar(patSegs, tgtSegs []string) bool {
	if len(patSegs) == 0 {
		return len(tgtSegs) == 0
	}
	if patSegs[0] == "**" {
		if matchDoubleStar(patSegs[1:], tgtSegs) {
			return true
		}
		if len(tgtSegs) > 0 {
			return matchDoubleStar(patSegs, tgtSegs[1:])
		}
		return false
	}
	if len(tgtSegs) == 0 {
		return false
	}
	ok, err := path.Match(patSegs[0], tgtSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchDoubleStar(patSegs[1:], tgtSegs[1:])
}

func stripTOMLComment(s string) string {
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			continue
		}
		if c == '#' && !inQuotes {
			return s[:i]
		}
	}
	return s
}

func isBalancedBrackets(s string) bool {
	depth := 0
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			continue
		}
		if !inQuotes {
			if c == '[' {
				depth++
			} else if c == ']' {
				depth--
			}
		}
	}
	return depth == 0
}

func parseTOMLString(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], nil
	}
	return strconv.Unquote(s)
}

func parseTOMLStringArray(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected array [...], got %q", s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	var cur strings.Builder
	inQuotes := false
	quoteChar := byte(0)
	escaped := false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuotes && quoteChar == '"' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if !inQuotes && (c == '"' || c == '\'') {
			inQuotes = true
			quoteChar = c
			cur.WriteByte(c)
			continue
		}
		if inQuotes && c == quoteChar {
			inQuotes = false
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuotes {
			elem := strings.TrimSpace(cur.String())
			if elem != "" {
				v, err := parseTOMLString(elem)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if elem := strings.TrimSpace(cur.String()); elem != "" {
		v, err := parseTOMLString(elem)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
