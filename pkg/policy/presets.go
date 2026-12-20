// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BuiltinPresetNames returns the sorted list of supported built-in presets.
func BuiltinPresetNames() []string {
	names := make([]string, 0, len(builtinPresets))
	for k := range builtinPresets {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// BuiltinPreset returns a fresh copy of the named built-in preset policy.
func BuiltinPreset(name string) (*Policy, bool) {
	fn, ok := builtinPresets[name]
	if !ok {
		return nil, false
	}
	p := fn()
	p.resolvedChain = []string{name}
	p.recordLocalOrigins(name)
	return p, true
}

var builtinPresets = map[string]func() *Policy{
	"preset:go-strict":        presetGoStrict,
	"preset:zero-cgo":         presetZeroCGO,
	"preset:security-hardened": presetSecurityHardened,
	"preset:facade-boundary":  presetFacadeBoundary,
}

func presetGoStrict() *Policy {
	return &Policy{
		Version: SupportedVersionV2,
		ForbidCalls: []ForbidCallRule{
			{
				ID:          "go-strict:no-os-exit-in-pkg",
				ScopeGlobs:  []string{"pkg/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pkg:         "os",
				Func:        "Exit",
				Message:     "Library packages under pkg/ must return errors instead of calling os.Exit.",
				AutofixHint: "Return an error to cmd/ and exit at the process boundary.",
				Rationale:   "os.Exit skips deferred cleanup and makes library code untestable.",
				Severity:    "error",
			},
			{
				ID:          "go-strict:no-panic-in-lib",
				ScopeGlobs:  []string{"pkg/**", "internal/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Func:        "panic",
				Message:     "Library packages must return errors instead of panicking.",
				AutofixHint: "Replace panic(...) with an explicit error return.",
				Rationale:   "Unhandled panics crash callers and bypass error handling.",
				Severity:    "error",
			},
			{
				ID:          "go-strict:no-fmt-print-in-pkg",
				ScopeGlobs:  []string{"pkg/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pkg:         "fmt",
				Func:        "Print*",
				Message:     "Library packages under pkg/ must not write directly to stdout via fmt.Print*.",
				AutofixHint: "Accept an io.Writer or structured logger (log/slog) instead.",
				Rationale:   "Direct stdout writes corrupt CLI JSON/SARIF output and hinder testing.",
				Severity:    "warning",
			},
		},
		NamingRules: []NamingRule{
			{
				ID:          "go-strict:no-init-funcs",
				ScopeGlobs:  []string{"pkg/**", "internal/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Target:      "func",
				ForbidNames: []string{"init"},
				Message:     "Avoid package init() side effects in library packages.",
				AutofixHint: "Move initialization into an explicit constructor or sync.Once.",
				Rationale:   "init() introduces hidden import-order coupling and untestable global state.",
				Severity:    "warning",
			},
		},
	}
}

func presetZeroCGO() *Policy {
	return &Policy{
		Version: SupportedVersionV2,
		ImportRules: []ImportRule{
			{
				ID:          "zero-cgo:no-import-c",
				ScopeGlobs:  []string{"**/*.go"},
				Forbid:      []string{"C"},
				Message:     `import "C" (cgo) is forbidden in pure-Go builds.`,
				AutofixHint: "Replace cgo binding with a pure-Go implementation or isolate behind an opted-in except_globs scope.",
				Rationale:   "cgo breaks CGO_ENABLED=0 static builds and cross-compilation.",
				Severity:    "error",
			},
			{
				ID:          "zero-cgo:no-unsafe",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"unsafe"},
				Message:     `import "unsafe" is forbidden outside opted-in scopes.`,
				AutofixHint: "Use safe Go slices/encoding packages or explicitly exempt audited files.",
				Rationale:   "unsafe bypasses Go memory safety and pointer aliasing guarantees.",
				Severity:    "error",
			},
		},
	}
}

func presetSecurityHardened() *Policy {
	return &Policy{
		Version: SupportedVersionV2,
		ImportRules: []ImportRule{
			{
				ID:          "security:no-math-rand",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"math/rand", "math/rand/v2"},
				Message:     "Use crypto/rand instead of math/rand in security-sensitive code.",
				AutofixHint: "Replace math/rand with crypto/rand for tokens, nonces, and IDs.",
				Rationale:   "math/rand is predictable and unsuitable for security-relevant randomness.",
				Severity:    "error",
			},
			{
				ID:          "security:no-weak-hash",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"crypto/md5", "crypto/sha1"},
				Message:     "Weak hash algorithms (MD5, SHA-1) are forbidden.",
				AutofixHint: "Use crypto/sha256 or crypto/sha512.",
				Rationale:   "MD5 and SHA-1 are vulnerable to practical collision attacks.",
				Severity:    "error",
			},
		},
		ForbidCalls: []ForbidCallRule{
			{
				ID:          "security:no-exec-command",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pkg:         "os/exec",
				Func:        "Command*",
				Message:     "Direct os/exec.Command calls must go through a vetted command wrapper.",
				AutofixHint: "Route subprocess execution through an allowlisted internal wrapper package.",
				Rationale:   "Unchecked subprocess execution risks command injection.",
				Severity:    "error",
			},
		},
		ForbidPatterns: []ForbidPatternRule{
			{
				ID:          "security:no-http-default-client",
				FileGlobs:   []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Regex:       `\bhttp\.DefaultClient\b`,
				Message:     "http.DefaultClient has no timeout and is forbidden.",
				AutofixHint: "Construct an explicit &http.Client{Timeout: ...}.",
				Rationale:   "Unbounded HTTP requests cause goroutine and connection leaks.",
				Severity:    "error",
			},
		},
	}
}

func presetFacadeBoundary() *Policy {
	return &Policy{
		Version: SupportedVersionV2,
		ImportRules: []ImportRule{
			{
				ID:          "facade:ui-imports-facade-only",
				ScopeGlobs:  []string{"pkg/ui/**", "cmd/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"**/internal/storage/**", "**/internal/db/**"},
				Message:     "UI and CLI layers must access persistence only through facade packages.",
				AutofixHint: "Import the service/facade package instead of internal storage packages.",
				Rationale:   "Prevents UI layers from coupling directly to storage schemas.",
				Severity:    "error",
			},
		},
	}
}

func (p *Policy) recordLocalOrigins(label string) {
	if p.ruleOrigins == nil {
		p.ruleOrigins = make(map[string][]string)
	}
	add := func(id string) {
		p.ruleOrigins[id] = []string{label}
	}
	for _, r := range p.ImportRules {
		add(r.ID)
	}
	for _, r := range p.ForbidCalls {
		add(r.ID)
	}
	for _, r := range p.ForbidTypes {
		add(r.ID)
	}
	for _, r := range p.ForbidPatterns {
		add(r.ID)
	}
	for _, r := range p.RequirePatterns {
		add(r.ID)
	}
	for _, r := range p.RequiredFiles {
		add(r.ID)
	}
	for _, r := range p.NamingRules {
		add(r.ID)
	}
	for _, r := range p.DocRules {
		add(r.ID)
	}
	for _, r := range p.ComplexityLimits {
		add(r.ID)
	}
	for _, r := range p.StructTagRules {
		add(r.ID)
	}
	for _, r := range p.ForbidDirectives {
		add(r.ID)
	}
	for _, r := range p.FileRules {
		add(r.ID)
	}
	if p.LayerDAG != nil {
		add("layer_dag")
	}
	recordV3Origins(p, add)
}

func resolveExtends(child *Policy, baseDir, sourceLabel string, visited map[string]bool, depth int) (*Policy, error) {
	if depth > MaxExtendsDepth {
		return nil, fmt.Errorf("policy: extends depth exceeds limit (%d) at %q", MaxExtendsDepth, sourceLabel)
	}
	if visited == nil {
		visited = make(map[string]bool)
	}
	if visited[sourceLabel] {
		return nil, fmt.Errorf("policy: extends cycle detected involving %q", sourceLabel)
	}
	nextVisited := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[sourceLabel] = true

	merged := &Policy{
		Version:     child.Version,
		ruleOrigins: make(map[string][]string),
	}

	for _, ref := range child.Extends {
		ref = strings.TrimSpace(ref)
		var parent *Policy
		if strings.HasPrefix(ref, "preset:") {
			p, ok := BuiltinPreset(ref)
			if !ok {
				return nil, fmt.Errorf("policy: unknown preset %q (available: %s)", ref, strings.Join(BuiltinPresetNames(), ", "))
			}
			parent = p
		} else {
			if baseDir == "" {
				return nil, fmt.Errorf("policy: cannot resolve relative extends %q without a file base directory", ref)
			}
			targetPath := ref
			if !filepath.IsAbs(targetPath) {
				targetPath = filepath.Join(baseDir, filepath.FromSlash(ref))
			}
			absTarget, err := filepath.Abs(targetPath)
			if err != nil {
				return nil, fmt.Errorf("policy: resolve extends %q: %w", ref, err)
			}
			if nextVisited[absTarget] {
				return nil, fmt.Errorf("policy: extends cycle detected involving %q", absTarget)
			}
			data, err := os.ReadFile(absTarget)
			if err != nil {
				return nil, fmt.Errorf("policy: read extends %q: %w", ref, err)
			}
			rawParent, err := decodeStrict(data)
			if err != nil {
				return nil, fmt.Errorf("policy: extends %q: %w", ref, err)
			}
			if err := validateRaw(rawParent); err != nil {
				return nil, fmt.Errorf("policy: extends %q: %w", ref, err)
			}
			if len(rawParent.Extends) > 0 {
				parent, err = resolveExtends(rawParent, filepath.Dir(absTarget), absTarget, nextVisited, depth+1)
				if err != nil {
					return nil, err
				}
			} else {
				rawParent.resolvedChain = []string{absTarget}
				rawParent.recordLocalOrigins(absTarget)
				parent = rawParent
			}
		}
		mergePolicyInto(merged, parent)
	}

	child.recordLocalOrigins(sourceLabel)
	mergePolicyInto(merged, child)
	merged.Extends = append([]string(nil), child.Extends...)
	merged.resolvedChain = appendUniqueChain(merged.resolvedChain, sourceLabel)

	if err := validateRaw(merged); err != nil {
		return nil, err
	}
	return merged, nil
}

func appendUniqueChain(chain []string, item string) []string {
	for _, existing := range chain {
		if existing == item {
			return chain
		}
	}
	return append(chain, item)
}

func mergeOrigin(dst map[string][]string, id string, src []string) {
	if len(src) == 0 {
		return
	}
	cur := dst[id]
	for _, s := range src {
		cur = appendUniqueChain(cur, s)
	}
	dst[id] = cur
}

func mergePolicyInto(dst, src *Policy) {
	for _, c := range src.resolvedChain {
		dst.resolvedChain = appendUniqueChain(dst.resolvedChain, c)
	}
	for id, origins := range src.ruleOrigins {
		mergeOrigin(dst.ruleOrigins, id, origins)
	}

	dst.ImportRules = mergeByID(dst.ImportRules, src.ImportRules, func(r ImportRule) string { return r.ID })
	dst.ForbidCalls = mergeByID(dst.ForbidCalls, src.ForbidCalls, func(r ForbidCallRule) string { return r.ID })
	dst.ForbidTypes = mergeByID(dst.ForbidTypes, src.ForbidTypes, func(r TypeRule) string { return r.ID })
	dst.ForbidPatterns = mergeByID(dst.ForbidPatterns, src.ForbidPatterns, func(r ForbidPatternRule) string { return r.ID })
	dst.RequirePatterns = mergeByID(dst.RequirePatterns, src.RequirePatterns, func(r RequirePatternRule) string { return r.ID })
	dst.RequiredFiles = mergeByID(dst.RequiredFiles, src.RequiredFiles, func(r RequiredFileRule) string { return r.ID })
	dst.NamingRules = mergeByID(dst.NamingRules, src.NamingRules, func(r NamingRule) string { return r.ID })
	dst.DocRules = mergeByID(dst.DocRules, src.DocRules, func(r DocRule) string { return r.ID })
	dst.ComplexityLimits = mergeByID(dst.ComplexityLimits, src.ComplexityLimits, func(r ComplexityRule) string { return r.ID })
	dst.StructTagRules = mergeByID(dst.StructTagRules, src.StructTagRules, func(r StructTagRule) string { return r.ID })
	dst.ForbidDirectives = mergeByID(dst.ForbidDirectives, src.ForbidDirectives, func(r DirectiveRule) string { return r.ID })
	dst.FileRules = mergeByID(dst.FileRules, src.FileRules, func(r FileRule) string { return r.ID })

	if src.LayerDAG != nil {
		cp := *src.LayerDAG
		cp.Layers = append([]string(nil), src.LayerDAG.Layers...)
		dst.LayerDAG = &cp
	}
	mergeV3PolicyInto(dst, src)
}

func mergeByID[T any](base, overlay []T, getID func(T) string) []T {
	if len(overlay) == 0 {
		return base
	}
	out := make([]T, len(base))
	copy(out, base)
	idxByID := make(map[string]int, len(out))
	for i, item := range out {
		idxByID[getID(item)] = i
	}
	for _, item := range overlay {
		id := getID(item)
		if idx, exists := idxByID[id]; exists {
			out[idx] = item
		} else {
			idxByID[id] = len(out)
			out = append(out, item)
		}
	}
	return out
}
