// SPDX-License-Identifier: Apache-2.0

package policy

func init() {
	builtinPresets["preset:nullpunkt"] = presetNullpunkt
	builtinPresets["preset:web-api"] = presetWebAPI
	builtinPresets["preset:systems-cgo"] = presetSystemsCGO
	builtinPresets["preset:zero-boilerplate"] = presetZeroBoilerplate
}

func presetNullpunkt() *Policy {
	return &Policy{
		Version: SupportedVersionV3,
		ImportRules: []ImportRule{
			{
				ID:          "nullpunkt:no-import-c",
				ScopeGlobs:  []string{"**/*.go"},
				Forbid:      []string{"C"},
				Message:     `Nullpunkt pure-Go packages must remain CGO_ENABLED=0 (no import "C").`,
				AutofixHint: "Use pure-Go stdlib implementations or isolate CGO in an opted-in package.",
				Rationale:   "Nullpunkt headless binaries ship as static CGO_ENABLED=0 artifacts.",
				Severity:    "error",
			},
		},
		ForbidCalls: []ForbidCallRule{
			{
				ID:          "nullpunkt:no-os-exit-in-pkg",
				ScopeGlobs:  []string{"pkg/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pkg:         "os",
				Func:        "Exit",
				Message:     "Library packages under pkg/ must return errors instead of calling os.Exit.",
				AutofixHint: "Propagate an error to cmd/.",
				Severity:    "error",
			},
			{
				ID:          "nullpunkt:no-panic-in-pkg",
				ScopeGlobs:  []string{"pkg/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Func:        "panic",
				Message:     "Return explicit errors instead of panicking in pkg/.",
				AutofixHint: "Return an error value.",
				Severity:    "error",
			},
		},
		ForbidPatterns: []ForbidPatternRule{
			{
				ID:        "nullpunkt:no-gomod-replace",
				FileGlobs: []string{"go.mod"},
				Regex:     `^\s*replace\s+`,
				Message:   "Local replace directives are forbidden in go.mod.",
				Severity:  "error",
			},
		},
		FileRules: []FileRule{
			{
				ID:          "nullpunkt:max-file-lines",
				FileGlobs:   []string{"**/*.go"},
				ExceptGlobs: []string{"vendor/**", "**/*_gen.go", "**/*.pb.go"},
				MaxLines:    1000,
				Message:     "Go files must remain <= 1000 lines for maintainability.",
				Severity:    "error",
			},
		},
		StructTagRules: []StructTagRule{
			{
				ID:              "nullpunkt:redact-secrets",
				ScopeGlobs:      []string{"**/*.go"},
				ExceptGlobs:     []string{"**/*_test.go"},
				FieldRegex:      `(?i)(password|secret|token|apikey|privatekey)`,
				RequireTagValue: map[string]string{"json": "-"},
				Message:         "Sensitive fields must carry json:\"-\".",
				Severity:        "error",
			},
		},
		ForbidASTPatterns: []ForbidASTPatternRule{
			{
				ID:          "nullpunkt:no-defer-in-loop",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "defer_in_loop",
				Message:     "Avoid defer inside loops; extract a helper function.",
				Severity:    "error",
			},
		},
	}
}

func presetWebAPI() *Policy {
	return &Policy{
		Version: SupportedVersionV3,
		ImportRules: []ImportRule{
			{
				ID:          "web-api:no-math-rand",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"math/rand", "math/rand/v2"},
				Message:     "Use crypto/rand for tokens, session IDs, and nonces in web APIs.",
				Severity:    "error",
			},
			{
				ID:          "web-api:no-weak-hash",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Forbid:      []string{"crypto/md5", "crypto/sha1"},
				Message:     "Weak hashes (MD5, SHA-1) are forbidden in web APIs.",
				Severity:    "error",
			},
		},
		ForbidPatterns: []ForbidPatternRule{
			{
				ID:          "web-api:no-http-default-client",
				FileGlobs:   []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Regex:       `\bhttp\.DefaultClient\b`,
				Message:     "Use an explicit &http.Client{Timeout: ...} instead of http.DefaultClient.",
				Severity:    "error",
			},
		},
		StructTagRules: []StructTagRule{
			{
				ID:              "web-api:redact-sensitive-fields",
				ScopeGlobs:      []string{"**/*.go"},
				ExceptGlobs:     []string{"**/*_test.go"},
				FieldRegex:      `(?i)(password|secret|token|apikey|authorization)`,
				RequireTagValue: map[string]string{"json": "-"},
				Message:         "Sensitive API fields must carry json:\"-\".",
				Severity:        "error",
			},
		},
		CustomTaint: []CustomTaintRule{
			{
				ID:          "web-api:http-to-exec-taint",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Sources:     []string{"r.URL.Query", "r.FormValue", "r.Header.Get", "io.ReadAll"},
				Sinks:       []string{"exec.Command", "exec.CommandContext", "db.Query", "db.Exec"},
				Sanitizers:  []string{"filepath.Clean", "url.QueryEscape", "strconv.Atoi"},
				Message:     "Untrusted HTTP input must be validated or sanitized before reaching exec/SQL sinks.",
				Severity:    "error",
			},
		},
		MustFollow: []MustFollowRule{
			{
				ID:          "web-api:close-http-resp-body",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				FirstPkg:    "http",
				FirstFunc:   "Get",
				ThenFunc:    "Close",
				Message:     "http.Get response body must be closed in the same function.",
				AutofixHint: "Add `defer resp.Body.Close()` after checking err.",
				Severity:    "error",
			},
		},
	}
}

func presetSystemsCGO() *Policy {
	return &Policy{
		Version: SupportedVersionV3,
		MustFollow: []MustFollowRule{
			{
				ID:          "systems-cgo:free-cstring",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				FirstPkg:    "C",
				FirstFunc:   "CString",
				ThenPkg:     "C",
				ThenFunc:    "free",
				Message:     "C.CString allocation must be paired with C.free in the same function.",
				AutofixHint: "Add `defer C.free(unsafe.Pointer(cs))` immediately after C.CString.",
				Severity:    "error",
			},
			{
				ID:          "systems-cgo:free-malloc",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				FirstPkg:    "C",
				FirstFunc:   "malloc",
				ThenPkg:     "C",
				ThenFunc:    "free",
				Message:     "C.malloc allocation must be paired with C.free.",
				AutofixHint: "Add `defer C.free(ptr)` after checking ptr != nil.",
				Severity:    "error",
			},
		},
		ForbidDirectives: []DirectiveRule{
			{
				ID:            "systems-cgo:justify-unsafe-directives",
				ScopeGlobs:    []string{"**/*.go"},
				Directives:    []string{"go:linkname", "go:noescape", "go:uintptrescapes"},
				RequireReason: true,
				Message:       "Low-level compiler directives require an inline safety justification comment.",
				Severity:      "error",
			},
		},
		ForbidASTPatterns: []ForbidASTPatternRule{
			{
				ID:          "systems-cgo:no-defer-in-loop",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "defer_in_loop",
				Message:     "defer inside loops delays C resource cleanup until function return.",
				Severity:    "error",
			},
		},
	}
}

func presetZeroBoilerplate() *Policy {
	return &Policy{
		Version: SupportedVersionV3,
		ForbidASTPatterns: []ForbidASTPatternRule{
			{
				ID:          "zero-boilerplate:no-init-func",
				ScopeGlobs:  []string{"pkg/**", "internal/**"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "init_func",
				Message:     "Avoid init() side effects so pure functions remain fast-evaluable.",
				Severity:    "warning",
			},
			{
				ID:          "zero-boilerplate:no-naked-return",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "naked_return",
				Message:     "Use explicit return values for clear static contracts.",
				Severity:    "warning",
			},
			{
				ID:          "zero-boilerplate:no-empty-branch",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "empty_branch",
				Message:     "Remove empty conditional branches.",
				Severity:    "warning",
			},
			{
				ID:          "zero-boilerplate:prefer-any",
				ScopeGlobs:  []string{"**/*.go"},
				ExceptGlobs: []string{"**/*_test.go"},
				Pattern:     "interface_any",
				Message:     "Prefer `any` over `interface{}`.",
				Severity:    "note",
			},
		},
		ComplexityLimits: []ComplexityRule{
			{
				ID:            "zero-boilerplate:keep-funcs-small",
				ScopeGlobs:    []string{"pkg/**"},
				ExceptGlobs:   []string{"**/*_test.go"},
				MaxFuncLines:  120,
				MaxCyclomatic: 20,
				MaxParams:     6,
				Message:       "Keep functions compact so inline //syubil:case and auto-test cover them effortlessly.",
				Severity:      "warning",
			},
		},
	}
}
