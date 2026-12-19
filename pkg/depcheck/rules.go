// SPDX-License-Identifier: Apache-2.0

package depcheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// CheckGoMod audits go.mod for local path replace directives, Go version
// hygiene, and toolchain consistency.
func CheckGoMod(goModPath string, src []byte, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleDepHygiene) {
		return nil
	}

	var findings []report.Finding
	lines := strings.Split(string(src), "\n")
	inReplaceBlock := false
	foundGoVersion := false
	goVer := ""
	goVerLine := 1
	toolchainVer := ""
	toolchainLine := 0

	checkReplaceSpec := func(spec string, lineNum int) {
		parts := strings.SplitN(spec, "=>", 2)
		if len(parts) < 2 {
			return
		}
		lhsFields := strings.Fields(parts[0])
		rhsFields := strings.Fields(parts[1])
		if len(lhsFields) == 0 || len(rhsFields) == 0 {
			return
		}
		lhsMod := unquoteIfNeeded(lhsFields[0])
		rhsTarget := unquoteIfNeeded(rhsFields[0])

		if matchAnyPattern(lhsMod, opts.AllowLocalReplace) {
			return
		}

		isLocal := isLocalReplaceTarget(rhsTarget)
		if isLocal {
			findings = append(findings, makeFinding(
				"dep_local_replace",
				"go.mod",
				goModPath,
				lineNum,
				1,
				report.SeverityError,
				fmt.Sprintf("local filesystem replace directive: %s => %s breaks reproducible builds", lhsMod, rhsTarget),
				"Remove local path replace directive and pin an explicit pushed commit SHA or tagged release",
			))
		} else if opts.ForbidAllReplaces {
			findings = append(findings, makeFinding(
				"dep_replace_directive",
				"go.mod",
				goModPath,
				lineNum,
				1,
				report.SeverityWarning,
				fmt.Sprintf("go.mod replace directive: %s => %s", lhsMod, rhsTarget),
				"Avoid go.mod replace directives in published modules",
			))
		}
	}

	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(stripGoModComment(raw))
		if trimmed == "" {
			continue
		}

		if inReplaceBlock {
			if strings.HasPrefix(trimmed, ")") {
				inReplaceBlock = false
				continue
			}
			checkReplaceSpec(trimmed, lineNum)
			continue
		}

		if strings.HasPrefix(trimmed, "go ") || strings.HasPrefix(trimmed, "go\t") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				foundGoVersion = true
				goVer = fields[1]
				goVerLine = lineNum
			}
			continue
		}

		if strings.HasPrefix(trimmed, "toolchain ") || strings.HasPrefix(trimmed, "toolchain\t") {
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				toolchainVer = fields[1]
				toolchainLine = lineNum
			}
			continue
		}

		if strings.HasPrefix(trimmed, "replace") && isKeywordBoundary(trimmed, "replace") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "replace"))
			if strings.HasPrefix(rest, "(") {
				inReplaceBlock = true
				inner := strings.TrimSpace(strings.TrimPrefix(rest, "("))
				if strings.Contains(inner, ")") {
					inReplaceBlock = false
					inner = strings.TrimSpace(strings.SplitN(inner, ")", 2)[0])
				}
				if inner != "" {
					checkReplaceSpec(inner, lineNum)
				}
				continue
			}
			checkReplaceSpec(rest, lineNum)
		}
	}

	minVer := opts.effectiveMinGoVersion()
	if !foundGoVersion {
		findings = append(findings, makeFinding(
			"dep_go_version",
			"go.mod",
			goModPath,
			1,
			1,
			report.SeverityWarning,
			"go.mod is missing an explicit `go <version>` directive",
			fmt.Sprintf("Declare `go %s` (or newer) in go.mod for deterministic builds", minVer),
		))
	} else if compareGoVersion(goVer, minVer) < 0 {
		findings = append(findings, makeFinding(
			"dep_go_version",
			"go.mod",
			goModPath,
			goVerLine,
			1,
			report.SeverityWarning,
			fmt.Sprintf("go.mod declares outdated Go version %q (minimum policy: %s)", goVer, minVer),
			fmt.Sprintf("Upgrade go.mod to at least `go %s`", minVer),
		))
	}

	if toolchainVer != "" && toolchainVer != "default" && toolchainVer != "local" {
		tc := strings.TrimPrefix(toolchainVer, "go")
		if foundGoVersion && compareGoVersion(tc, goVer) < 0 {
			findings = append(findings, makeFinding(
				"dep_toolchain_mismatch",
				"go.mod",
				goModPath,
				toolchainLine,
				1,
				report.SeverityError,
				fmt.Sprintf("toolchain %q is older than declared `go %s` directive", toolchainVer, goVer),
				fmt.Sprintf("Update toolchain to >= go%s or remove stale toolchain directive", goVer),
			))
		}
	}

	return findings
}

// CheckGoSum audits go.sum integrity against require entries in go.mod.
func CheckGoSum(goSumPath string, goModSrc, goSumSrc []byte, sumExists bool, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleDepHygiene) || opts.SkipGoSumCheck {
		return nil
	}

	reqs := parseGoModRequires(goModSrc)
	var findings []report.Finding

	if len(reqs) > 0 && !sumExists {
		findings = append(findings, makeFinding(
			"dep_gosum_missing",
			"go.sum",
			goSumPath,
			1,
			1,
			report.SeverityError,
			fmt.Sprintf("go.mod declares %d external require(s) but go.sum is missing", len(reqs)),
			"Run `go mod tidy` to generate cryptographic go.sum checksums",
		))
		return findings
	}
	if !sumExists {
		return nil
	}

	// Parse go.sum entries and verify every hash uses h1: cryptographic prefix.
	sumEntries := make(map[string]bool)
	lines := strings.Split(string(goSumSrc), "\n")
	for idx, raw := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 3 {
			findings = append(findings, makeFinding(
				"dep_gosum_malformed",
				"go.sum",
				goSumPath,
				lineNum,
				1,
				report.SeverityError,
				fmt.Sprintf("malformed go.sum entry (expected 3 fields, got %d)", len(fields)),
				"Run `go mod tidy` to repair go.sum",
			))
			continue
		}
		mod, ver, hash := fields[0], fields[1], fields[2]
		if !strings.HasPrefix(hash, "h1:") || len(hash) < 10 {
			findings = append(findings, makeFinding(
				"dep_gosum_invalid_hash",
				"go.sum",
				goSumPath,
				lineNum,
				1,
				report.SeverityError,
				fmt.Sprintf("invalid go.sum checksum %q for %s %s (expected h1: SHA-256 hash)", hash, mod, ver),
				"Regenerate go.sum via `go mod tidy` and verify against sum.golang.org",
			))
			continue
		}
		baseVer := strings.TrimSuffix(ver, "/go.mod")
		sumEntries[mod+"@"+baseVer] = true
	}

	for _, req := range reqs {
		key := req.mod + "@" + req.ver
		if !sumEntries[key] {
			findings = append(findings, makeFinding(
				"dep_gosum_missing_entry",
				"go.sum",
				goSumPath,
				1,
				1,
				report.SeverityError,
				fmt.Sprintf("required module %s %s has no checksum entry in go.sum", req.mod, req.ver),
				"Run `go mod tidy` to record missing module checksums in go.sum",
			))
		}
	}

	return findings
}

func checkASTFiles(fset *token.FileSet, relDir string, files []*ast.File, opts Options) []report.Finding {
	var findings []report.Finding

	allowCGO := matchAnyPattern(relDir, opts.AllowCGO)
	allowUnsafe := matchAnyPattern(relDir, opts.AllowUnsafe)
	allowLinkname := matchAnyPattern(relDir, opts.AllowLinkname)
	allowExp := matchAnyPattern(relDir, opts.AllowExp)

	for _, f := range files {
		randAlias := ""

		// 1. Inspect imports: CGO, unsafe, io/ioutil, golang.org/x/exp/...
		for _, spec := range f.Imports {
			if spec.Path == nil {
				continue
			}
			impPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			pos := fset.Position(spec.Path.Pos())

			if impPath == "math/rand" {
				if spec.Name != nil {
					if spec.Name.Name != "_" && spec.Name.Name != "." {
						randAlias = spec.Name.Name
					}
				} else {
					randAlias = "rand"
				}
			}

			switch {
			case impPath == "C":
				if !allowCGO {
					findings = append(findings, makeFinding(
						"dep_cgo_import",
						relDir,
						pos.Filename,
						pos.Line,
						pos.Column,
						report.SeverityError,
						fmt.Sprintf("CGO `import \"C\"` in non-allowlisted package %q breaks pure-Go CGO_ENABLED=0 builds", relDir),
						"Remove CGO dependency or explicitly allowlist this package in depcheck AllowCGO",
					))
				}

			case impPath == "unsafe":
				if !allowUnsafe {
					findings = append(findings, makeFinding(
						"dep_unsafe_import",
						relDir,
						pos.Filename,
						pos.Line,
						pos.Column,
						report.SeverityWarning,
						fmt.Sprintf("`import \"unsafe\"` outside explicitly allowlisted packages (%q)", relDir),
						"Isolate unsafe memory operations into a dedicated audited package and allowlist it",
					))
				}

			case impPath == "io/ioutil":
				findings = append(findings, makeFinding(
					"dep_deprecated_pkg",
					relDir,
					pos.Filename,
					pos.Line,
					pos.Column,
					report.SeverityWarning,
					"deprecated stdlib package `io/ioutil` (deprecated since Go 1.16)",
					"Replace io/ioutil calls with equivalent functions in `os` and `io`",
				))

			case impPath == "golang.org/x/exp" || strings.HasPrefix(impPath, "golang.org/x/exp/"):
				if !allowExp {
					findings = append(findings, makeFinding(
						"dep_exp_drift",
						relDir,
						pos.Filename,
						pos.Line,
						pos.Column,
						report.SeverityWarning,
						fmt.Sprintf("experimental package %q imported in %q (unstable API drift risk)", impPath, relDir),
						"Migrate to Go stdlib equivalents (`slices`, `maps`, `cmp`, `log/slog`) or explicitly allowlist",
					))
				}
			}
		}

		// 2. Inspect compiler directives for //go:linkname.
		if !allowLinkname {
			for _, cg := range f.Comments {
				for _, c := range cg.List {
					if strings.HasPrefix(c.Text, "//go:linkname ") || c.Text == "//go:linkname" {
						pos := fset.Position(c.Pos())
						findings = append(findings, makeFinding(
							"dep_go_linkname",
							relDir,
							pos.Filename,
							pos.Line,
							pos.Column,
							report.SeverityError,
							fmt.Sprintf("`//go:linkname` directive in non-allowlisted package %q bypasses Go package encapsulation", relDir),
							"Remove //go:linkname or isolate and allowlist it via AllowLinkname",
						))
					}
				}
			}
		}

		// 3. Inspect calls to deprecated math/rand.Seed(...).
		if randAlias != "" {
			ast.Inspect(f, func(n ast.Node) bool {
				ce, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := ce.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel == nil || sel.Sel.Name != "Seed" {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || id.Name != randAlias {
					return true
				}
				pos := fset.Position(ce.Pos())
				findings = append(findings, makeFinding(
					"dep_deprecated_call",
					relDir,
					pos.Filename,
					pos.Line,
					pos.Column,
					report.SeverityWarning,
					"deprecated global `math/rand.Seed` call (no-op / deprecated since Go 1.20)",
					"Remove global rand.Seed (Go 1.20+ auto-seeds) or use `math/rand/v2` / local `rand.New(...)`",
				))
				return true
			})
		}
	}

	return findings
}

type modRequire struct {
	mod string
	ver string
}

func parseGoModRequires(src []byte) []modRequire {
	var reqs []modRequire
	inBlock := false
	for _, raw := range strings.Split(string(src), "\n") {
		trimmed := strings.TrimSpace(stripGoModComment(raw))
		if trimmed == "" {
			continue
		}
		if inBlock {
			if strings.HasPrefix(trimmed, ")") {
				inBlock = false
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 {
				reqs = append(reqs, modRequire{mod: unquoteIfNeeded(fields[0]), ver: fields[1]})
			}
			continue
		}
		if strings.HasPrefix(trimmed, "require") && isKeywordBoundary(trimmed, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "require"))
			if strings.HasPrefix(rest, "(") {
				inBlock = true
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				reqs = append(reqs, modRequire{mod: unquoteIfNeeded(fields[0]), ver: fields[1]})
			}
		}
	}
	return reqs
}

func isLocalReplaceTarget(target string) bool {
	if target == "" {
		return false
	}
	if strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") || strings.HasPrefix(target, "/") || target == "." || target == ".." {
		return true
	}
	// Windows drive path (e.g. C:\foo or C:/foo).
	if len(target) >= 3 && target[1] == ':' && (target[2] == '\\' || target[2] == '/') {
		return true
	}
	// Clean relative path without a domain dot in first segment (e.g., "localmod/sub").
	first := strings.SplitN(path.Clean(strings.ReplaceAll(target, "\\", "/")), "/", 2)[0]
	return !strings.Contains(first, ".")
}

func stripGoModComment(line string) string {
	if i := strings.Index(line, "//"); i >= 0 {
		return line[:i]
	}
	return line
}

func isKeywordBoundary(line, kw string) bool {
	if len(line) == len(kw) {
		return true
	}
	c := line[len(kw)]
	return c == ' ' || c == '\t' || c == '('
}

func unquoteIfNeeded(s string) string {
	if unq, err := strconv.Unquote(s); err == nil {
		return unq
	}
	return s
}

func compareGoVersion(a, b string) int {
	pa := parseVersionParts(a)
	pb := parseVersionParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseVersionParts(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "go")
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		// Strip any suffix like rc1/beta1.
		numStr := parts[i]
		for j := 0; j < len(numStr); j++ {
			if numStr[j] < '0' || numStr[j] > '9' {
				numStr = numStr[:j]
				break
			}
		}
		if n, err := strconv.Atoi(numStr); err == nil {
			out[i] = n
		}
	}
	return out
}
