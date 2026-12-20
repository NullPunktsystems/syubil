// SPDX-License-Identifier: Apache-2.0

// Package pitfall implements SYUBIL039, a detector for subtle Go semantics
// and niche runtime pitfalls (zero-len copy, TrimLeft/Right cutset bugs,
// http.Error missing return, os.Exit with active defer, misplaced recover,
// errors.As non-pointer target, sort.Slice <= comparator, JSON struct tag
// traps, busy-spin select, nil channel deadlock, invalid constant regex,
// fmt verb count mismatch, and eager defer argument capture).
package pitfall

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RulePitfall is the canonical Syubil rule ID for subtle Go semantics
	// and niche runtime pitfalls.
	RulePitfall = "SYUBIL039"

	kindZeroLenCopy       = "pitfall_zero_len_copy"
	kindTrimCutset        = "pitfall_trim_cutset"
	kindHTTPMissingReturn = "pitfall_http_missing_return"
	kindExitWithDefer     = "pitfall_exit_with_defer"
	kindMisplacedRecover  = "pitfall_misplaced_recover"
	kindErrorsAsTarget    = "pitfall_errors_as_target"
	kindSortComparator    = "pitfall_sort_comparator"
	kindJSONTrap          = "pitfall_json_trap"
	kindAppendAlias       = "pitfall_append_alias"
	kindBusySpinSelect    = "pitfall_busy_spin_select"
	kindNilChanDeadlock   = "pitfall_nil_chan_deadlock"
	kindBadRegex          = "pitfall_bad_regex"
	kindFmtVerbMismatch   = "pitfall_fmt_verb_mismatch"
	kindEagerDeferArg     = "pitfall_eager_defer_arg"
)

// AllRuleIDs returns all rule IDs implemented by pkg/pitfall.
func AllRuleIDs() []string {
	return []string{RulePitfall}
}

// Options configures pkg/pitfall.
type Options struct {
	Enabled  map[string]bool
	Disabled map[string]bool
}

// RuleEnabled reports whether ruleID should be checked under opts.
func (o Options) RuleEnabled(ruleID string) bool {
	if o.Disabled != nil && o.Disabled[ruleID] {
		return false
	}
	if o.Enabled != nil {
		if v, ok := o.Enabled[ruleID]; ok {
			return v
		}
	}
	return true
}

// CheckSources analyzes in-memory Go files belonging to pkgName.
func CheckSources(pkgName string, files map[string]string, opts Options) ([]report.Finding, error) {
	fset := token.NewFileSet()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	parsed := make([]*ast.File, 0, len(names))
	for _, name := range names {
		f, err := parser.ParseFile(fset, name, files[name], parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("pitfall: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all non-test Go packages under dir.
func CheckDir(dir string, opts Options) ([]report.Finding, error) {
	pkgDirs := make(map[string][]string)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "vendor" || base == "node_modules" || base == "testdata" || (strings.HasPrefix(base, ".") && p != dir) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".go") && !strings.HasSuffix(d.Name(), "_test.go") {
			parent := filepath.Dir(p)
			pkgDirs[parent] = append(pkgDirs[parent], p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("pitfall: walk %s: %w", dir, err)
	}

	dirs := make([]string, 0, len(pkgDirs))
	for d := range pkgDirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var all []report.Finding
	for _, d := range dirs {
		files := pkgDirs[d]
		sort.Strings(files)
		fset := token.NewFileSet()
		var parsed []*ast.File
		pkgName := ""
		for _, fp := range files {
			src, rerr := os.ReadFile(fp)
			if rerr != nil {
				return nil, fmt.Errorf("pitfall: read %s: %w", fp, rerr)
			}
			af, perr := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if perr != nil {
				continue
			}
			if pkgName == "" && af.Name != nil {
				pkgName = af.Name.Name
			}
			parsed = append(parsed, af)
		}
		if len(parsed) > 0 {
			all = append(all, CheckFiles(fset, pkgName, parsed, opts)...)
		}
	}
	sortFindings(all)
	return all, nil
}

// CheckFiles analyzes parsed AST files belonging to one Go package.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if len(files) == 0 || !opts.RuleEnabled(RulePitfall) {
		return nil
	}
	var findings []report.Finding
	for _, f := range files {
		findings = append(findings, checkStructTags(fset, pkgName, f)...)
		findings = append(findings, checkPackageLevelRegex(fset, pkgName, f)...)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			findings = append(findings, checkFuncPitfalls(fset, pkgName, fn)...)
		}
	}
	sortFindings(findings)
	return findings
}

// checkStructTags flags unexported struct fields with json/yaml tags and
// duplicate json field tag names within the same struct.
func checkStructTags(fset *token.FileSet, pkgName string, f *ast.File) []report.Finding {
	var out []report.Finding
	ast.Inspect(f, func(n ast.Node) bool {
		st, ok := n.(*ast.StructType)
		if !ok || st.Fields == nil {
			return true
		}
		seenJSON := make(map[string]string)
		for _, fld := range st.Fields.List {
			if fld.Tag == nil || len(fld.Names) == 0 {
				continue
			}
			rawTag, err := strconv.Unquote(fld.Tag.Value)
			if err != nil {
				continue
			}
			tag := reflect.StructTag(rawTag)
			jsonTag, hasJSON := tag.Lookup("json")
			yamlTag, hasYAML := tag.Lookup("yaml")

			for _, nm := range fld.Names {
				if nm.Name == "_" {
					continue
				}
				if !isExported(nm.Name) {
					if hasJSON && jsonTag != "-" {
						out = append(out, makeFinding(fset, pkgName, "", nm.Pos(), kindJSONTrap,
							report.StatusFailed, report.SeverityError,
							fmt.Sprintf("unexported struct field %q has json tag %q; encoding/json ignores unexported fields", nm.Name, jsonTag),
							fmt.Sprintf("Export field %q or remove the json tag.", nm.Name)))
					} else if hasYAML && yamlTag != "-" {
						out = append(out, makeFinding(fset, pkgName, "", nm.Pos(), kindJSONTrap,
							report.StatusWarning, report.SeverityWarning,
							fmt.Sprintf("unexported struct field %q has yaml tag %q; YAML unmarshaling ignores unexported fields", nm.Name, yamlTag),
							fmt.Sprintf("Export field %q or remove the yaml tag.", nm.Name)))
					}
					continue
				}

				if hasJSON {
					key := strings.Split(jsonTag, ",")[0]
					if key == "" || key == "-" {
						continue
					}
					if prev, dup := seenJSON[key]; dup {
						out = append(out, makeFinding(fset, pkgName, "", fld.Tag.Pos(), kindJSONTrap,
							report.StatusFailed, report.SeverityError,
							fmt.Sprintf("duplicate json tag %q on field %s (already used by field %s)", key, nm.Name, prev),
							"Give each JSON-serialized struct field a distinct json tag name."))
					} else {
						seenJSON[key] = nm.Name
					}
				}
			}
		}
		return true
	})
	return out
}

func checkPackageLevelRegex(fset *token.FileSet, pkgName string, f *ast.File) []report.Finding {
	var out []report.Finding
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		ast.Inspect(gd, func(n ast.Node) bool {
			if ce, ok := n.(*ast.CallExpr); ok {
				if fnd, hit := checkRegexCall(fset, pkgName, "", ce); hit {
					out = append(out, fnd)
				}
			}
			return true
		})
	}
	return out
}

func checkRegexCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok || len(ce.Args) != 1 {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "regexp" {
		return report.Finding{}, false
	}
	if sel.Sel.Name != "MustCompile" && sel.Sel.Name != "Compile" && sel.Sel.Name != "MustCompilePOSIX" && sel.Sel.Name != "CompilePOSIX" {
		return report.Finding{}, false
	}
	pat, ok := stringLitValue(ce.Args[0])
	if !ok {
		return report.Finding{}, false
	}
	var err error
	if strings.HasSuffix(sel.Sel.Name, "POSIX") {
		_, err = regexp.CompilePOSIX(pat)
	} else {
		_, err = regexp.Compile(pat)
	}
	if err != nil {
		return makeFinding(fset, pkgName, fnName, ce.Args[0].Pos(), kindBadRegex,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("invalid constant regular expression in regexp.%s: %v", sel.Sel.Name, err),
			"Fix the regular expression syntax error before runtime."), true
	}
	return report.Finding{}, false
}

// checkFmtCall validates literal format-verb count against supplied arguments.
func checkFmtCall(fset *token.FileSet, pkgName, fnName string, ce *ast.CallExpr) (report.Finding, bool) {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return report.Finding{}, false
	}
	pkgID, ok := sel.X.(*ast.Ident)
	if !ok || pkgID.Name != "fmt" {
		return report.Finding{}, false
	}
	fmtIdx := -1
	switch sel.Sel.Name {
	case "Printf", "Sprintf", "Errorf":
		fmtIdx = 0
	case "Fprintf":
		fmtIdx = 1
	default:
		return report.Finding{}, false
	}
	if len(ce.Args) <= fmtIdx {
		return report.Finding{}, false
	}
	// Skip variadic calls like fmt.Sprintf(format, args...).
	if ce.Ellipsis.IsValid() {
		return report.Finding{}, false
	}
	formatStr, ok := stringLitValue(ce.Args[fmtIdx])
	if !ok {
		return report.Finding{}, false
	}
	wantArgs, indexed := countFmtVerbs(formatStr)
	gotArgs := len(ce.Args) - (fmtIdx + 1)
	if indexed {
		// Indexed verbs (%[1]s) allow reusing arguments; only flag if highest index exceeds gotArgs.
		if wantArgs > gotArgs {
			return makeFinding(fset, pkgName, fnName, ce.Pos(), kindFmtVerbMismatch,
				report.StatusFailed, report.SeverityError,
				fmt.Sprintf("fmt.%s format string references argument index %d, but only %d argument(s) provided",
					sel.Sel.Name, wantArgs, gotArgs),
				"Match the format string verbs with the provided arguments."), true
		}
		return report.Finding{}, false
	}
	if wantArgs != gotArgs {
		return makeFinding(fset, pkgName, fnName, ce.Pos(), kindFmtVerbMismatch,
			report.StatusFailed, report.SeverityError,
			fmt.Sprintf("fmt.%s format string expects %d argument(s), got %d",
				sel.Sel.Name, wantArgs, gotArgs),
			"Update the format verbs or argument list so they match."), true
	}
	return report.Finding{}, false
}

// countFmtVerbs returns (expectedArgCount, usesExplicitIndexing).
func countFmtVerbs(s string) (int, bool) {
	count := 0
	maxIdx := 0
	indexed := false

	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '%' {
			i++
			continue
		}
		i++
		// Skip flags: +, -, #, ' ', 0
		for i < len(s) && strings.IndexByte("+-# 0", s[i]) >= 0 {
			i++
		}
		// Parse optional [n] before width, *, or verb.
		parseIndex := func() int {
			if i < len(s) && s[i] == '[' {
				j := i + 1
				for j < len(s) && s[j] >= '0' && s[j] <= '9' {
					j++
				}
				if j > i+1 && j < len(s) && s[j] == ']' {
					n, _ := strconv.Atoi(s[i+1 : j])
					indexed = true
					if n > maxIdx {
						maxIdx = n
					}
					i = j + 1
					return n
				}
			}
			return 0
		}

		parseIndex()
		// Width: digits or *
		if i < len(s) && s[i] == '*' {
			count++
			i++
		} else {
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		}
		// Precision: . followed by optional [n], digits, or *
		if i < len(s) && s[i] == '.' {
			i++
			parseIndex()
			if i < len(s) && s[i] == '*' {
				count++
				i++
			} else {
				for i < len(s) && s[i] >= '0' && s[i] <= '9' {
					i++
				}
			}
		}
		parseIndex()
		// Verb letter.
		if i < len(s) {
			count++
		}
	}
	if indexed {
		return maxIdx, true
	}
	return count, false
}

func stringLitValue(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	return s, err == nil
}

func isExported(name string) bool {
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}

func makeFinding(fset *token.FileSet, pkg, fn string, pos token.Pos, kind string, status report.Status, sev report.Severity, msg, sugg string) report.Finding {
	f := report.Finding{
		RuleID:     RulePitfall,
		Kind:       kind,
		Status:     status,
		Severity:   sev,
		Package:    pkg,
		Function:   fn,
		Message:    msg,
		Suggestion: sugg,
	}
	if fset != nil && pos.IsValid() {
		p := fset.Position(pos)
		f.File = p.Filename
		f.Line = p.Line
		f.Col = p.Column
	}
	return f
}

func sortFindings(findings []report.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
}

func funcDisplayName(fn *ast.FuncDecl) string {
	if fn == nil || fn.Name == nil {
		return ""
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		if rt := typeBaseName(fn.Recv.List[0].Type); rt != "" {
			return rt + "." + fn.Name.Name
		}
	}
	return fn.Name.Name
}

func typeBaseName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return typeBaseName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return typeBaseName(t.X)
	case *ast.IndexListExpr:
		return typeBaseName(t.X)
	case *ast.SelectorExpr:
		return t.Sel.Name
	default:
		return ""
	}
}
