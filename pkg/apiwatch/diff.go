package apiwatch

import (
	"fmt"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// DiffSources compares oldFiles and newFiles for pkgName and reports all public API breaking changes.
func DiffSources(pkgName string, oldFiles, newFiles map[string]string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleAPIBreakingChange) {
		return nil, nil
	}
	oldSnap, err := ExtractSources(pkgName, oldFiles)
	if err != nil {
		return nil, err
	}
	newSnap, err := ExtractSources(pkgName, newFiles)
	if err != nil {
		return nil, err
	}
	return Diff(oldSnap, newSnap, opts), nil
}

// DiffDirs compares two package directories and reports all public API breaking changes.
func DiffDirs(oldDir, newDir string, opts Options) ([]report.Finding, error) {
	if !opts.RuleEnabled(RuleAPIBreakingChange) {
		return nil, nil
	}
	oldSnap, err := ExtractDir(oldDir)
	if err != nil {
		return nil, err
	}
	newSnap, err := ExtractDir(newDir)
	if err != nil {
		return nil, err
	}
	return Diff(oldSnap, newSnap, opts), nil
}

// Diff compares oldSnap against newSnap and returns deterministic SYUBIL028 findings
// for every semantic-versioning breaking change. Purely additive changes yield 0 findings.
func Diff(oldSnap, newSnap *Snapshot, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleAPIBreakingChange) || oldSnap == nil || newSnap == nil {
		return nil
	}
	pkg := newSnap.Package
	if pkg == "" {
		pkg = oldSnap.Package
	}
	var out []report.Finding

	// 1. Exported functions & methods.
	for _, name := range sortedFuncKeys(oldSnap.Funcs) {
		oldFn := oldSnap.Funcs[name]
		newFn, ok := newSnap.Funcs[name]
		if !ok {
			out = append(out, makeFinding(
				KindRemovedExport, pkg, name, oldFn.Pos,
				fmt.Sprintf("exported function/method %s was removed (breaking change)", name),
				"Restore the exported symbol or bump the major module version (vN+1).",
			))
			continue
		}
		if strings.Compare(oldFn.Signature, newFn.Signature) != 0 {
			out = append(out, makeFinding(
				KindSignatureChanged, pkg, name, newFn.Pos,
				fmt.Sprintf("exported signature of %s changed: %s -> %s", name, oldFn.Signature, newFn.Signature),
				"Preserve the existing signature (introduce a new V2/helper function) or bump the major version.",
			))
		}
	}

	// 2. Exported types (structs, interfaces, named, aliases).
	for _, name := range sortedTypeKeys(oldSnap.Types) {
		oldT := oldSnap.Types[name]
		newT, ok := newSnap.Types[name]
		if !ok {
			out = append(out, makeFinding(
				KindRemovedExport, pkg, name, oldT.Pos,
				fmt.Sprintf("exported type %s was removed (breaking change)", name),
				"Restore the exported type or bump the major module version.",
			))
			continue
		}
		if oldT.Kind != newT.Kind {
			out = append(out, makeFinding(
				KindSignatureChanged, pkg, name, newT.Pos,
				fmt.Sprintf("exported type %s changed kind: %s -> %s", name, oldT.Kind, newT.Kind),
				"Keep the original type kind to preserve source and binary compatibility.",
			))
			continue
		}
		switch oldT.Kind {
		case "struct":
			for _, field := range sortedStringKeys(oldT.Fields) {
				oldFT := oldT.Fields[field]
				newFT, exists := newT.Fields[field]
				if !exists {
					out = append(out, makeFinding(
						KindStructFieldRemoved, pkg, name+"."+field, newT.Pos,
						fmt.Sprintf("exported struct field %s.%s (%s) was removed", name, field, oldFT),
						"Keep exported struct fields intact or deprecate them instead of removing.",
					))
				} else if oldFT != newFT {
					out = append(out, makeFinding(
						KindStructFieldRemoved, pkg, name+"."+field, newT.Pos,
						fmt.Sprintf("exported struct field %s.%s changed type: %s -> %s", name, field, oldFT, newFT),
						"Preserve the field type or add a new field with the new type.",
					))
				}
			}

		case "interface":
			// Removing, changing, OR adding a method/embed to an exported interface is breaking.
			for _, m := range sortedStringKeys(oldT.Methods) {
				oldMethod := oldT.Methods[m]
				newMethod, exists := newT.Methods[m]
				if !exists {
					out = append(out, makeFinding(
						KindInterfaceChanged, pkg, name+"."+m, newT.Pos,
						fmt.Sprintf("interface %s removed method %s", name, m),
						"Preserve existing interface methods to avoid breaking callers.",
					))
				} else if oldMethod != newMethod {
					out = append(out, makeFinding(
						KindInterfaceChanged, pkg, name+"."+m, newT.Pos,
						fmt.Sprintf("interface %s method %s changed signature: %s -> %s", name, m, oldMethod, newMethod),
						"Preserve the interface method signature or define an extension interface.",
					))
				}
			}
			for _, m := range sortedStringKeys(newT.Methods) {
				if _, existed := oldT.Methods[m]; !existed {
					out = append(out, makeFinding(
						KindInterfaceChanged, pkg, name+"."+m, newT.Pos,
						fmt.Sprintf("interface %s added method %s (breaks external implementors)", name, m),
						"Define a separate optional extension interface instead of adding methods to an existing exported interface.",
					))
				}
			}
			for _, emb := range sortedBoolKeys(oldT.Embeds) {
				if !newT.Embeds[emb] {
					out = append(out, makeFinding(
						KindInterfaceChanged, pkg, name, newT.Pos,
						fmt.Sprintf("interface %s removed embedded interface %s", name, emb),
						"Keep embedded interfaces unchanged for backwards compatibility.",
					))
				}
			}
			for _, emb := range sortedBoolKeys(newT.Embeds) {
				if !oldT.Embeds[emb] {
					out = append(out, makeFinding(
						KindInterfaceChanged, pkg, name, newT.Pos,
						fmt.Sprintf("interface %s added embedded interface %s (breaks external implementors)", name, emb),
						"Define a new composed interface instead of modifying an existing exported interface.",
					))
				}
			}

		default:
			if oldT.Underlying != newT.Underlying {
				out = append(out, makeFinding(
					KindSignatureChanged, pkg, name, newT.Pos,
					fmt.Sprintf("exported type %s changed definition: %s -> %s", name, oldT.Underlying, newT.Underlying),
					"Preserve the underlying type definition to avoid breaking callers.",
				))
			}
		}
	}

	// 3. Exported constants.
	for _, name := range sortedValueKeys(oldSnap.Consts) {
		oldC := oldSnap.Consts[name]
		newC, ok := newSnap.Consts[name]
		if !ok {
			out = append(out, makeFinding(
				KindRemovedExport, pkg, name, oldC.Pos,
				fmt.Sprintf("exported constant %s was removed", name),
				"Keep exported constants or bump the major module version.",
			))
			continue
		}
		if oldC.Type != "" && newC.Type != "" && oldC.Type != newC.Type {
			out = append(out, makeFinding(
				KindConstTypeChanged, pkg, name, newC.Pos,
				fmt.Sprintf("exported constant %s changed type: %s -> %s", name, oldC.Type, newC.Type),
				"Keep the constant's type unchanged to avoid breaking typed assignments.",
			))
		}
	}

	// 4. Exported variables.
	for _, name := range sortedValueKeys(oldSnap.Vars) {
		oldV := oldSnap.Vars[name]
		newV, ok := newSnap.Vars[name]
		if !ok {
			out = append(out, makeFinding(
				KindRemovedExport, pkg, name, oldV.Pos,
				fmt.Sprintf("exported variable %s was removed", name),
				"Keep exported variables or bump the major module version.",
			))
			continue
		}
		if oldV.Type != "" && newV.Type != "" && oldV.Type != newV.Type {
			out = append(out, makeFinding(
				KindConstTypeChanged, pkg, name, newV.Pos,
				fmt.Sprintf("exported variable %s changed type: %s -> %s", name, oldV.Type, newV.Type),
				"Keep the exported variable's type unchanged.",
			))
		}
	}

	sortFindings(out)
	return out
}

func makeFinding(kind, pkg, symbol string, pos SymbolPos, msg, suggestion string) report.Finding {
	return report.Finding{
		RuleID:     RuleAPIBreakingChange,
		Kind:       kind,
		Status:     report.StatusFailed,
		Severity:   report.SeverityError,
		Package:    pkg,
		Function:   symbol,
		File:       pos.File,
		Line:       pos.Line,
		Col:        pos.Col,
		Message:    msg,
		Suggestion: suggestion,
	}
}

func sortedFuncKeys(m map[string]FuncSig) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedTypeKeys(m map[string]TypeDecl) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedValueKeys(m map[string]ValueDecl) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedBoolKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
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
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Function != b.Function {
			return a.Function < b.Function
		}
		return a.Message < b.Message
	})
}
