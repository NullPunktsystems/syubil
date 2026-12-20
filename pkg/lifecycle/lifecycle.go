// SPDX-License-Identifier: Apache-2.0

// Package lifecycle implements SYUBIL035, a zero-annotation struct lifecycle
// and state-machine verifier for Go. It automatically discovers stateful
// structs (types defining Close, Stop, Shutdown, Release, Reset, or New*
// constructors) and detects:
//   - double-close channel panics in Close/Stop/Shutdown/Release,
//   - post-close use-after-close in exported operational methods,
//   - incomplete Reset() field drift, and
//   - uninitialized struct map write panics across New<T>() and methods.
package lifecycle

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

const (
	// RuleLifecycle is the canonical Syubil rule ID for struct lifecycle and
	// state-machine verification.
	RuleLifecycle = "SYUBIL035"

	kindDoubleCloseChannel = "lifecycle_double_close_channel"
	kindUseAfterClose      = "lifecycle_use_after_close"
	kindIncompleteReset    = "lifecycle_incomplete_reset"
	kindUninitStructMap    = "lifecycle_uninit_struct_map"
)

// AllRuleIDs returns all rule IDs implemented by pkg/lifecycle.
func AllRuleIDs() []string {
	return []string{RuleLifecycle}
}

// Options configures which lifecycle rules run.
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
			return nil, fmt.Errorf("lifecycle: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return CheckFiles(fset, pkgName, parsed, opts), nil
}

// CheckDir recursively analyzes all non-test Go files under dir.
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
		return nil, fmt.Errorf("lifecycle: walk %s: %w", dir, err)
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
			src, err := os.ReadFile(fp)
			if err != nil {
				return nil, fmt.Errorf("lifecycle: read %s: %w", fp, err)
			}
			f, err := parser.ParseFile(fset, fp, src, parser.ParseComments)
			if err != nil {
				continue
			}
			if pkgName == "" {
				pkgName = f.Name.Name
			}
			parsed = append(parsed, f)
		}
		if len(parsed) == 0 {
			continue
		}
		all = append(all, CheckFiles(fset, pkgName, parsed, opts)...)
	}
	sortFindings(all)
	return all, nil
}

// CheckFiles analyzes an already-parsed slice of AST files for struct lifecycle bugs.
func CheckFiles(fset *token.FileSet, pkgName string, files []*ast.File, opts Options) []report.Finding {
	if !opts.RuleEnabled(RuleLifecycle) || len(files) == 0 {
		return nil
	}

	structs := collectStructs(fset, files)
	if len(structs) == 0 {
		return nil
	}

	var out []report.Finding
	names := make([]string, 0, len(structs))
	for name := range structs {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		si := structs[name]
		if !si.isStateful() {
			continue
		}
		out = append(out, checkDoubleCloseChannel(fset, pkgName, si)...)
		out = append(out, checkUseAfterClose(fset, pkgName, si)...)
		out = append(out, checkIncompleteReset(fset, pkgName, si)...)
		out = append(out, checkUninitStructMaps(fset, pkgName, si)...)
	}

	sortFindings(out)
	return out
}

type fieldInfo struct {
	name     string
	typeExpr ast.Expr
	isChan   bool
	isMap    bool
	isBool   bool
	isOnce   bool
	isSticky bool
}

type methodInfo struct {
	name     string
	recvName string
	decl     *ast.FuncDecl
}

type structInfo struct {
	name         string
	pos          token.Pos
	fields       map[string]fieldInfo
	fieldOrder   []string
	methods      map[string]*methodInfo
	methodList   []*methodInfo
	constructors []*ast.FuncDecl
}

func (s *structInfo) isStateful() bool {
	for _, m := range []string{"Close", "Stop", "Shutdown", "Release", "Reset"} {
		if _, ok := s.methods[m]; ok {
			return true
		}
	}
	return len(s.constructors) > 0
}

func collectStructs(fset *token.FileSet, files []*ast.File) map[string]*structInfo {
	structs := make(map[string]*structInfo)

	// Pass 1: collect all struct type declarations.
	for _, f := range files {
		if f == nil || strings.HasSuffix(fset.Position(f.Pos()).Filename, "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, sp := range gd.Specs {
				ts, ok := sp.(*ast.TypeSpec)
				if !ok || ts.Name == nil {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				si := &structInfo{
					name:    ts.Name.Name,
					pos:     ts.Pos(),
					fields:  make(map[string]fieldInfo),
					methods: make(map[string]*methodInfo),
				}
				for _, field := range st.Fields.List {
					if len(field.Names) == 0 {
						continue // embedded field
					}
					for _, fn := range field.Names {
						if fn.Name == "_" {
							continue
						}
						fi := classifyField(fn.Name, field.Type)
						si.fields[fn.Name] = fi
						si.fieldOrder = append(si.fieldOrder, fn.Name)
					}
				}
				structs[si.name] = si
			}
		}
	}

	// Pass 2: collect methods and New* constructors.
	for _, f := range files {
		if f == nil || strings.HasSuffix(fset.Position(f.Pos()).Filename, "_test.go") {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Name == nil || fd.Body == nil {
				continue
			}
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				recvType := baseTypeName(fd.Recv.List[0].Type)
				si, ok := structs[recvType]
				if !ok {
					continue
				}
				recvName := ""
				if len(fd.Recv.List[0].Names) > 0 {
					recvName = fd.Recv.List[0].Names[0].Name
				}
				mi := &methodInfo{
					name:     fd.Name.Name,
					recvName: recvName,
					decl:     fd,
				}
				si.methods[mi.name] = mi
				si.methodList = append(si.methodList, mi)
				continue
			}
			if strings.HasPrefix(fd.Name.Name, "New") && fd.Type != nil && fd.Type.Results != nil && len(fd.Type.Results.List) > 0 {
				retType := baseTypeName(fd.Type.Results.List[0].Type)
				if si, ok := structs[retType]; ok {
					si.constructors = append(si.constructors, fd)
				}
			}
		}
	}
	return structs
}

func classifyField(name string, typ ast.Expr) fieldInfo {
	fi := fieldInfo{
		name:     name,
		typeExpr: typ,
	}
	switch t := typ.(type) {
	case *ast.ChanType:
		fi.isChan = true
		fi.isSticky = true
	case *ast.MapType:
		fi.isMap = true
	case *ast.FuncType:
		fi.isSticky = true
	case *ast.Ident:
		if t.Name == "bool" {
			fi.isBool = true
		}
	case *ast.SelectorExpr:
		pkg := ""
		if id, ok := t.X.(*ast.Ident); ok {
			pkg = id.Name
		}
		sel := t.Sel.Name
		if pkg == "sync" {
			fi.isSticky = true
			if sel == "Once" {
				fi.isOnce = true
			}
		}
		if pkg == "atomic" && sel == "Bool" {
			fi.isBool = true
		}
		if pkg == "context" || pkg == "slog" || pkg == "log" {
			fi.isSticky = true
		}
	case *ast.StarExpr:
		if sel, ok := t.X.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				if id.Name == "sync" || id.Name == "slog" || id.Name == "log" {
					fi.isSticky = true
				}
			}
		}
	}

	lower := strings.ToLower(name)
	for _, sticky := range []string{"cfg", "config", "opt", "logger", "log", "clock", "mu", "lock", "mtx", "once", "wg", "ctx", "cancel", "handler", "callback", "limit", "max", "cap"} {
		if lower == sticky || strings.HasPrefix(lower, sticky) || strings.HasSuffix(lower, sticky) {
			fi.isSticky = true
			break
		}
	}
	return fi
}

// 1. Double-Close Channel Panic: Close/Stop/Shutdown/Release calls close(s.ch)
// without sync.Once, atomic CAS/Swap, nil-guard+clear, select-guard, or closed bool guard.
func checkDoubleCloseChannel(fset *token.FileSet, pkgName string, si *structInfo) []report.Finding {
	var out []report.Finding
	for _, mName := range []string{"Close", "Stop", "Shutdown", "Release"} {
		mi, ok := si.methods[mName]
		if !ok || mi.recvName == "" {
			continue
		}
		body := mi.decl.Body
		// Check for any idempotency guard in the method body.
		if hasCloseIdempotencyGuard(body, mi.recvName, si) {
			continue
		}
		// Find any direct `close(recv.ch)` calls.
		ast.Inspect(body, func(n ast.Node) bool {
			ce, ok := n.(*ast.CallExpr)
			if !ok || len(ce.Args) != 1 {
				return true
			}
			id, ok := ce.Fun.(*ast.Ident)
			if !ok || id.Name != "close" {
				return true
			}
			sel, ok := ce.Args[0].(*ast.SelectorExpr)
			if !ok {
				return true
			}
			recvID, ok := sel.X.(*ast.Ident)
			if !ok || recvID.Name != mi.recvName {
				return true
			}
			fieldName := sel.Sel.Name
			if fi, exists := si.fields[fieldName]; exists && fi.isChan {
				out = append(out, makeFinding(
					fset, kindDoubleCloseChannel, pkgName,
					fmt.Sprintf("(%s).%s", si.name, mi.name),
					ce.Pos(), report.SeverityError,
					fmt.Sprintf("unguarded close(%s.%s) in %s() panics if called more than once", mi.recvName, fieldName, mi.name),
					fmt.Sprintf("guard close(%s.%s) with sync.Once, atomic.Bool Swap/CompareAndSwap, or a locked closed boolean flag", mi.recvName, fieldName),
				))
			}
			return true
		})
	}
	return out
}

func hasCloseIdempotencyGuard(body *ast.BlockStmt, recvName string, si *structInfo) bool {
	guarded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if guarded {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			// sync.Once.Do(...)
			if sel.Sel.Name == "Do" {
				if inner, ok := sel.X.(*ast.SelectorExpr); ok {
					if id, ok := inner.X.(*ast.Ident); ok && id.Name == recvName {
						if fi, ok := si.fields[inner.Sel.Name]; ok && fi.isOnce {
							guarded = true
							return false
						}
					}
				}
			}
			// atomic CompareAndSwap / Swap
			if sel.Sel.Name == "CompareAndSwap" || sel.Sel.Name == "Swap" ||
				strings.HasPrefix(sel.Sel.Name, "CompareAndSwap") || strings.HasPrefix(sel.Sel.Name, "Swap") {
				guarded = true
				return false
			}
		case *ast.IfStmt:
			// Guard checking a bool/closed field or checking `recv.ch != nil` / `recv.ch == nil`.
			if condMentionsRecvField(node.Cond, recvName, si) {
				guarded = true
				return false
			}
		case *ast.SelectStmt:
			// `select { case <-s.ch: default: close(s.ch) }` idiom.
			if node.Body != nil {
				for _, stmt := range node.Body.List {
					if cc, ok := stmt.(*ast.CommClause); ok && cc.Comm != nil {
						guarded = true
						return false
					}
				}
			}
		}
		return true
	})
	return guarded
}

func condMentionsRecvField(cond ast.Expr, recvName string, si *structInfo) bool {
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvName {
			if fi, exists := si.fields[sel.Sel.Name]; exists && (fi.isBool || fi.isChan) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// 2. Post-Close Use-After-Close: struct tracks a closed/stopped bool set in
// Close/Stop/Shutdown/Release, yet exported operational methods mutate state
// or send on channels without checking the closed flag.
func checkUseAfterClose(fset *token.FileSet, pkgName string, si *structInfo) []report.Finding {
	closedField := findClosedFlagField(si)
	if closedField == "" {
		return nil
	}

	opMethods := map[string]bool{
		"Write": true, "Read": true, "Send": true, "Exec": true,
		"Push": true, "Submit": true, "Do": true,
	}

	var out []report.Finding
	for _, mi := range si.methodList {
		if !opMethods[mi.name] || mi.recvName == "" {
			continue
		}
		if methodChecksField(mi.decl.Body, mi.recvName, closedField) {
			continue
		}
		mutPos, mutDesc := findStateMutationOrChanSend(mi.decl.Body, mi.recvName, closedField)
		if !mutPos.IsValid() {
			continue
		}
		out = append(out, makeFinding(
			fset, kindUseAfterClose, pkgName,
			fmt.Sprintf("(%s).%s", si.name, mi.name),
			mutPos, report.SeverityWarning,
			fmt.Sprintf("post-close use-after-close: %s() %s without checking %s.%s", mi.name, mutDesc, mi.recvName, closedField),
			fmt.Sprintf("check %s.%s before mutating state or sending on channels in %s()", mi.recvName, closedField, mi.name),
		))
	}
	return out
}

func findClosedFlagField(si *structInfo) string {
	candidates := make(map[string]bool)
	for _, name := range si.fieldOrder {
		fi := si.fields[name]
		if !fi.isBool {
			continue
		}
		low := strings.ToLower(name)
		if strings.Contains(low, "closed") || strings.Contains(low, "stopped") ||
			strings.Contains(low, "shutdown") || strings.Contains(low, "released") {
			candidates[name] = true
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	for _, mName := range []string{"Close", "Stop", "Shutdown", "Release"} {
		mi, ok := si.methods[mName]
		if !ok || mi.recvName == "" {
			continue
		}
		found := ""
		ast.Inspect(mi.decl.Body, func(n ast.Node) bool {
			if found != "" {
				return false
			}
			switch st := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range st.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == mi.recvName && candidates[sel.Sel.Name] {
							if i < len(st.Rhs) {
								if rhsID, ok := st.Rhs[i].(*ast.Ident); ok && rhsID.Name == "true" {
									found = sel.Sel.Name
									return false
								}
							}
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := st.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Store" || sel.Sel.Name == "Swap" || sel.Sel.Name == "CompareAndSwap" {
						if inner, ok := sel.X.(*ast.SelectorExpr); ok {
							if id, ok := inner.X.(*ast.Ident); ok && id.Name == mi.recvName && candidates[inner.Sel.Name] {
								found = inner.Sel.Name
								return false
							}
						}
					}
				}
			}
			return true
		})
		if found != "" {
			return found
		}
	}
	return ""
}

func methodChecksField(body *ast.BlockStmt, recvName, fieldName string) bool {
	checked := false
	ast.Inspect(body, func(n ast.Node) bool {
		if checked {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvName && sel.Sel.Name == fieldName {
			checked = true
			return false
		}
		return true
	})
	return checked
}

func findStateMutationOrChanSend(body *ast.BlockStmt, recvName, closedField string) (token.Pos, string) {
	var pos token.Pos
	desc := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if pos.IsValid() {
			return false
		}
		switch st := n.(type) {
		case *ast.SendStmt:
			if sel, ok := st.Chan.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == recvName {
					pos = st.Pos()
					desc = fmt.Sprintf("sends on channel %s.%s", recvName, sel.Sel.Name)
					return false
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range st.Lhs {
				if f := recvFieldOfLHS(lhs, recvName); f != "" && f != closedField {
					pos = st.Pos()
					desc = fmt.Sprintf("mutates field %s.%s", recvName, f)
					return false
				}
			}
		case *ast.IncDecStmt:
			if f := recvFieldOfLHS(st.X, recvName); f != "" && f != closedField {
				pos = st.Pos()
				desc = fmt.Sprintf("mutates field %s.%s", recvName, f)
				return false
			}
		}
		return true
	})
	return pos, desc
}

func recvFieldOfLHS(expr ast.Expr, recvName string) string {
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == recvName {
			return e.Sel.Name
		}
	case *ast.IndexExpr:
		return recvFieldOfLHS(e.X, recvName)
	}
	return ""
}

// 3. Incomplete Reset() Drift: Reset() resets >= 2 fields and >= 50% of mutable
// fields, but misses a mutable field (ignoring sticky config/mutex/once/logger fields).
func checkIncompleteReset(fset *token.FileSet, pkgName string, si *structInfo) []report.Finding {
	mi, ok := si.methods["Reset"]
	if !ok || mi.recvName == "" {
		return nil
	}

	// If Reset() does a whole-struct zero assignment (`*r = T{}`), nothing is missed.
	if resetsWholeStruct(mi.decl.Body, mi.recvName) {
		return nil
	}

	var mutableFields []string
	for _, name := range si.fieldOrder {
		if !si.fields[name].isSticky {
			mutableFields = append(mutableFields, name)
		}
	}
	if len(mutableFields) < 3 {
		return nil
	}

	resetSet := collectResetFields(mi.decl.Body, mi.recvName)
	resetMutable := 0
	var missed []string
	for _, name := range mutableFields {
		if resetSet[name] {
			resetMutable++
		} else {
			missed = append(missed, name)
		}
	}

	if resetMutable >= 2 && resetMutable*2 >= len(mutableFields) && len(missed) > 0 {
		return []report.Finding{
			makeFinding(
				fset, kindIncompleteReset, pkgName,
				fmt.Sprintf("(%s).Reset", si.name),
				mi.decl.Pos(), report.SeverityWarning,
				fmt.Sprintf("incomplete Reset() on %s: resets %d/%d mutable fields but misses %s",
					si.name, resetMutable, len(mutableFields), strings.Join(missed, ", ")),
				fmt.Sprintf("reset %s in (%s).Reset() or zero-assign *%s = %s{}", strings.Join(missed, ", "), si.name, mi.recvName, si.name),
			),
		}
	}
	return nil
}

func resetsWholeStruct(body *ast.BlockStmt, recvName string) bool {
	whole := false
	ast.Inspect(body, func(n ast.Node) bool {
		if whole {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 {
			return true
		}
		if star, ok := as.Lhs[0].(*ast.StarExpr); ok {
			if id, ok := star.X.(*ast.Ident); ok && id.Name == recvName {
				whole = true
				return false
			}
		}
		return true
	})
	return whole
}

func collectResetFields(body *ast.BlockStmt, recvName string) map[string]bool {
	reset := make(map[string]bool)
	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if f := recvFieldOfLHS(lhs, recvName); f != "" {
					reset[f] = true
				}
			}
		case *ast.CallExpr:
			// clear(r.m) or delete(r.m, k)
			if id, ok := node.Fun.(*ast.Ident); ok && (id.Name == "clear" || id.Name == "delete") && len(node.Args) >= 1 {
				if f := recvFieldOfLHS(node.Args[0], recvName); f != "" {
					reset[f] = true
				}
			}
			// r.field.Reset() or r.field.Store(...)
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "Reset" || sel.Sel.Name == "Store" || sel.Sel.Name == "Clear" {
					if inner, ok := sel.X.(*ast.SelectorExpr); ok {
						if id, ok := inner.X.(*ast.Ident); ok && id.Name == recvName {
							reset[inner.Sel.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return reset
}

// 4. Uninitialized Struct Map Hazard: New<T>() constructs &T{...} without
// initializing a map field that an exported method later writes to without a
// lazy `if t.m == nil` guard.
func checkUninitStructMaps(fset *token.FileSet, pkgName string, si *structInfo) []report.Finding {
	if len(si.constructors) == 0 {
		return nil
	}
	var mapFields []string
	for _, name := range si.fieldOrder {
		if si.fields[name].isMap {
			mapFields = append(mapFields, name)
		}
	}
	if len(mapFields) == 0 {
		return nil
	}

	// Find constructors that return a struct literal of T missing a map field.
	uninitByCtor := make(map[string]string) // mapField -> ctorName
	for _, ctor := range si.constructors {
		initFields, hasLiteral := constructorInitializedFields(ctor.Body, si.name)
		if !hasLiteral {
			continue
		}
		for _, mf := range mapFields {
			if !initFields[mf] {
				if _, exists := uninitByCtor[mf]; !exists {
					uninitByCtor[mf] = ctor.Name.Name
				}
			}
		}
	}
	if len(uninitByCtor) == 0 {
		return nil
	}

	var out []report.Finding
	for _, mi := range si.methodList {
		if mi.recvName == "" || !ast.IsExported(mi.name) {
			continue
		}
		for _, mf := range mapFields {
			ctorName, uninit := uninitByCtor[mf]
			if !uninit {
				continue
			}
			if methodHasLazyMapInit(mi.decl.Body, mi.recvName, mf) {
				continue
			}
			if writePos := findMapFieldWrite(mi.decl.Body, mi.recvName, mf); writePos.IsValid() {
				out = append(out, makeFinding(
					fset, kindUninitStructMap, pkgName,
					fmt.Sprintf("(%s).%s", si.name, mi.name),
					writePos, report.SeverityError,
					fmt.Sprintf("write to potentially nil map %s.%s (omitted in %s() and not lazily initialized)", mi.recvName, mf, ctorName),
					fmt.Sprintf("initialize %s: make(...) in %s() or guard with `if %s.%s == nil` before writing", mf, ctorName, mi.recvName, mf),
				))
			}
		}
	}
	return out
}

func constructorInitializedFields(body *ast.BlockStmt, structName string) (map[string]bool, bool) {
	inited := make(map[string]bool)
	hasLit := false
	var targetVar string

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if baseTypeName(node.Type) == structName {
				hasLit = true
				for _, elt := range node.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							if valID, isNil := kv.Value.(*ast.Ident); !isNil || valID.Name != "nil" {
								inited[id.Name] = true
							}
						}
					} else {
						// Positional struct literal initializes all fields in order; don't false-positive.
						hasLit = false
					}
				}
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if id, ok := node.Lhs[0].(*ast.Ident); ok {
					if isStructLitOf(node.Rhs[0], structName) {
						targetVar = id.Name
					}
				}
				if sel, ok := node.Lhs[0].(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && (targetVar == "" || id.Name == targetVar) {
						if valID, isNil := node.Rhs[0].(*ast.Ident); !isNil || valID.Name != "nil" {
							inited[sel.Sel.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return inited, hasLit
}

func isStructLitOf(expr ast.Expr, structName string) bool {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	if cl, ok := expr.(*ast.CompositeLit); ok {
		return baseTypeName(cl.Type) == structName
	}
	return false
}

func methodHasLazyMapInit(body *ast.BlockStmt, recvName, mapField string) bool {
	guarded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if guarded {
			return false
		}
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		bin, ok := ifs.Cond.(*ast.BinaryExpr)
		if !ok || (bin.Op != token.EQL && bin.Op != token.NEQ) {
			return true
		}
		if matchesRecvField(bin.X, recvName, mapField) || matchesRecvField(bin.Y, recvName, mapField) {
			guarded = true
			return false
		}
		return true
	})
	return guarded
}

func findMapFieldWrite(body *ast.BlockStmt, recvName, mapField string) token.Pos {
	var pos token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		if pos.IsValid() {
			return false
		}
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			idx, ok := lhs.(*ast.IndexExpr)
			if !ok {
				continue
			}
			if matchesRecvField(idx.X, recvName, mapField) {
				pos = as.Pos()
				return false
			}
		}
		return true
	})
	return pos
}

func matchesRecvField(expr ast.Expr, recvName, fieldName string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == recvName && sel.Sel.Name == fieldName
}

func baseTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return baseTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return baseTypeName(t.X)
	case *ast.IndexListExpr:
		return baseTypeName(t.X)
	}
	return ""
}

func makeFinding(fset *token.FileSet, kind, pkgName, fnName string, pos token.Pos, sev report.Severity, msg, suggestion string) report.Finding {
	p := fset.Position(pos)
	st := report.StatusFailed
	if sev == report.SeverityWarning {
		st = report.StatusWarning
	}
	return report.Finding{
		RuleID:     RuleLifecycle,
		Kind:       kind,
		Status:     st,
		Severity:   sev,
		Package:    pkgName,
		Function:   fnName,
		File:       p.Filename,
		Line:       p.Line,
		Col:        p.Column,
		Message:    msg,
		Suggestion: suggestion,
	}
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
