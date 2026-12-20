// Package apiwatch implements SYUBIL026, a pure-Go AST exported-symbol
// extractor and semantic-versioning breaking-change diff prover (syubil compat).
package apiwatch

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// RuleAPIBreakingChange flags Go public API breaking changes between versions.
	RuleAPIBreakingChange = "SYUBIL026"

	KindRemovedExport      = "REMOVED_EXPORT"
	KindSignatureChanged   = "SIGNATURE_CHANGED"
	KindStructFieldRemoved = "STRUCT_FIELD_REMOVED"
	KindInterfaceChanged   = "INTERFACE_CHANGED"
	KindConstTypeChanged   = "CONST_TYPE_CHANGED"
)

// AllRuleIDs returns all rule IDs implemented by pkg/apiwatch in canonical order.
func AllRuleIDs() []string {
	return []string{RuleAPIBreakingChange}
}

// Options configures which apiwatch rules run.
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

// SymbolPos records where a symbol was declared for accurate diagnostics.
type SymbolPos struct {
	File string
	Line int
	Col  int
}

// FuncSig captures the canonical exported signature of a function or method.
type FuncSig struct {
	Name      string
	Signature string
	Pos       SymbolPos
}

// TypeDecl captures an exported type declaration.
type TypeDecl struct {
	Name       string
	Kind       string // "struct", "interface", "alias", "named"
	Underlying string
	Fields     map[string]string // exported struct fields: name -> type
	Methods    map[string]string // exported interface methods: name -> sig
	Embeds     map[string]bool   // embedded interfaces/types in an interface
	Pos        SymbolPos
}

// ValueDecl captures an exported const or var declaration.
type ValueDecl struct {
	Name string
	Type string
	Pos  SymbolPos
}

// Snapshot is the complete exported public API surface of a Go package.
type Snapshot struct {
	Package string
	Funcs   map[string]FuncSig
	Types   map[string]TypeDecl
	Consts  map[string]ValueDecl
	Vars    map[string]ValueDecl
}

// ExtractSources parses in-memory Go files and extracts their exported API surface.
func ExtractSources(pkgName string, files map[string]string) (*Snapshot, error) {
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
			return nil, fmt.Errorf("apiwatch: parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
	}
	return ExtractFiles(fset, pkgName, parsed), nil
}

// ExtractDir extracts the exported API surface of all non-test Go files in dir.
func ExtractDir(dir string) (*Snapshot, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("apiwatch: readdir %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	pkgName := ""
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		src, err := os.ReadFile(fp)
		if err != nil {
			return nil, fmt.Errorf("apiwatch: read %s: %w", fp, err)
		}
		f, err := parser.ParseFile(fset, fp, src, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("apiwatch: parse %s: %w", fp, err)
		}
		if pkgName == "" {
			pkgName = f.Name.Name
		}
		parsed = append(parsed, f)
	}
	return ExtractFiles(fset, pkgName, parsed), nil
}

// ExtractFiles extracts the exported API surface from parsed AST files.
func ExtractFiles(fset *token.FileSet, pkgName string, files []*ast.File) *Snapshot {
	snap := &Snapshot{
		Package: pkgName,
		Funcs:   make(map[string]FuncSig),
		Types:   make(map[string]TypeDecl),
		Consts:  make(map[string]ValueDecl),
		Vars:    make(map[string]ValueDecl),
	}
	for _, f := range files {
		filePos := fset.Position(f.Pos())
		if strings.HasSuffix(filePos.Filename, "_test.go") {
			continue
		}
		if snap.Package == "" && f.Name != nil {
			snap.Package = f.Name.Name
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				extractFunc(fset, d, snap)
			case *ast.GenDecl:
				extractGenDecl(fset, d, snap)
			}
		}
	}
	return snap
}

func extractFunc(fset *token.FileSet, fd *ast.FuncDecl, snap *Snapshot) {
	if fd.Name == nil || !ast.IsExported(fd.Name.Name) {
		return
	}
	key := fd.Name.Name
	if fd.Recv != nil && len(fd.Recv.List) > 0 {
		recvType, exported := receiverTypeName(fd.Recv.List[0].Type)
		if !exported {
			return
		}
		key = "(" + recvType + ")." + fd.Name.Name
	}
	snap.Funcs[key] = FuncSig{
		Name:      key,
		Signature: canonicalFuncType(fset, fd.Type),
		Pos:       toPos(fset, fd.Pos()),
	}
}

func extractGenDecl(fset *token.FileSet, gd *ast.GenDecl, snap *Snapshot) {
	switch gd.Tok {
	case token.TYPE:
		for _, spec := range gd.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || !ast.IsExported(ts.Name.Name) {
				continue
			}
			td := TypeDecl{
				Name:       ts.Name.Name,
				Underlying: renderExpr(fset, ts.Type),
				Pos:        toPos(fset, ts.Pos()),
			}
			if ts.Assign.IsValid() {
				td.Kind = "alias"
			} else {
				switch t := ts.Type.(type) {
				case *ast.StructType:
					td.Kind = "struct"
					td.Fields = extractStructFields(fset, t)
				case *ast.InterfaceType:
					td.Kind = "interface"
					td.Methods, td.Embeds = extractInterfaceMembers(fset, t)
				default:
					td.Kind = "named"
				}
			}
			snap.Types[ts.Name.Name] = td
		}

	case token.CONST:
		lastType := ""
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if vs.Type != nil {
				lastType = renderExpr(fset, vs.Type)
			} else if len(vs.Values) > 0 {
				lastType = ""
			}
			for i, name := range vs.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				typ := lastType
				if typ == "" && i < len(vs.Values) {
					typ = inferConstExprType(vs.Values[i])
				}
				snap.Consts[name.Name] = ValueDecl{
					Name: name.Name,
					Type: typ,
					Pos:  toPos(fset, name.Pos()),
				}
			}
		}

	case token.VAR:
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			explicitType := ""
			if vs.Type != nil {
				explicitType = renderExpr(fset, vs.Type)
			}
			for i, name := range vs.Names {
				if !ast.IsExported(name.Name) {
					continue
				}
				typ := explicitType
				if typ == "" && i < len(vs.Values) {
					typ = inferConstExprType(vs.Values[i])
				}
				snap.Vars[name.Name] = ValueDecl{
					Name: name.Name,
					Type: typ,
					Pos:  toPos(fset, name.Pos()),
				}
			}
		}
	}
}

func extractStructFields(fset *token.FileSet, st *ast.StructType) map[string]string {
	fields := make(map[string]string)
	if st.Fields == nil {
		return fields
	}
	for _, f := range st.Fields.List {
		tStr := renderExpr(fset, f.Type)
		if len(f.Names) == 0 {
			// Embedded field.
			name, exported := receiverTypeName(f.Type)
			if exported {
				fields[name] = tStr
			}
			continue
		}
		for _, n := range f.Names {
			if ast.IsExported(n.Name) {
				fields[n.Name] = tStr
			}
		}
	}
	return fields
}

func extractInterfaceMembers(fset *token.FileSet, it *ast.InterfaceType) (map[string]string, map[string]bool) {
	methods := make(map[string]string)
	embeds := make(map[string]bool)
	if it.Methods == nil {
		return methods, embeds
	}
	for _, m := range it.Methods.List {
		if len(m.Names) == 0 {
			embeds[renderExpr(fset, m.Type)] = true
			continue
		}
		sig := renderExpr(fset, m.Type)
		if ft, ok := m.Type.(*ast.FuncType); ok {
			sig = canonicalFuncType(fset, ft)
		}
		for _, n := range m.Names {
			methods[n.Name] = sig
		}
	}
	return methods, embeds
}

func canonicalFuncType(fset *token.FileSet, ft *ast.FuncType) string {
	if ft == nil {
		return "func()"
	}
	var b strings.Builder
	b.WriteString("func")
	if ft.TypeParams != nil && len(ft.TypeParams.List) > 0 {
		b.WriteByte('[')
		b.WriteString(canonicalFieldList(fset, ft.TypeParams))
		b.WriteByte(']')
	}
	b.WriteByte('(')
	b.WriteString(canonicalFieldList(fset, ft.Params))
	b.WriteByte(')')
	if ft.Results != nil && len(ft.Results.List) > 0 {
		res := canonicalFieldList(fset, ft.Results)
		if len(ft.Results.List) > 1 || (len(ft.Results.List) == 1 && len(ft.Results.List[0].Names) > 1) {
			b.WriteString(" (")
			b.WriteString(res)
			b.WriteByte(')')
		} else {
			b.WriteByte(' ')
			b.WriteString(res)
		}
	}
	return b.String()
}

// canonicalFieldList renders parameter/result types without parameter names so
// renaming a parameter (non-breaking in Go) produces zero diff.
func canonicalFieldList(fset *token.FileSet, fl *ast.FieldList) string {
	if fl == nil {
		return ""
	}
	var parts []string
	for _, f := range fl.List {
		tStr := renderExpr(fset, f.Type)
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			parts = append(parts, tStr)
		}
	}
	return strings.Join(parts, ", ")
}

func receiverTypeName(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.StarExpr:
		name, exp := receiverTypeName(x.X)
		return "*" + name, exp
	case *ast.IndexExpr:
		return receiverTypeName(x.X)
	case *ast.IndexListExpr:
		return receiverTypeName(x.X)
	case *ast.Ident:
		return x.Name, ast.IsExported(x.Name)
	case *ast.SelectorExpr:
		return x.Sel.Name, ast.IsExported(x.Sel.Name)
	}
	return "", false
}

func inferConstExprType(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		switch x.Kind {
		case token.INT:
			return "untyped int"
		case token.FLOAT:
			return "untyped float"
		case token.STRING:
			return "untyped string"
		case token.CHAR:
			return "untyped rune"
		}
	case *ast.Ident:
		if x.Name == "true" || x.Name == "false" {
			return "untyped bool"
		}
		if x.Name == "iota" {
			return "untyped int"
		}
	case *ast.UnaryExpr:
		return inferConstExprType(x.X)
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func renderExpr(fset *token.FileSet, e ast.Expr) string {
	if e == nil {
		return ""
	}
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, e); err != nil {
		return ""
	}
	return buf.String()
}

func toPos(fset *token.FileSet, p token.Pos) SymbolPos {
	pos := fset.Position(p)
	return SymbolPos{File: pos.Filename, Line: pos.Line, Col: pos.Column}
}
