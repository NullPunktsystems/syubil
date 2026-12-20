package fastparse

import (
	"go/ast"
	"go/token"
	"strings"
)

// SyntaxFlags is a 64-bit bitmask summarizing AST constructs present in a Go
// source file or package. Computed in a single parallel pass during parsing so
// downstream analyzers can skip irrelevant files in ~1 ns with zero allocations.
type SyntaxFlags uint64

const (
	SynLoop SyntaxFlags = 1 << iota // for / range loop
	SynDefer                        // defer statement
	SynGoStmt                       // go statement
	SynSelect                       // select statement
	SynChan                         // chan type or send statement
	SynMap                          // map type
	SynSliceIndex                   // index or slice expression
	SynTypeAssert                   // type assertion or type switch
	SynFloat                        // float literal or float32/float64 ident
	SynDiv                          // / or % binary or assign op
	SynStructLit                    // composite literal
	SynJSONTag                      // struct field tag with json: or yaml:
	SynReturnErr                    // function returning error
	SynSwitch                       // switch or type switch statement
	SynClosure                      // function literal
	SynCompare                      // ==, !=, <, <=, >, >=
	SynCopy                         // call to builtin copy
	SynAppend                       // call to builtin append
	SynRecover                      // call to builtin recover
	SynSyubilSpec                   // //syubil:, //prove:, or //@ comment directive
	SynIf                           // if statement
	SynPtr                          // pointer/deref (*T / *x) or &x
	SynCall                         // any function/method call
	SynStructDecl                   // struct type declaration
	SynIota                         // iota identifier in const spec
	SynLock                         // .Lock / .RLock / .Unlock / .RUnlock selector
	SynClose                        // .Close / .Release / .Stop / .Cancel / .Shutdown / .Free selector
)

// Has reports whether any bit in mask is set.
func (f SyntaxFlags) Has(mask SyntaxFlags) bool {
	return f&mask != 0
}

// HasAll reports whether every bit in mask is set.
func (f SyntaxFlags) HasAll(mask SyntaxFlags) bool {
	return f&mask == mask
}

// FuncFact summarizes a top-level function or method declaration.
type FuncFact struct {
	Name         string
	RecvType     string
	Exported     bool
	HasBody      bool
	NumParams    int
	NumResults   int
	ReturnsError bool
	Decl         *ast.FuncDecl
}

// CallFact records a call expression site without allocating concatenated names.
type CallFact struct {
	Qualifier string // receiver/package ident if simple SelectorExpr, else ""
	Name      string // function or method name
	Pos       token.Pos
}

// TypeFact summarizes a type declaration.
type TypeFact struct {
	Name     string
	Kind     string // "struct", "interface", "alias", "other"
	Exported bool
	Spec     *ast.TypeSpec
}

// ConstFact summarizes a constant declaration.
type ConstFact struct {
	Name     string
	TypeName string
	HasIota  bool
}

// FileFacts holds single-pass pre-indexed structural facts for one Go source file.
type FileFacts struct {
	FilePath       string
	Syntax         SyntaxFlags
	Imports        []string
	Funcs          []FuncFact
	Calls          []CallFact
	Types          []TypeFact
	Consts         []ConstFact
	SyubilComments []string
}

// ExtractSyntaxFlags computes only the 64-bit SyntaxFlags bitmask for file
// without allocating FileFacts slices (Funcs, Calls, Types, Consts).
func ExtractSyntaxFlags(file *ast.File) SyntaxFlags {
	if file == nil {
		return 0
	}
	var syn SyntaxFlags
	for _, cg := range file.Comments {
		if cg == nil {
			continue
		}
		for _, c := range cg.List {
			txt := c.Text
			if strings.HasPrefix(txt, "//syubil:") || strings.HasPrefix(txt, "//prove:") || strings.HasPrefix(txt, "//@") {
				syn |= SynSyubilSpec
				break
			}
		}
		if syn&SynSyubilSpec != 0 {
			break
		}
	}
	for _, decl := range file.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok && returnsError(fd.Type.Results) {
			syn |= SynReturnErr
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			syn |= SynLoop
		case *ast.DeferStmt:
			syn |= SynDefer
		case *ast.GoStmt:
			syn |= SynGoStmt
		case *ast.SelectStmt:
			syn |= SynSelect
		case *ast.ChanType, *ast.SendStmt:
			syn |= SynChan
		case *ast.MapType:
			syn |= SynMap
		case *ast.IndexExpr, *ast.IndexListExpr, *ast.SliceExpr:
			syn |= SynSliceIndex
		case *ast.TypeAssertExpr:
			syn |= SynTypeAssert
		case *ast.TypeSwitchStmt:
			syn |= SynTypeAssert | SynSwitch
		case *ast.SwitchStmt:
			syn |= SynSwitch
		case *ast.IfStmt:
			syn |= SynIf
		case *ast.FuncLit:
			syn |= SynClosure
			if returnsError(x.Type.Results) {
				syn |= SynReturnErr
			}
		case *ast.CompositeLit:
			syn |= SynStructLit
		case *ast.StarExpr:
			syn |= SynPtr
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				syn |= SynPtr
			} else if x.Op == token.ARROW {
				syn |= SynChan
			}
		case *ast.BasicLit:
			if x.Kind == token.FLOAT {
				syn |= SynFloat
			}
		case *ast.Ident:
			switch x.Name {
			case "float32", "float64":
				syn |= SynFloat
			case "iota":
				syn |= SynIota
			}
		case *ast.BinaryExpr:
			switch x.Op {
			case token.QUO, token.REM:
				syn |= SynDiv
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				syn |= SynCompare
			}
		case *ast.AssignStmt:
			if x.Tok == token.QUO_ASSIGN || x.Tok == token.REM_ASSIGN {
				syn |= SynDiv
			}
		case *ast.StructType:
			syn |= SynStructDecl
			if x.Fields != nil {
				for _, fld := range x.Fields.List {
					if fld.Tag != nil {
						v := fld.Tag.Value
						if strings.Contains(v, "json:") || strings.Contains(v, "yaml:") {
							syn |= SynJSONTag
						}
					}
				}
			}
		case *ast.SelectorExpr:
			if x.Sel != nil {
				switch x.Sel.Name {
				case "Lock", "RLock", "Unlock", "RUnlock":
					syn |= SynLock
				case "Close", "Release", "Stop", "Cancel", "Shutdown", "Free":
					syn |= SynClose
				}
			}
		case *ast.CallExpr:
			syn |= SynCall
			if fn, ok := x.Fun.(*ast.Ident); ok {
				switch fn.Name {
				case "copy":
					syn |= SynCopy
				case "append":
					syn |= SynAppend
				case "recover":
					syn |= SynRecover
				}
			}
		}
		return true
	})
	return syn
}

// ExtractSyntaxAndFacts performs a single AST pass over file to compute its
// SyntaxFlags bitmask and pre-indexed FileFacts.
func ExtractSyntaxAndFacts(file *ast.File, filePath string) (SyntaxFlags, FileFacts) {
	facts := FileFacts{FilePath: filePath}
	if file == nil {
		return 0, facts
	}

	var syn SyntaxFlags

	// 1. Imports (zero extra walk).
	if len(file.Imports) > 0 {
		facts.Imports = make([]string, 0, len(file.Imports))
		for _, imp := range file.Imports {
			if imp == nil || imp.Path == nil {
				continue
			}
			raw := imp.Path.Value
			if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '`') {
				raw = raw[1 : len(raw)-1]
			}
			facts.Imports = append(facts.Imports, raw)
		}
	}

	// 2. Comments for //syubil:, //prove:, //@ directives.
	for _, cg := range file.Comments {
		if cg == nil {
			continue
		}
		for _, c := range cg.List {
			txt := c.Text
			if strings.HasPrefix(txt, "//syubil:") || strings.HasPrefix(txt, "//prove:") || strings.HasPrefix(txt, "//@") {
				syn |= SynSyubilSpec
				facts.SyubilComments = append(facts.SyubilComments, txt)
			}
		}
	}

	// 3. Top-level declarations (Funcs, Types, Consts).
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			ff := FuncFact{
				Name:       d.Name.Name,
				Exported:   d.Name.IsExported(),
				HasBody:    d.Body != nil,
				NumParams:  countFieldList(d.Type.Params),
				NumResults: countFieldList(d.Type.Results),
				Decl:       d,
			}
			if d.Recv != nil && len(d.Recv.List) > 0 {
				ff.RecvType = recvTypeName(d.Recv.List[0].Type)
			}
			if returnsError(d.Type.Results) {
				ff.ReturnsError = true
				syn |= SynReturnErr
			}
			facts.Funcs = append(facts.Funcs, ff)

		case *ast.GenDecl:
			switch d.Tok {
			case token.TYPE:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || ts.Name == nil {
						continue
					}
					kind := "other"
					if ts.Assign.IsValid() {
						kind = "alias"
					} else {
						switch ts.Type.(type) {
						case *ast.StructType:
							kind = "struct"
						case *ast.InterfaceType:
							kind = "interface"
						}
					}
					facts.Types = append(facts.Types, TypeFact{
						Name:     ts.Name.Name,
						Kind:     kind,
						Exported: ts.Name.IsExported(),
						Spec:     ts,
					})
				}
			case token.CONST:
				var lastType string
				var lastHasIota bool
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					if vs.Type != nil {
						lastType = exprIdentName(vs.Type)
					}
					if len(vs.Values) > 0 {
						lastHasIota = exprContainsIota(vs.Values)
					}
					if lastHasIota {
						syn |= SynIota
					}
					for _, name := range vs.Names {
						if name == nil || name.Name == "_" {
							continue
						}
						facts.Consts = append(facts.Consts, ConstFact{
							Name:     name.Name,
							TypeName: lastType,
							HasIota:  lastHasIota,
						})
					}
				}
			}
		}
	}

	// 4. Single AST walk for SyntaxFlags + CallFacts.
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			syn |= SynLoop
		case *ast.DeferStmt:
			syn |= SynDefer
		case *ast.GoStmt:
			syn |= SynGoStmt
		case *ast.SelectStmt:
			syn |= SynSelect
		case *ast.ChanType, *ast.SendStmt:
			syn |= SynChan
		case *ast.MapType:
			syn |= SynMap
		case *ast.IndexExpr, *ast.IndexListExpr, *ast.SliceExpr:
			syn |= SynSliceIndex
		case *ast.TypeAssertExpr:
			syn |= SynTypeAssert
		case *ast.TypeSwitchStmt:
			syn |= SynTypeAssert | SynSwitch
		case *ast.SwitchStmt:
			syn |= SynSwitch
		case *ast.IfStmt:
			syn |= SynIf
		case *ast.FuncLit:
			syn |= SynClosure
			if returnsError(x.Type.Results) {
				syn |= SynReturnErr
			}
		case *ast.CompositeLit:
			syn |= SynStructLit
		case *ast.StarExpr:
			syn |= SynPtr
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				syn |= SynPtr
			} else if x.Op == token.ARROW {
				syn |= SynChan
			}
		case *ast.BasicLit:
			if x.Kind == token.FLOAT {
				syn |= SynFloat
			}
		case *ast.Ident:
			switch x.Name {
			case "float32", "float64":
				syn |= SynFloat
			case "iota":
				syn |= SynIota
			}
		case *ast.BinaryExpr:
			switch x.Op {
			case token.QUO, token.REM:
				syn |= SynDiv
			case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
				syn |= SynCompare
			}
		case *ast.AssignStmt:
			if x.Tok == token.QUO_ASSIGN || x.Tok == token.REM_ASSIGN {
				syn |= SynDiv
			}
		case *ast.StructType:
			syn |= SynStructDecl
			if x.Fields != nil {
				for _, fld := range x.Fields.List {
					if fld.Tag != nil {
						v := fld.Tag.Value
						if strings.Contains(v, "json:") || strings.Contains(v, "yaml:") {
							syn |= SynJSONTag
						}
					}
				}
			}
		case *ast.SelectorExpr:
			if x.Sel != nil {
				switch x.Sel.Name {
				case "Lock", "RLock", "Unlock", "RUnlock":
					syn |= SynLock
				case "Close", "Release", "Stop", "Cancel", "Shutdown", "Free":
					syn |= SynClose
				}
			}
		case *ast.CallExpr:
			syn |= SynCall
			switch fn := x.Fun.(type) {
			case *ast.Ident:
				switch fn.Name {
				case "copy":
					syn |= SynCopy
				case "append":
					syn |= SynAppend
				case "recover":
					syn |= SynRecover
				}
				facts.Calls = append(facts.Calls, CallFact{
					Name: fn.Name,
					Pos:  x.Pos(),
				})
			case *ast.SelectorExpr:
				if fn.Sel != nil {
					qual := ""
					if id, ok := fn.X.(*ast.Ident); ok {
						qual = id.Name
					}
					facts.Calls = append(facts.Calls, CallFact{
						Qualifier: qual,
						Name:      fn.Sel.Name,
						Pos:       x.Pos(),
					})
				}
			}
		}
		return true
	})

	facts.Syntax = syn
	return syn, facts
}

func countFieldList(fl *ast.FieldList) int {
	if fl == nil {
		return 0
	}
	n := 0
	for _, f := range fl.List {
		if len(f.Names) == 0 {
			n++
		} else {
			n += len(f.Names)
		}
	}
	return n
}

func recvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return recvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return recvTypeName(t.X)
	case *ast.IndexListExpr:
		return recvTypeName(t.X)
	default:
		return ""
	}
}

func exprIdentName(expr ast.Expr) string {
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func returnsError(results *ast.FieldList) bool {
	if results == nil {
		return false
	}
	for _, f := range results.List {
		if id, ok := f.Type.(*ast.Ident); ok && id.Name == "error" {
			return true
		}
	}
	return false
}

func exprContainsIota(exprs []ast.Expr) bool {
	found := false
	for _, e := range exprs {
		ast.Inspect(e, func(n ast.Node) bool {
			if found {
				return false
			}
			if id, ok := n.(*ast.Ident); ok && id.Name == "iota" {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}
