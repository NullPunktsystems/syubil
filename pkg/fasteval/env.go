// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"go/ast"
	"go/token"
	"path"
	"strconv"
)

// PackageEnv holds the indexed AST declarations for a single Go package.
type PackageEnv struct {
	PkgName   string
	Funcs     map[string]*ast.FuncDecl
	Methods   map[string]map[string]*ast.FuncDecl // recvType -> methodName -> decl
	Structs          map[string][]string            // structName -> field names in order
	StructFieldTypes map[string]map[string]ast.Expr // structName -> fieldName -> type expr
	Imports   map[string]string                   // alias -> import path
	Consts    map[string]Value
	Vars      map[string]ast.Expr // lazy-evaluated package-level vars
	VarCache  map[string]Value
}

// NewPackageEnv indexes all functions, methods, structs, imports, and constants
// across a package's non-test AST files.
func NewPackageEnv(pkgName string, files []*ast.File) *PackageEnv {
	env := &PackageEnv{
		PkgName:  pkgName,
		Funcs:    make(map[string]*ast.FuncDecl),
		Methods:  make(map[string]map[string]*ast.FuncDecl),
		Structs:          make(map[string][]string),
		StructFieldTypes: make(map[string]map[string]ast.Expr),
		Imports:  make(map[string]string),
		Consts:   make(map[string]Value),
		Vars:     make(map[string]ast.Expr),
		VarCache: make(map[string]Value),
	}

	var constDecls []*ast.GenDecl
	for _, f := range files {
		if f == nil {
			continue
		}
		if env.PkgName == "" && f.Name != nil {
			env.PkgName = f.Name.Name
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			alias := path.Base(p)
			if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
				alias = imp.Name.Name
			}
			env.Imports[alias] = p
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil || d.Name == nil {
					continue
				}
				if d.Recv == nil || len(d.Recv.List) == 0 {
					env.Funcs[d.Name.Name] = d
				} else {
					rt := baseTypeName(d.Recv.List[0].Type)
					if rt != "" {
						if env.Methods[rt] == nil {
							env.Methods[rt] = make(map[string]*ast.FuncDecl)
						}
						env.Methods[rt][d.Name.Name] = d
					}
				}
			case *ast.GenDecl:
				switch d.Tok {
				case token.TYPE:
					for _, sp := range d.Specs {
						ts, ok := sp.(*ast.TypeSpec)
						if !ok {
							continue
						}
						if st, ok := ts.Type.(*ast.StructType); ok && st.Fields != nil {
							var fields []string
							ftypes := make(map[string]ast.Expr)
							for _, fld := range st.Fields.List {
								for _, nm := range fld.Names {
									fields = append(fields, nm.Name)
									ftypes[nm.Name] = fld.Type
								}
							}
							env.Structs[ts.Name.Name] = fields
							env.StructFieldTypes[ts.Name.Name] = ftypes
						}
					}
				case token.CONST:
					constDecls = append(constDecls, d)
				case token.VAR:
					for _, sp := range d.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, nm := range vs.Names {
							if i < len(vs.Values) {
								env.Vars[nm.Name] = vs.Values[i]
							}
						}
					}
				}
			}
		}
	}

	// Evaluate package-level consts (including iota).
	ev := newEvaluator(env, DefaultOptions())
	for _, cd := range constDecls {
		var prevExprs []ast.Expr
		for iotaVal, sp := range cd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			exprs := vs.Values
			if len(exprs) == 0 {
				exprs = prevExprs
			} else {
				prevExprs = exprs
			}
			ev.pushScope()
			ev.define("iota", intVal(int64(iotaVal)))
			for i, nm := range vs.Names {
				if nm.Name == "_" {
					continue
				}
				if i < len(exprs) {
					if v, err := ev.evalExpr(exprs[i]); err == nil {
						env.Consts[nm.Name] = v
					}
				}
			}
			ev.popScope()
		}
	}

	return env
}

