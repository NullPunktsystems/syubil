// SPDX-License-Identifier: Apache-2.0

package logiccheck

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strings"
	"unicode"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// ---------------------------------------------------------------------------
// 1. Non-Exhaustive Switch Over Typed Iota Enums
// ---------------------------------------------------------------------------

type enumDef struct {
	typeName string
	variants []string
}

func checkEnumExhaustiveness(fset *token.FileSet, pkgName string, files []*ast.File) []report.Finding {
	enums := make(map[string]*enumDef)
	constToEnum := make(map[string]string)

	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			hasIota := false
			currentType := ""
			var groupConsts []struct {
				name string
				typ  string
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if vs.Type != nil {
					currentType = typeBaseName(vs.Type)
				}
				for _, v := range vs.Values {
					if exprContainsIdent(v, "iota") {
						hasIota = true
					}
				}
				if currentType == "" {
					continue
				}
				for _, nm := range vs.Names {
					if nm.Name == "_" {
						continue
					}
					groupConsts = append(groupConsts, struct {
						name string
						typ  string
					}{name: nm.Name, typ: currentType})
				}
			}
			if !hasIota || len(groupConsts) < 3 {
				continue
			}
			for _, gc := range groupConsts {
				if isEnumSentinelName(gc.name) {
					continue
				}
				ed := enums[gc.typ]
				if ed == nil {
					ed = &enumDef{typeName: gc.typ}
					enums[gc.typ] = ed
				}
				ed.variants = append(ed.variants, gc.name)
				constToEnum[gc.name] = gc.typ
			}
		}
	}

	if len(enums) == 0 {
		return nil
	}

	var out []report.Finding
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnName := funcDisplayName(fn)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sw, ok := n.(*ast.SwitchStmt)
				if !ok || sw.Body == nil || sw.Tag == nil {
					return true
				}
				hasDefault := false
				matchedEnum := ""
				matchedCount := 0
				covered := make(map[string]bool)

				for _, st := range sw.Body.List {
					cc, ok := st.(*ast.CaseClause)
					if !ok {
						continue
					}
					if len(cc.List) == 0 {
						hasDefault = true
						break
					}
					for _, expr := range cc.List {
						id, ok := expr.(*ast.Ident)
						if !ok {
							continue
						}
						if enumTyp, ok := constToEnum[id.Name]; ok {
							if matchedEnum == "" {
								matchedEnum = enumTyp
							}
							if matchedEnum == enumTyp {
								covered[id.Name] = true
								matchedCount++
							}
						}
					}
				}

				if hasDefault || matchedEnum == "" || matchedCount < 2 {
					return true
				}
				ed := enums[matchedEnum]
				if ed == nil || len(ed.variants) < 3 {
					return true
				}
				var missing []string
				for _, v := range ed.variants {
					if !covered[v] {
						missing = append(missing, v)
					}
				}
				if len(missing) > 0 {
					sort.Strings(missing)
					out = append(out, makeFinding(fset, pkgName, fnName, sw.Pos(), kindNonExhaustiveEnum,
						report.StatusWarning, report.SeverityWarning,
						fmt.Sprintf("non-exhaustive switch on enum %s: missing %s (no default case)",
							ed.typeName, strings.Join(missing, ", ")),
						fmt.Sprintf("Handle the remaining %s variants (%s) or add an explicit default case.",
							ed.typeName, strings.Join(missing, ", "))))
				}
				return true
			})
		}
	}
	return out
}

func isEnumSentinelName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, "count") ||
		strings.HasSuffix(lower, "max") ||
		strings.HasSuffix(lower, "sentinel") ||
		strings.HasPrefix(lower, "max") ||
		strings.HasPrefix(lower, "num")
}

func exprContainsIdent(e ast.Expr, name string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

// ---------------------------------------------------------------------------
// 2. Lost Value-Receiver Field Mutation
// ---------------------------------------------------------------------------

func checkLostReceiverMutations(fset *token.FileSet, pkgName string, files []*ast.File) []report.Finding {
	// Collect struct type names in the package so we only flag value-receiver structs.
	structTypes := make(map[string]bool)
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if _, ok := ts.Type.(*ast.StructType); ok {
					structTypes[ts.Name.Name] = true
				}
			}
		}
	}

	var out []report.Finding
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Recv == nil || len(fn.Recv.List) == 0 {
				continue
			}
			recvField := fn.Recv.List[0]
			// Must be a value receiver (not *T).
			if _, isPtr := recvField.Type.(*ast.StarExpr); isPtr {
				continue
			}
			typName := typeBaseName(recvField.Type)
			if !structTypes[typName] || len(recvField.Names) == 0 {
				continue
			}
			rvar := recvField.Names[0].Name
			if rvar == "" || rvar == "_" {
				continue
			}

			// If the method returns the receiver (builder/immutable update pattern) or
			// passes rvar out via return/address, mutation is not lost.
			if receiverReturnedOrEscapes(fn.Body, rvar) {
				continue
			}

			// Look for direct mutations to rvar.<field>.
			var firstMutPos token.Pos
			var mutField string
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if firstMutPos.IsValid() {
					return false
				}
				switch s := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range s.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok {
							if id, ok := sel.X.(*ast.Ident); ok && id.Name == rvar {
								firstMutPos = s.Pos()
								mutField = sel.Sel.Name
								return false
							}
						}
					}
				case *ast.IncDecStmt:
					if sel, ok := s.X.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == rvar {
							firstMutPos = s.Pos()
							mutField = sel.Sel.Name
							return false
						}
					}
				}
				return true
			})

			if firstMutPos.IsValid() {
				fnName := funcDisplayName(fn)
				out = append(out, makeFinding(fset, pkgName, fnName, firstMutPos, kindLostReceiverMutation,
					report.StatusFailed, report.SeverityError,
					fmt.Sprintf("mutation to %s.%s on value receiver (%s %s) is lost on return", rvar, mutField, rvar, typName),
					fmt.Sprintf("Use a pointer receiver (%s *%s) or return the modified %s.", rvar, typName, typName)))
			}
		}
	}
	return out
}

func receiverReturnedOrEscapes(body *ast.BlockStmt, rvar string) bool {
	escapes := false
	ast.Inspect(body, func(n ast.Node) bool {
		if escapes {
			return false
		}
		switch x := n.(type) {
		case *ast.ReturnStmt:
			for _, res := range x.Results {
				if exprContainsIdent(res, rvar) {
					escapes = true
					return false
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if id, ok := x.X.(*ast.Ident); ok && id.Name == rvar {
					escapes = true
					return false
				}
			}
		}
		return true
	})
	return escapes
}

// ---------------------------------------------------------------------------
// 3. Unwritten (Always-Zero) or Unread Fields on Unexported Structs
// ---------------------------------------------------------------------------

type fieldUsage struct {
	pos      token.Pos
	reads    int
	writes   int
	addrOf   bool
	hasTags  bool
	zeroInit bool // true for sync.Mutex, sync.Once, bytes.Buffer, atomic.*, etc.
}

type structUsage struct {
	name          string
	fields        map[string]*fieldUsage
	hasUnkeyedLit bool
	hasAnyTag     bool
	escapedByAddr bool
	instantiated  bool
}

func checkDeadStructFields(fset *token.FileSet, pkgName string, files []*ast.File) []report.Finding {
	structs := make(map[string]*structUsage)

	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.TYPE {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || isExported(ts.Name.Name) {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok || st.Fields == nil {
					continue
				}
				su := &structUsage{
					name:   ts.Name.Name,
					fields: make(map[string]*fieldUsage),
				}
				for _, fld := range st.Fields.List {
					if len(fld.Names) == 0 {
						continue // embedded field
					}
					tagged := fld.Tag != nil && strings.TrimSpace(fld.Tag.Value) != ""
					if tagged {
						su.hasAnyTag = true
					}
					zeroOK := isZeroUsableFieldType(typeBaseName(fld.Type))
					for _, nm := range fld.Names {
						if nm.Name == "_" || isExported(nm.Name) {
							continue
						}
						su.fields[nm.Name] = &fieldUsage{
							pos:      nm.Pos(),
							hasTags:  tagged,
							zeroInit: zeroOK,
						}
					}
				}
				if len(su.fields) > 0 {
					structs[su.name] = su
				}
			}
		}
	}

	if len(structs) == 0 {
		return nil
	}

	// Track composite literals, reads, writes, and address-of per struct field.
	for _, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				varTypes := collectLocalStructVarTypes(d, structs)
				trackStructUsageInBody(d.Body, varTypes, structs)
			case *ast.GenDecl:
				if d.Tok == token.VAR {
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, val := range vs.Values {
							trackCompositeLitsInExpr(val, structs)
						}
					}
				}
			}
		}
	}

	var out []report.Finding
	structNames := make([]string, 0, len(structs))
	for name := range structs {
		structNames = append(structNames, name)
	}
	sort.Strings(structNames)

	for _, sname := range structNames {
		su := structs[sname]
		if !su.instantiated || su.hasUnkeyedLit || su.hasAnyTag || su.escapedByAddr {
			continue
		}
		fnames := make([]string, 0, len(su.fields))
		for fn := range su.fields {
			fnames = append(fnames, fn)
		}
		sort.Strings(fnames)

		for _, fname := range fnames {
			fu := su.fields[fname]
			if fu.hasTags || fu.addrOf {
				continue
			}
			if fu.writes > 0 && fu.reads == 0 {
				out = append(out, makeFinding(fset, pkgName, "", fu.pos, kindDeadStructField,
					report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("field %s.%s is written (%d times) but never read", sname, fname, fu.writes),
					fmt.Sprintf("Remove dead field %s.%s or read it where intended.", sname, fname)))
			} else if fu.reads > 0 && fu.writes == 0 && !fu.zeroInit {
				out = append(out, makeFinding(fset, pkgName, "", fu.pos, kindDeadStructField,
					report.StatusWarning, report.SeverityWarning,
					fmt.Sprintf("field %s.%s is read (%d times) but never written (always zero value)", sname, fname, fu.reads),
					fmt.Sprintf("Initialize %s.%s or remove it if always zero.", sname, fname)))
			}
		}
	}

	return out
}

func collectLocalStructVarTypes(fn *ast.FuncDecl, structs map[string]*structUsage) map[string]string {
	vt := make(map[string]string)
	if fn.Recv != nil {
		for _, r := range fn.Recv.List {
			tn := typeBaseName(r.Type)
			if structs[tn] != nil {
				structs[tn].instantiated = true
				for _, nm := range r.Names {
					vt[nm.Name] = tn
				}
			}
		}
	}
	if fn.Type != nil && fn.Type.Params != nil {
		for _, p := range fn.Type.Params.List {
			tn := typeBaseName(p.Type)
			if structs[tn] != nil {
				structs[tn].instantiated = true
				for _, nm := range p.Names {
					vt[nm.Name] = tn
				}
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ValueSpec:
			tn := typeBaseName(x.Type)
			if structs[tn] != nil {
				structs[tn].instantiated = true
				for _, nm := range x.Names {
					vt[nm.Name] = tn
				}
			}
		case *ast.AssignStmt:
			for i, rhs := range x.Rhs {
				if i >= len(x.Lhs) {
					continue
				}
				id, ok := x.Lhs[i].(*ast.Ident)
				if !ok {
					continue
				}
				if tn := compositeLitTypeName(rhs); tn != "" && structs[tn] != nil {
					vt[id.Name] = tn
				}
			}
		}
		return true
	})
	return vt
}

func compositeLitTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.CompositeLit:
		return typeBaseName(x.Type)
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return compositeLitTypeName(x.X)
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
			return typeBaseName(x.Args[0])
		}
	}
	return ""
}

func trackStructUsageInBody(body *ast.BlockStmt, varTypes map[string]string, structs map[string]*structUsage) {
	// Mark LHS expressions of assignments/inc-dec so we don't double-count writes as reads.
	writeNodes := make(map[*ast.SelectorExpr]bool)
	addrNodes := make(map[*ast.SelectorExpr]bool)

	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			// Detect pointer-to-struct passed to Unmarshal/Decode/Read/Scan.
			if isDecodeLikeCall(x) {
				for _, arg := range x.Args {
					if su := structFromArg(arg, varTypes, structs); su != nil {
						su.escapedByAddr = true
					}
				}
			}
		case *ast.CompositeLit:
			// Handle slice/map composite literals containing unkeyed element literals: []myStruct{{a, b}}.
			if at, ok := x.Type.(*ast.ArrayType); ok {
				if su := structs[typeBaseName(at.Elt)]; su != nil {
					su.instantiated = true
					for _, elt := range x.Elts {
						if inner, ok := elt.(*ast.CompositeLit); ok {
							recordCompositeLitElts(inner, su)
						}
					}
				}
			}
			tn := typeBaseName(x.Type)
			su := structs[tn]
			if su == nil {
				return true
			}
			su.instantiated = true
			recordCompositeLitElts(x, su)
		case *ast.AssignStmt:
			for _, lhs := range x.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok {
					matched := false
					if id, ok := sel.X.(*ast.Ident); ok {
						if su := structs[varTypes[id.Name]]; su != nil {
							if fu := su.fields[sel.Sel.Name]; fu != nil {
								fu.writes++
								if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
									fu.reads++
								}
								writeNodes[sel] = true
								matched = true
							}
						}
					}
					if !matched {
						// Conservative fallback for writes through untracked expressions
						// (e.g., return values, nested selectors a.b.field = v, slice[i].field = v).
						for _, su := range structs {
							if fu := su.fields[sel.Sel.Name]; fu != nil {
								fu.writes++
								if x.Tok != token.ASSIGN && x.Tok != token.DEFINE {
									fu.reads++
								}
								writeNodes[sel] = true
							}
						}
					}
				}
			}
		case *ast.IncDecStmt:
			if sel, ok := x.X.(*ast.SelectorExpr); ok {
				matched := false
				if id, ok := sel.X.(*ast.Ident); ok {
					if su := structs[varTypes[id.Name]]; su != nil {
						if fu := su.fields[sel.Sel.Name]; fu != nil {
							fu.writes++
							fu.reads++
							writeNodes[sel] = true
							matched = true
						}
					}
				}
				if !matched {
					for _, su := range structs {
						if fu := su.fields[sel.Sel.Name]; fu != nil {
							fu.writes++
							fu.reads++
							writeNodes[sel] = true
						}
					}
				}
			}
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				if id, ok := x.X.(*ast.Ident); ok {
					if su := structs[varTypes[id.Name]]; su != nil {
						su.escapedByAddr = true
					}
				}
				if sel, ok := x.X.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok {
						if su := structs[varTypes[id.Name]]; su != nil {
							if fu := su.fields[sel.Sel.Name]; fu != nil {
								fu.addrOf = true
								addrNodes[sel] = true
							}
						}
					}
				}
			}
		}
		return true
	})

	// Second pass for reads (including indirect selectors like items[i].field or a.b.field).
	ast.Inspect(body, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || writeNodes[sel] || addrNodes[sel] {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok {
			if su := structs[varTypes[id.Name]]; su != nil {
				if fu := su.fields[sel.Sel.Name]; fu != nil {
					fu.reads++
					return true
				}
			}
		}
		// Conservative fallback: any untracked selector expression `.field` in the package
		// (e.g., slice[i].field, m[k].field, outer.inner.field) counts as a read so we do not
		// report false-positive unread fields on structs stored in collections.
		for _, su := range structs {
			if fu := su.fields[sel.Sel.Name]; fu != nil {
				fu.reads++
			}
		}
		return true
	})
}

func isZeroUsableFieldType(tn string) bool {
	switch tn {
	case "Mutex", "RWMutex", "Once", "WaitGroup", "Cond", "Pool", "Map",
		"Buffer", "Builder", "Int32", "Int64", "Uint32", "Uint64", "Bool", "Pointer", "Value":
		return true
	}
	return false
}

func trackCompositeLitsInExpr(expr ast.Expr, structs map[string]*structUsage) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if at, ok := cl.Type.(*ast.ArrayType); ok {
			if su := structs[typeBaseName(at.Elt)]; su != nil {
				su.instantiated = true
				for _, elt := range cl.Elts {
					if inner, ok := elt.(*ast.CompositeLit); ok {
						recordCompositeLitElts(inner, su)
					}
				}
			}
		}
		if mt, ok := cl.Type.(*ast.MapType); ok {
			if su := structs[typeBaseName(mt.Value)]; su != nil {
				su.instantiated = true
				for _, elt := range cl.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						if inner, ok := kv.Value.(*ast.CompositeLit); ok {
							recordCompositeLitElts(inner, su)
						}
					}
				}
			}
		}
		if su := structs[typeBaseName(cl.Type)]; su != nil {
			su.instantiated = true
			recordCompositeLitElts(cl, su)
		}
		return true
	})
}

func recordCompositeLitElts(cl *ast.CompositeLit, su *structUsage) {
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if keyID, ok := kv.Key.(*ast.Ident); ok {
				if fu := su.fields[keyID.Name]; fu != nil {
					fu.writes++
				}
			}
		} else {
			su.hasUnkeyedLit = true
		}
	}
}

func isDecodeLikeCall(ce *ast.CallExpr) bool {
	sel, ok := ce.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Unmarshal", "UnmarshalJSON", "UnmarshalText", "UnmarshalBinary",
		"Decode", "Read", "Scan", "Fscan", "Sscanf", "Fill":
		return true
	}
	return false
}

func structFromArg(arg ast.Expr, varTypes map[string]string, structs map[string]*structUsage) *structUsage {
	switch x := arg.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return structFromArg(x.X, varTypes, structs)
		}
	case *ast.Ident:
		return structs[varTypes[x.Name]]
	case *ast.CompositeLit:
		return structs[typeBaseName(x.Type)]
	}
	return nil
}

func isExported(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}
