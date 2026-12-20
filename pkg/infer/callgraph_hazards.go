// SPDX-License-Identifier: Apache-2.0

package infer

import (
	"fmt"
	"go/ast"
	"go/token"
	"math"
	"sort"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

// CheckCallGraphHazards scans functions in files using the inferred SummaryTable
// to detect interprocedural nil-deref, div-by-zero, and nil-on-nil-error hazards
// without requiring //syubil:* annotations.
func CheckCallGraphHazards(fset *token.FileSet, pkgName string, files []*ast.File, table *SummaryTable) []Hazard {
	if table == nil || len(files) == 0 {
		return nil
	}
	var hazards []Hazard
	seen := make(map[string]bool)
	addHazard := func(h Hazard) {
		k := fmt.Sprintf("%s:%d:%d:%s:%s", h.File, h.Line, h.Col, h.RuleID, h.Message)
		if seen[k] {
			return
		}
		seen[k] = true
		hazards = append(hazards, h)
	}

	for _, f := range files {
		if f == nil {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			recv := funcRecvType(fd)
			fullName := fd.Name.Name
			if recv != "" {
				fullName = "(" + recv + ")." + fd.Name.Name
			}
			checkFuncCallGraphHazards(fset, pkgName, fullName, fd, table, addHazard)
		}
	}

	sort.SliceStable(hazards, func(i, j int) bool {
		a, b := hazards[i], hazards[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
	return hazards
}

type varNullState uint8

const (
	varNullUnknown varNullState = iota
	varNullNil
	varNullNonNil
	varNullMaybeNilOnNilErr
)

func checkFuncCallGraphHazards(
	fset *token.FileSet,
	pkgName, fnName string,
	fd *ast.FuncDecl,
	table *SummaryTable,
	addHazard func(Hazard),
) {
	nullState := make(map[string]varNullState)
	nullOrigin := make(map[string]string) // var -> callee key that may return nil, nil
	zeroVars := make(map[string]bool)     // var known to be 0
	nonZeroVars := make(map[string]bool)  // var known to be != 0
	localTypes := make(map[string]string)
	nilOnErrPair := make(map[string]string) // errVar -> primaryVar

	if fd.Recv != nil {
		for _, field := range fd.Recv.List {
			rt := typeBaseName(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" && rt != "" {
					localTypes[name.Name] = rt
				}
			}
		}
	}
	if fd.Type != nil && fd.Type.Params != nil {
		for _, field := range fd.Type.Params.List {
			tn := typeBaseName(field.Type)
			for _, name := range field.Names {
				if name.Name != "_" && tn != "" {
					localTypes[name.Name] = tn
				}
			}
		}
	}

	var walkStmts func(stmts []ast.Stmt, curNull map[string]varNullState, curZero, curNonZero map[string]bool)

	checkExpr := func(expr ast.Expr, curNull map[string]varNullState, curZero, curNonZero map[string]bool) {
		if expr == nil {
			return
		}
		ast.Inspect(expr, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			switch e := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := e.X.(*ast.Ident); ok {
					if curNull[id.Name] == varNullMaybeNilOnNilErr {
						p := fset.Position(e.Pos())
						origin := nullOrigin[id.Name]
						addHazard(Hazard{
							RuleID:     HazardNilDeref.RuleID(),
							Kind:       HazardNilDeref,
							Severity:   report.SeverityWarning,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("possible nil pointer dereference of %s (inferred via %s which may return nil, nil)", id.Name, origin),
							Suggestion: fmt.Sprintf("check `if %s == nil` before dereferencing", id.Name),
						})
					}
				}
			case *ast.StarExpr:
				if id, ok := e.X.(*ast.Ident); ok {
					if curNull[id.Name] == varNullMaybeNilOnNilErr {
						p := fset.Position(e.Pos())
						origin := nullOrigin[id.Name]
						addHazard(Hazard{
							RuleID:     HazardNilDeref.RuleID(),
							Kind:       HazardNilDeref,
							Severity:   report.SeverityWarning,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("possible nil pointer dereference of *%s (inferred via %s which may return nil, nil)", id.Name, origin),
							Suggestion: fmt.Sprintf("check `if %s == nil` before dereferencing", id.Name),
						})
					}
				}
			case *ast.CallExpr:
				callee := table.LookupCall(e, localTypes)
				if callee == nil {
					return true
				}
				// Check RequiresNonNilParams.
				for _, pIdx := range callee.RequiresNonNilParams {
					if pIdx >= len(e.Args) {
						continue
					}
					arg := e.Args[pIdx]
					argRisk := ""
					if isNilIdent(arg) {
						argRisk = "nil"
					} else if id, ok := arg.(*ast.Ident); ok {
						switch curNull[id.Name] {
						case varNullNil:
							argRisk = fmt.Sprintf("nil pointer %s", id.Name)
						case varNullMaybeNilOnNilErr:
							argRisk = fmt.Sprintf("potentially nil %s (from %s)", id.Name, nullOrigin[id.Name])
						}
					}
					if argRisk != "" {
						p := fset.Position(arg.Pos())
						chain := FormatParamChain(callee.Key, callee.NonNilParamChains[pIdx])
						addHazard(Hazard{
							RuleID:     HazardNilDeref.RuleID(),
							Kind:       HazardNilDeref,
							Severity:   report.SeverityError,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("passing %s to parameter %d unconditionally dereferenced (inferred via %s)", argRisk, pIdx, chain),
							Suggestion: "ensure argument is non-nil before calling " + callee.Function,
						})
					}
				}
				// Check RequiresNonZeroParams.
				for _, pIdx := range callee.RequiresNonZeroParams {
					if pIdx >= len(e.Args) {
						continue
					}
					arg := e.Args[pIdx]
					isZeroArg := false
					argLabel := ""
					if v, ok := floatLitValue(arg); ok && v == 0 {
						isZeroArg = true
						argLabel = "0"
					} else if id, ok := arg.(*ast.Ident); ok && curZero[id.Name] && !curNonZero[id.Name] {
						isZeroArg = true
						argLabel = "zero-valued " + id.Name
					}
					if isZeroArg {
						p := fset.Position(arg.Pos())
						chain := FormatParamChain(callee.Key, callee.NonZeroParamChains[pIdx])
						addHazard(Hazard{
							RuleID:     HazardDivZero.RuleID(),
							Kind:       HazardDivZero,
							Severity:   report.SeverityError,
							Package:    pkgName,
							Function:   fnName,
							File:       p.Filename,
							Line:       p.Line,
							Col:        p.Column,
							Message:    fmt.Sprintf("passing %s to divisor parameter %d (inferred via %s)", argLabel, pIdx, chain),
							Suggestion: "guard against zero before calling " + callee.Function,
						})
					}
				}
			}
			return true
		})
	}

	walkStmts = func(stmts []ast.Stmt, curNull map[string]varNullState, curZero, curNonZero map[string]bool) {
		for _, s := range stmts {
			switch st := s.(type) {
			case *ast.DeclStmt:
				if gd, ok := st.Decl.(*ast.GenDecl); ok {
					for _, sp := range gd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						k := classifyType(vs.Type)
						tn := typeBaseName(vs.Type)
						for i, name := range vs.Names {
							if name.Name == "_" {
								continue
							}
							if tn != "" {
								localTypes[name.Name] = tn
							}
							if i < len(vs.Values) {
								checkExpr(vs.Values[i], curNull, curZero, curNonZero)
								if isNilIdent(vs.Values[i]) {
									curNull[name.Name] = varNullNil
								} else if isExprGuaranteedNonNil(vs.Values[i], nil, table, localTypes) {
									curNull[name.Name] = varNullNonNil
								}
								if v, ok := floatLitValue(vs.Values[i]); ok {
									if v == 0 {
										curZero[name.Name] = true
										delete(curNonZero, name.Name)
									} else {
										delete(curZero, name.Name)
										curNonZero[name.Name] = true
									}
								}
							} else {
								if k == paramPointer {
									curNull[name.Name] = varNullNil
								} else if k == paramInt || k == paramFloat {
									curZero[name.Name] = true
								}
							}
						}
					}
				}
			case *ast.AssignStmt:
				for _, r := range st.Rhs {
					checkExpr(r, curNull, curZero, curNonZero)
				}
				if len(st.Lhs) == 1 && len(st.Rhs) == 1 {
					if lhsID, ok := st.Lhs[0].(*ast.Ident); ok && lhsID.Name != "_" {
						rhs := st.Rhs[0]
						if isNilIdent(rhs) {
							curNull[lhsID.Name] = varNullNil
						} else if isExprGuaranteedNonNil(rhs, nil, table, localTypes) {
							curNull[lhsID.Name] = varNullNonNil
						} else {
							curNull[lhsID.Name] = varNullUnknown
						}
						if v, ok := floatLitValue(rhs); ok {
							if v == 0 {
								curZero[lhsID.Name] = true
								delete(curNonZero, lhsID.Name)
							} else {
								delete(curZero, lhsID.Name)
								curNonZero[lhsID.Name] = true
							}
						} else {
							delete(curZero, lhsID.Name)
						}
						if tn := inferExprTypeName(rhs); tn != "" {
							localTypes[lhsID.Name] = tn
						}
					}
				} else if len(st.Lhs) == 2 && len(st.Rhs) == 1 {
					v0, ok0 := st.Lhs[0].(*ast.Ident)
					v1, ok1 := st.Lhs[1].(*ast.Ident)
					if ce, ok := st.Rhs[0].(*ast.CallExpr); ok {
						if callee := table.LookupCall(ce, localTypes); callee != nil {
							if ok0 && v0.Name != "_" {
								delete(curZero, v0.Name)
								if callee.MayReturnNilOnNilErr {
									curNull[v0.Name] = varNullMaybeNilOnNilErr
									nullOrigin[v0.Name] = callee.Key
								} else if callee.NilOnError && ok1 && v1.Name != "_" {
									nilOnErrPair[v1.Name] = v0.Name
									curNull[v0.Name] = varNullUnknown
								} else if containsInt(callee.NonNilReturns, 0) {
									curNull[v0.Name] = varNullNonNil
								} else {
									curNull[v0.Name] = varNullUnknown
								}
							}
						} else {
							if ok0 && v0.Name != "_" {
								curNull[v0.Name] = varNullUnknown
								delete(curZero, v0.Name)
							}
							if ok1 && v1.Name != "_" {
								curNull[v1.Name] = varNullUnknown
								delete(curZero, v1.Name)
							}
						}
					} else {
						if ok0 && v0.Name != "_" {
							curNull[v0.Name] = varNullUnknown
							delete(curZero, v0.Name)
						}
						if ok1 && v1.Name != "_" {
							curNull[v1.Name] = varNullUnknown
							delete(curZero, v1.Name)
						}
					}
				}
			case *ast.ExprStmt:
				checkExpr(st.X, curNull, curZero, curNonZero)
			case *ast.ReturnStmt:
				for _, r := range st.Results {
					checkExpr(r, curNull, curZero, curNonZero)
				}
			case *ast.IfStmt:
				if st.Init != nil {
					walkStmts([]ast.Stmt{st.Init}, curNull, curZero, curNonZero)
				}
				checkExpr(st.Cond, curNull, curZero, curNonZero)

				thenNull := cloneNullMap(curNull)
				thenZero := cloneBoolMap(curZero)
				thenNZ := cloneBoolMap(curNonZero)
				refineNullAndZeroCond(st.Cond, true, thenNull, thenZero, thenNZ, nilOnErrPair)

				elseNull := cloneNullMap(curNull)
				elseZero := cloneBoolMap(curZero)
				elseNZ := cloneBoolMap(curNonZero)
				refineNullAndZeroCond(st.Cond, false, elseNull, elseZero, elseNZ, nilOnErrPair)

				walkStmts(st.Body.List, thenNull, thenZero, thenNZ)
				if st.Else != nil {
					switch el := st.Else.(type) {
					case *ast.BlockStmt:
						walkStmts(el.List, elseNull, elseZero, elseNZ)
					case *ast.IfStmt:
						walkStmts([]ast.Stmt{el}, elseNull, elseZero, elseNZ)
					}
				}
				thenExits := blockAlwaysExits(st.Body)
				elseExits := false
				if el, ok := st.Else.(*ast.BlockStmt); ok && blockAlwaysExits(el) {
					elseExits = true
				}
				if thenExits && !elseExits {
					for k, v := range elseNull {
						curNull[k] = v
					}
					for k, v := range elseNZ {
						if v {
							curNonZero[k] = true
							delete(curZero, k)
						}
					}
				} else if elseExits && !thenExits {
					for k, v := range thenNull {
						curNull[k] = v
					}
					for k, v := range thenNZ {
						if v {
							curNonZero[k] = true
							delete(curZero, k)
						}
					}
				} else if !thenExits && !elseExits {
					for k := range curNull {
						tv, ev := thenNull[k], elseNull[k]
						if tv == ev {
							curNull[k] = tv
						} else {
							curNull[k] = varNullUnknown
						}
					}
					for k, tv := range thenNull {
						if _, ok := curNull[k]; !ok && tv == elseNull[k] {
							curNull[k] = tv
						}
					}
					for k := range curZero {
						if !(thenZero[k] && elseZero[k]) {
							delete(curZero, k)
						}
					}
				}
			case *ast.ForStmt:
				if st.Init != nil {
					walkStmts([]ast.Stmt{st.Init}, curNull, curZero, curNonZero)
				}
				checkExpr(st.Cond, curNull, curZero, curNonZero)
				walkStmts(st.Body.List, cloneNullMap(curNull), cloneBoolMap(curZero), cloneBoolMap(curNonZero))
			case *ast.RangeStmt:
				checkExpr(st.X, curNull, curZero, curNonZero)
				walkStmts(st.Body.List, cloneNullMap(curNull), cloneBoolMap(curZero), cloneBoolMap(curNonZero))
			case *ast.BlockStmt:
				walkStmts(st.List, curNull, curZero, curNonZero)
			}
		}
	}

	walkStmts(fd.Body.List, nullState, zeroVars, nonZeroVars)
}

func refineNullAndZeroCond(
	cond ast.Expr,
	truth bool,
	nulls map[string]varNullState,
	zeros, nonZeros map[string]bool,
	nilOnErrPair map[string]string,
) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return
	}
	if bin.Op == token.LAND && truth {
		refineNullAndZeroCond(bin.X, true, nulls, zeros, nonZeros, nilOnErrPair)
		refineNullAndZeroCond(bin.Y, true, nulls, zeros, nonZeros, nilOnErrPair)
		return
	}
	if bin.Op == token.LOR && !truth {
		refineNullAndZeroCond(bin.X, false, nulls, zeros, nonZeros, nilOnErrPair)
		refineNullAndZeroCond(bin.Y, false, nulls, zeros, nonZeros, nilOnErrPair)
		return
	}
	op := bin.Op
	if !truth {
		op = negateToken(op)
	}
	// Check x == nil / x != nil
	var idName string
	if isNilIdent(bin.Y) {
		if id, ok := bin.X.(*ast.Ident); ok {
			idName = id.Name
		}
	} else if isNilIdent(bin.X) {
		if id, ok := bin.Y.(*ast.Ident); ok {
			idName = id.Name
		}
	}
	if idName != "" {
		if op == token.NEQ {
			nulls[idName] = varNullNonNil
		} else if op == token.EQL {
			nulls[idName] = varNullNil
			if prim, ok := nilOnErrPair[idName]; ok {
				nulls[prim] = varNullNonNil
			}
		}
		return
	}
	// Check x != 0 / x > 0 / x < 0
	if v, ok := floatLitValue(bin.Y); ok && v == 0 {
		if id, ok := bin.X.(*ast.Ident); ok {
			switch op {
			case token.NEQ, token.GTR, token.LSS:
				nonZeros[id.Name] = true
				delete(zeros, id.Name)
			case token.EQL:
				zeros[id.Name] = true
				delete(nonZeros, id.Name)
			}
		}
	}
}

func applyCondGuards(cond ast.Expr, truth bool, nilGuard, nzGuard map[string]bool) {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok {
		return
	}
	if bin.Op == token.LAND && truth {
		applyCondGuards(bin.X, true, nilGuard, nzGuard)
		applyCondGuards(bin.Y, true, nilGuard, nzGuard)
		return
	}
	if bin.Op == token.LOR && !truth {
		applyCondGuards(bin.X, false, nilGuard, nzGuard)
		applyCondGuards(bin.Y, false, nilGuard, nzGuard)
		return
	}
	op := bin.Op
	if !truth {
		op = negateToken(op)
	}
	if op == token.NEQ {
		if isNilIdent(bin.Y) {
			if id, ok := bin.X.(*ast.Ident); ok {
				nilGuard[id.Name] = true
			}
		} else if isNilIdent(bin.X) {
			if id, ok := bin.Y.(*ast.Ident); ok {
				nilGuard[id.Name] = true
			}
		}
	}
	if op == token.NEQ || op == token.GTR || op == token.LSS {
		if v, ok := floatLitValue(bin.Y); ok && v == 0 {
			if id, ok := bin.X.(*ast.Ident); ok {
				nzGuard[id.Name] = true
			}
		}
	}
}

func negateToken(op token.Token) token.Token {
	switch op {
	case token.EQL:
		return token.NEQ
	case token.NEQ:
		return token.EQL
	case token.LSS:
		return token.GEQ
	case token.LEQ:
		return token.GTR
	case token.GTR:
		return token.LEQ
	case token.GEQ:
		return token.LSS
	default:
		return op
	}
}

func extractNotNilIdent(cond ast.Expr) string {
	bin, ok := cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return ""
	}
	if isNilIdent(bin.Y) {
		if id, ok := bin.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	if isNilIdent(bin.X) {
		if id, ok := bin.Y.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func isExprGuaranteedNonNil(e ast.Expr, nonNilLocals map[string]bool, table *SummaryTable, localTypes map[string]string) bool {
	if e == nil {
		return false
	}
	switch x := e.(type) {
	case *ast.UnaryExpr:
		return x.Op == token.AND
	case *ast.CompositeLit:
		return true
	case *ast.Ident:
		if x.Name == "nil" {
			return false
		}
		return nonNilLocals != nil && nonNilLocals[x.Name]
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok {
			if id.Name == "new" || id.Name == "make" {
				return true
			}
		}
		if callee := table.LookupCall(x, localTypes); callee != nil {
			if containsInt(callee.NonNilReturns, 0) {
				return true
			}
		}
	case *ast.ParenExpr:
		return isExprGuaranteedNonNil(x.X, nonNilLocals, table, localTypes)
	}
	return false
}

func isExprGuaranteedFinite(e ast.Expr, finiteLocals map[string]bool, fileConsts map[string]float64, table *SummaryTable, localTypes map[string]string) bool {
	if e == nil {
		return false
	}
	if v, ok := floatLitValue(e); ok {
		return !math.IsNaN(v) && !math.IsInf(v, 0)
	}
	switch x := e.(type) {
	case *ast.Ident:
		if finiteLocals != nil && finiteLocals[x.Name] {
			return true
		}
		if v, ok := fileConsts[x.Name]; ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
			return true
		}
	case *ast.CallExpr:
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
			if pkgID, ok := sel.X.(*ast.Ident); ok && pkgID.Name == "math" {
				switch sel.Sel.Name {
				case "Sin", "Cos", "Atan", "Atan2", "Tanh", "Erf", "Erfc":
					return true
				case "Abs", "Floor", "Ceil", "Round", "Trunc":
					if len(x.Args) == 1 {
						return isExprGuaranteedFinite(x.Args[0], finiteLocals, fileConsts, table, localTypes)
					}
				}
			}
		}
		if callee := table.LookupCall(x, localTypes); callee != nil {
			return containsInt(callee.FiniteReturns, 0)
		}
	case *ast.ParenExpr:
		return isExprGuaranteedFinite(x.X, finiteLocals, fileConsts, table, localTypes)
	}
	return false
}

func evalExprBound(e ast.Expr, localBounds map[string]Interval, fileConsts map[string]float64, table *SummaryTable, localTypes map[string]string) (Interval, bool) {
	if e == nil {
		return Interval{}, false
	}
	if v, ok := floatLitValue(e); ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
		return Interval{Min: v, Max: v, HasMin: true, HasMax: true}, true
	}
	switch x := e.(type) {
	case *ast.Ident:
		if iv, ok := localBounds[x.Name]; ok {
			return iv, true
		}
		if v, ok := fileConsts[x.Name]; ok && !math.IsNaN(v) && !math.IsInf(v, 0) {
			return Interval{Min: v, Max: v, HasMin: true, HasMax: true}, true
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "len" || id.Name == "cap") {
			return Interval{Min: 0, HasMin: true}, true
		}
		if callee := table.LookupCall(x, localTypes); callee != nil && callee.ReturnBounds != nil {
			if iv, ok := callee.ReturnBounds[0]; ok {
				return iv, true
			}
		}
	case *ast.ParenExpr:
		return evalExprBound(x.X, localBounds, fileConsts, table, localTypes)
	}
	return Interval{}, false
}

func inferSliceLenExpr(
	e ast.Expr,
	paramIndex map[string]int,
	localSliceLenParam map[string]int,
	localSliceMinLen map[string]int,
	table *SummaryTable,
	localTypes map[string]string,
) (paramIdx int, minConst int) {
	paramIdx = -1
	if e == nil {
		return -1, 0
	}
	switch x := e.(type) {
	case *ast.Ident:
		if idx, ok := paramIndex[x.Name]; ok {
			return idx, 0
		}
		if idx, ok := localSliceLenParam[x.Name]; ok {
			return idx, 0
		}
		if ml, ok := localSliceMinLen[x.Name]; ok {
			return -1, ml
		}
	case *ast.CompositeLit:
		if _, isArr := x.Type.(*ast.ArrayType); isArr && len(x.Elts) > 0 {
			return -1, len(x.Elts)
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "make" && len(x.Args) >= 2 {
			if _, isArr := x.Args[0].(*ast.ArrayType); isArr {
				if lenCall, ok := x.Args[1].(*ast.CallExpr); ok {
					if lf, ok := lenCall.Fun.(*ast.Ident); ok && lf.Name == "len" && len(lenCall.Args) == 1 {
						if argID, ok := lenCall.Args[0].(*ast.Ident); ok {
							if idx, ok := paramIndex[argID.Name]; ok {
								return idx, 0
							}
						}
					}
				}
				if v, ok := intLitValue(x.Args[1]); ok && v > 0 {
					return -1, int(v)
				}
			}
		}
		if callee := table.LookupCall(x, localTypes); callee != nil {
			for _, rel := range callee.SliceLenRelations {
				if rel.RetIndex != 0 {
					continue
				}
				if rel.Op == "==" && rel.ParamIndex >= 0 && rel.ParamIndex < len(x.Args) {
					if argID, ok := x.Args[rel.ParamIndex].(*ast.Ident); ok {
						if idx, ok := paramIndex[argID.Name]; ok {
							return idx, 0
						}
					}
				}
				if rel.Op == ">=" && rel.Const > 0 {
					return -1, rel.Const
				}
			}
		}
	}
	return -1, 0
}

func inferExprTypeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return inferExprTypeName(x.X)
		}
	case *ast.CompositeLit:
		return typeBaseName(x.Type)
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
			return typeBaseName(x.Args[0])
		}
	}
	return ""
}

func detectNumericClampBounds(fn *ast.FuncDecl, fileConsts map[string]float64) (xVar string, lo, hi float64, ok bool) {
	if fn.Body == nil {
		return "", 0, 0, false
	}
	var hasLo, hasHi bool
	for _, stmt := range fn.Body.List {
		ifStmt, isIf := stmt.(*ast.IfStmt)
		if !isIf {
			continue
		}
		bin, isBin := unwrapParen(ifStmt.Cond).(*ast.BinaryExpr)
		if !isBin {
			continue
		}
		lx := exprKey(bin.X)
		if lx == "" {
			continue
		}
		val, okVal := floatLitValue(bin.Y)
		if !okVal {
			if id, isID := bin.Y.(*ast.Ident); isID {
				val, okVal = fileConsts[id.Name]
			}
		}
		if !okVal || math.IsNaN(val) || math.IsInf(val, 0) {
			continue
		}
		switch bin.Op {
		case token.LSS:
			if xVar == "" || xVar == lx {
				xVar = lx
				lo = val
				hasLo = true
			}
		case token.GTR:
			if xVar == "" || xVar == lx {
				xVar = lx
				hi = val
				hasHi = true
			}
		}
	}
	if xVar != "" && hasLo && hasHi && lo <= hi {
		return xVar, lo, hi, true
	}
	return "", 0, 0, false
}

func joinIntervals(a, b Interval) Interval {
	out := Interval{}
	if a.HasMin && b.HasMin {
		out.HasMin = true
		out.Min = math.Min(a.Min, b.Min)
	}
	if a.HasMax && b.HasMax {
		out.HasMax = true
		out.Max = math.Max(a.Max, b.Max)
	}
	return out
}

func cloneBoolMap(m map[string]bool) map[string]bool {
	cp := make(map[string]bool, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func cloneNullMap(m map[string]varNullState) map[string]varNullState {
	cp := make(map[string]varNullState, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func sortedMapKeys(m map[int][]string) []int {
	if len(m) == 0 {
		return nil
	}
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

func containsInt(xs []int, target int) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func intSlicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func boundsEqual(a, b map[int]Interval) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va != vb {
			return false
		}
	}
	return true
}

func lenRelsEqual(a, b []LenRel) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
