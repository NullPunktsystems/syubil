package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"math"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
	"github.com/NullPunktsystems/syubil/pkg/domain"
	"github.com/NullPunktsystems/syubil/pkg/smt"
	"github.com/NullPunktsystems/syubil/pkg/stdcontracts"
)

type valueKind uint8

const (
	valUnknown valueKind = iota
	valFloat
	valInt
	valBool
	valPtr
	valSlice
)

type evalResult struct {
	kind    valueKind
	f       domain.FloatInterval
	i       domain.IntInterval
	intType domain.IntType
	n       domain.Nullability
	sym     string
}

// funcSummary stores the contract and signature of a function in the package
// for inter-procedural verification.
type funcSummary struct {
	contract    *contract.FuncContract
	paramNames  []string
	resultNames []string
	resultKinds []valueKind
}

// funcAnalyzer holds per-function analysis context.
type funcAnalyzer struct {
	fset        *token.FileSet
	info        *types.Info
	fc          *contract.FuncContract
	fn          *ast.FuncDecl
	summaries   map[string]*funcSummary
	paramNames  []string
	resultNames []string
	resultKinds []valueKind
	findings    []Finding
	checks      int
	seenKeys    map[string]bool
	linearFacts []smt.Constraint
	intTypes    map[string]domain.IntType
}

func (a *funcAnalyzer) addFinding(pos token.Pos, kind, msg, counterexample string) {
	file := a.fc.File
	line := a.fc.Line
	col := 0
	if a.fset != nil && pos.IsValid() {
		p := a.fset.Position(pos)
		file = p.Filename
		line = p.Line
		col = p.Column
	}
	key := fmt.Sprintf("%s:%d:%s:%s", file, line, kind, msg)
	if a.seenKeys[key] {
		return
	}
	a.seenKeys[key] = true
	a.findings = append(a.findings, Finding{
		File:           file,
		Line:           line,
		Col:            col,
		FuncName:       a.fc.FuncName,
		Kind:           kind,
		Message:        msg,
		Counterexample: counterexample,
	})
}

func (a *funcAnalyzer) kindOfType(t types.Type) valueKind {
	if t == nil {
		return valUnknown
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		info := u.Info()
		switch {
		case info&types.IsFloat != 0:
			return valFloat
		case info&types.IsInteger != 0:
			return valInt
		case info&types.IsBoolean != 0:
			return valBool
		}
	case *types.Pointer:
		return valPtr
	case *types.Slice, *types.Array:
		return valSlice
	}
	return valUnknown
}

func (a *funcAnalyzer) kindOfExpr(e ast.Expr) valueKind {
	if a.info != nil {
		if tv, ok := a.info.Types[e]; ok && tv.Type != nil {
			if k := a.kindOfType(tv.Type); k != valUnknown {
				return k
			}
		}
	}
	return valUnknown
}

func (a *funcAnalyzer) exprSym(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if base := a.exprSym(x.X); base != "" {
			return base + "." + x.Sel.Name
		}
	case *ast.BasicLit:
		if x.Kind == token.INT {
			if v, err := strconv.ParseInt(strings.ReplaceAll(x.Value, "_", ""), 0, 64); err == nil {
				return strconv.FormatInt(v, 10)
			}
		}
		if x.Kind == token.FLOAT {
			if v, err := strconv.ParseFloat(strings.ReplaceAll(x.Value, "_", ""), 64); err == nil && v == 0 {
				return "0"
			}
		}
	case *ast.CallExpr:
		if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "len" && len(x.Args) == 1 {
			if inner := a.exprSym(x.Args[0]); inner != "" {
				return "len(" + inner + ")"
			}
		}
	case *ast.ParenExpr:
		return a.exprSym(x.X)
	}
	return ""
}

func (a *funcAnalyzer) evalExpr(st *domain.State, e ast.Expr) evalResult {
	if e == nil || !st.Reachable {
		return evalResult{kind: valUnknown}
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return a.evalExpr(st, x.X)
	case *ast.BasicLit:
		return a.evalBasicLit(x)
	case *ast.Ident:
		return a.evalIdent(st, x)
	case *ast.UnaryExpr:
		return a.evalUnary(st, x)
	case *ast.BinaryExpr:
		return a.evalBinary(st, x)
	case *ast.CallExpr:
		return a.evalCall(st, x)
	case *ast.IndexExpr:
		return a.evalIndex(st, x)
	case *ast.SliceExpr:
		return a.evalSlice(st, x)
	case *ast.StarExpr:
		return a.evalDeref(st, x)
	case *ast.SelectorExpr:
		return a.evalSelector(st, x)
	default:
		return evalResult{kind: a.kindOfExpr(e), f: domain.FloatTop(), i: domain.IntTop(), n: domain.NullMaybe}
	}
}

func (a *funcAnalyzer) evalBasicLit(lit *ast.BasicLit) evalResult {
	clean := strings.ReplaceAll(lit.Value, "_", "")
	switch lit.Kind {
	case token.INT:
		if v, err := strconv.ParseInt(clean, 0, 64); err == nil {
			return evalResult{
				kind: valInt,
				i:    domain.IntConst(v),
				f:    domain.FloatConst(float64(v)),
				sym:  strconv.FormatInt(v, 10),
			}
		}
	case token.FLOAT:
		if v, err := strconv.ParseFloat(clean, 64); err == nil {
			sym := ""
			if v == 0 {
				sym = "0"
			}
			return evalResult{
				kind: valFloat,
				f:    domain.FloatConst(v),
				sym:  sym,
			}
		}
	}
	return evalResult{kind: valUnknown}
}

func (a *funcAnalyzer) evalIdent(st *domain.State, id *ast.Ident) evalResult {
	if id.Name == "nil" {
		return evalResult{kind: valPtr, n: domain.NullNil, sym: "nil"}
	}
	if id.Name == "true" || id.Name == "false" {
		return evalResult{kind: valBool}
	}
	k := a.kindOfExpr(id)
	if k == valUnknown {
		if _, ok := st.Ints[id.Name]; ok {
			k = valInt
		} else if _, ok := st.Floats[id.Name]; ok {
			k = valFloat
		} else if _, ok := st.Nulls[id.Name]; ok {
			k = valPtr
		}
	}
	return evalResult{
		kind:    k,
		f:       st.GetFloat(id.Name),
		i:       st.GetInt(id.Name),
		intType: a.intTypeOfExpr(id),
		n:       st.GetNull(id.Name),
		sym:     id.Name,
	}
}

func (a *funcAnalyzer) evalUnary(st *domain.State, u *ast.UnaryExpr) evalResult {
	v := a.evalExpr(st, u.X)
	switch u.Op {
	case token.SUB:
		if v.kind == valInt {
			it := a.checkIntUnaryNegOverflow(u, v)
			return evalResult{kind: valInt, i: v.i.Neg(), intType: it, f: v.f.Neg()}
		}
		return evalResult{kind: valFloat, f: v.f.Neg()}
	case token.ADD:
		return v
	case token.AND:
		// Address-of &x always produces a non-nil pointer.
		return evalResult{kind: valPtr, n: domain.NullNonNil}
	default:
		return v
	}
}

func (a *funcAnalyzer) evalBinary(st *domain.State, b *ast.BinaryExpr) evalResult {
	l := a.evalExpr(st, b.X)
	r := a.evalExpr(st, b.Y)

	k := a.kindOfExpr(b)
	if k == valUnknown {
		if l.kind == valFloat || r.kind == valFloat {
			k = valFloat
		} else if l.kind == valInt && r.kind == valInt {
			k = valInt
		}
	}

	if k == valFloat || (l.kind == valFloat && r.kind == valInt) || (l.kind == valInt && r.kind == valFloat) {
		lf := l.asFloat()
		rf := r.asFloat()
		switch b.Op {
		case token.ADD:
			res := lf.Add(rf)
			a.checkFloatNoNaN(b.Pos(), "addition may produce NaN or Inf", res, st, b.X, b.Y)
			return evalResult{kind: valFloat, f: res}
		case token.SUB:
			res := lf.Sub(rf)
			a.checkFloatNoNaN(b.Pos(), "subtraction may produce NaN or Inf (e.g. Inf - Inf)", res, st, b.X, b.Y)
			return evalResult{kind: valFloat, f: res}
		case token.MUL:
			res := lf.Mul(rf)
			a.checkFloatNoNaN(b.Pos(), "multiplication may produce NaN or Inf (e.g. 0 * Inf)", res, st, b.X, b.Y)
			return evalResult{kind: valFloat, f: res}
		case token.QUO:
			if a.fc.NoDivZero {
				a.checks++
				if !rf.ExcludesZero() && !a.relExcludesZero(st, r.sym) {
					w := a.counterexampleForZero(st, b.Y, r)
					a.addFinding(b.Pos(), "no_div_zero", fmt.Sprintf("float division by %s may divide by zero or NaN", exprText(b.Y)), w)
				}
			}
			res := lf.Div(rf)
			a.checkFloatNoNaN(b.Pos(), "division may produce NaN or Inf", res, st, b.X, b.Y)
			return evalResult{kind: valFloat, f: res}
		}
	}

	if k == valInt {
		switch b.Op {
		case token.ADD:
			it := a.checkIntBinaryOverflow(b, l, r)
			return evalResult{kind: valInt, i: l.i.Add(r.i), intType: it}
		case token.SUB:
			it := a.checkIntBinaryOverflow(b, l, r)
			return evalResult{kind: valInt, i: l.i.Sub(r.i), intType: it}
		case token.MUL:
			it := a.checkIntBinaryOverflow(b, l, r)
			return evalResult{kind: valInt, i: l.i.Mul(r.i), intType: it}
		case token.QUO, token.REM:
			if a.fc.NoDivZero {
				a.checks++
				if !r.i.ExcludesZero() && !a.relExcludesZero(st, r.sym) {
					w := a.counterexampleForZero(st, b.Y, r)
					a.addFinding(b.Pos(), "no_div_zero", fmt.Sprintf("integer %s by %s may divide by zero", b.Op, exprText(b.Y)), w)
				}
			}
			if b.Op == token.QUO {
				return evalResult{kind: valInt, i: l.i.Div(r.i)}
			}
			return evalResult{kind: valInt, i: l.i.Mod(r.i)}
		}
	}

	return evalResult{kind: k, f: domain.FloatTop(), i: domain.IntTop()}
}

func (r evalResult) asFloat() domain.FloatInterval {
	if r.kind == valInt && r.f.IsBottom() {
		if r.i.IsBottom() {
			return domain.FloatBottom()
		}
		return domain.FloatRange(float64(r.i.Min), float64(r.i.Max))
	}
	if r.kind == valInt && r.f == (domain.FloatInterval{}) {
		return domain.FloatRange(float64(r.i.Min), float64(r.i.Max))
	}
	return r.f
}

func (a *funcAnalyzer) relExcludesZero(st *domain.State, sym string) bool {
	if sym == "" {
		return false
	}
	return st.Rels.ProvesLT("0", sym) || st.Rels.ProvesLT(sym, "0")
}

func (a *funcAnalyzer) checkFloatNoNaN(pos token.Pos, msg string, v domain.FloatInterval, st *domain.State, exprs ...ast.Expr) {
	if !a.fc.NoNaN {
		return
	}
	a.checks++
	if v.IsFinite() {
		return
	}
	w := a.synthesizeExprWitness(st, exprs...)
	if w == "" {
		if nw, ok := v.PickNonFiniteWitness(); ok {
			w = "result = " + nw
		}
	}
	a.addFinding(pos, "no_nan", msg, w)
}

func (a *funcAnalyzer) evalCall(st *domain.State, call *ast.CallExpr) evalResult {
	// Built-in len(s).
	if id, ok := call.Fun.(*ast.Ident); ok {
		switch id.Name {
		case "len":
			if len(call.Args) == 1 {
				sym := a.exprSym(call)
				iv := domain.IntNonNeg()
				if cur, exists := st.Ints[sym]; exists {
					iv = cur.Meet(domain.IntNonNeg())
				}
				return evalResult{kind: valInt, i: iv, sym: sym}
			}
		case "new":
			return evalResult{kind: valPtr, n: domain.NullNonNil}
		case "make":
			res := evalResult{kind: valSlice, n: domain.NullNonNil}
			if len(call.Args) >= 2 {
				lenVal := a.evalExpr(st, call.Args[1])
				res.i = lenVal.i.Meet(domain.IntNonNeg())
			}
			return res
		case "float64", "float32":
			if len(call.Args) == 1 {
				arg := a.evalExpr(st, call.Args[0])
				if arg.kind == valInt {
					lo := float64(arg.i.Min)
					if arg.i.Min == 0 && arg.i.ExclZero {
						lo = 1
					}
					f := domain.FloatRange(lo, float64(arg.i.Max))
					f.ExclZero = arg.i.ExcludesZero()
					return evalResult{
						kind: valFloat,
						f:    f,
						sym:  arg.sym,
					}
				}
				return evalResult{kind: valFloat, f: arg.f, sym: arg.sym}
			}
		case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte", "rune":
			if len(call.Args) == 1 {
				return a.evalIntCast(st, call, domain.ParseIntType(id.Name))
			}
		}

		// Inter-procedural call to a contracted function in the same package.
		if sum, ok := a.summaries[id.Name]; ok {
			return a.evalInterprocCall(st, call, sum)
		}
	}

	// Standard library calls backed by pkg/stdcontracts (75+ mathematical contracts).
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok {
			if pkg.Name == "math" {
				return a.evalMathCall(st, call, sel.Sel.Name)
			}
			if res, handled := a.evalStdlibCall(st, call, pkg.Name, sel.Sel.Name); handled {
				return res
			}
		}
	}

	// Evaluate arguments anyway so checks inside argument expressions still run.
	for _, arg := range call.Args {
		a.evalExpr(st, arg)
	}
	return evalResult{kind: a.kindOfExpr(call), f: domain.FloatTop(), i: domain.IntTop(), n: domain.NullMaybe}
}

func (a *funcAnalyzer) evalMathCall(st *domain.State, call *ast.CallExpr, name string) evalResult {
	if len(call.Args) == 0 {
		return evalResult{kind: valFloat, f: domain.FloatTop()}
	}
	arg0 := a.evalExpr(st, call.Args[0])
	f0 := arg0.asFloat()

	switch name {
	case "Sqrt":
		if a.fc.NoNaN {
			a.checks++
			if !f0.IsNonNeg() && !(st.Rels.ProvesLE("0", arg0.sym) && !f0.MayNaN) {
				w := a.synthesizeDomainWitness(st, call.Args[0], f0, "sqrt")
				a.addFinding(call.Pos(), "no_nan", fmt.Sprintf("math.Sqrt(%s) argument may be negative or NaN (%s)", exprText(call.Args[0]), f0), w)
			}
		}
		return evalResult{kind: valFloat, f: f0.Sqrt()}
	case "Acos":
		if a.fc.NoNaN {
			a.checks++
			if !f0.InUnitInterval() {
				w := a.synthesizeDomainWitness(st, call.Args[0], f0, "unit")
				a.addFinding(call.Pos(), "no_nan", fmt.Sprintf("math.Acos(%s) argument may fall outside [-1, 1] (%s)", exprText(call.Args[0]), f0), w)
			}
		}
		return evalResult{kind: valFloat, f: f0.Acos()}
	case "Asin":
		if a.fc.NoNaN {
			a.checks++
			if !f0.InUnitInterval() {
				w := a.synthesizeDomainWitness(st, call.Args[0], f0, "unit")
				a.addFinding(call.Pos(), "no_nan", fmt.Sprintf("math.Asin(%s) argument may fall outside [-1, 1] (%s)", exprText(call.Args[0]), f0), w)
			}
		}
		return evalResult{kind: valFloat, f: f0.Asin()}
	case "Log", "Log10", "Log2":
		if a.fc.NoNaN {
			a.checks++
			if !f0.IsPos() && !(st.Rels.ProvesLT("0", arg0.sym) && !f0.MayNaN) {
				w := a.synthesizeDomainWitness(st, call.Args[0], f0, "log")
				a.addFinding(call.Pos(), "no_nan", fmt.Sprintf("math.%s(%s) argument may be <= 0 or NaN (%s)", name, exprText(call.Args[0]), f0), w)
			}
		}
		return evalResult{kind: valFloat, f: f0.Log()}
	case "Abs":
		return evalResult{kind: valFloat, f: f0.Abs()}
	case "Sin", "Cos":
		res := f0.SinCosRange()
		a.checkFloatNoNaN(call.Pos(), fmt.Sprintf("math.%s argument may be non-finite", name), res, st, call.Args[0])
		return evalResult{kind: valFloat, f: res}
	case "NaN":
		return evalResult{kind: valFloat, f: domain.FloatNaN()}
	case "Inf":
		if arg0.kind == valInt && !arg0.i.IsBottom() {
			if arg0.i.Min >= 0 {
				return evalResult{kind: valFloat, f: domain.FloatConst(math.Inf(1))}
			}
			if arg0.i.Max < 0 {
				return evalResult{kind: valFloat, f: domain.FloatConst(math.Inf(-1))}
			}
		}
		return evalResult{kind: valFloat, f: domain.FloatInterval{Empty: true, MayPosInf: true, MayNegInf: true}}
	case "Min", "Max":
		if len(call.Args) == 2 {
			arg1 := a.evalExpr(st, call.Args[1])
			f1 := arg1.asFloat()
			return evalResult{kind: valFloat, f: f0.Join(f1)}
		}
	}

	// Fallback to pkg/stdcontracts for all other math.* functions (Exp, Pow,
	// Atan, Atan2, Hypot, Floor, Ceil, Round, Trunc, Mod, Tanh, etc.).
	floatArgs := make([]domain.FloatInterval, len(call.Args))
	floatArgs[0] = f0
	for i := 1; i < len(call.Args); i++ {
		floatArgs[i] = a.evalExpr(st, call.Args[i]).asFloat()
	}
	if res, ok := stdcontracts.ApplyToInterval("math", name, floatArgs...); ok {
		a.checkFloatNoNaN(call.Pos(), fmt.Sprintf("math.%s may produce NaN or Inf", name), res, st, call.Args...)
		return evalResult{kind: valFloat, f: res}
	}
	return evalResult{kind: valFloat, f: domain.FloatTop()}
}

func (a *funcAnalyzer) evalStdlibCall(st *domain.State, call *ast.CallExpr, pkgName, funcName string) (evalResult, bool) {
	sum, ok := stdcontracts.Lookup(pkgName, funcName)
	if !ok {
		return evalResult{}, false
	}
	argVals := make([]evalResult, len(call.Args))
	for i, arg := range call.Args {
		argVals[i] = a.evalExpr(st, arg)
	}
	switch sum.ReturnKind {
	case stdcontracts.RetFloat:
		fArgs := make([]domain.FloatInterval, len(argVals))
		for i, av := range argVals {
			fArgs[i] = av.asFloat()
		}
		if iv, ok := stdcontracts.ApplyToInterval(pkgName, funcName, fArgs...); ok {
			return evalResult{kind: valFloat, f: iv}, true
		}
	case stdcontracts.RetInt:
		iArgs := make([]domain.IntInterval, len(argVals))
		for i, av := range argVals {
			iArgs[i] = av.i
		}
		if iv, ok := stdcontracts.ApplyToIntInterval(pkgName, funcName, iArgs...); ok {
			return evalResult{kind: valInt, i: iv}, true
		}
	case stdcontracts.RetError, stdcontracts.RetReader:
		nArgs := make([]domain.Nullability, len(argVals))
		for i, av := range argVals {
			nArgs[i] = av.n
		}
		if nv, ok := stdcontracts.ApplyToNullability(pkgName, funcName, nArgs...); ok {
			return evalResult{kind: valPtr, n: nv}, true
		}
	case stdcontracts.RetBool:
		return evalResult{kind: valBool}, true
	}
	return evalResult{}, false
}

func (a *funcAnalyzer) evalInterprocCall(st *domain.State, call *ast.CallExpr, sum *funcSummary) evalResult {
	argVals := make([]evalResult, len(call.Args))
	for i, arg := range call.Args {
		argVals[i] = a.evalExpr(st, arg)
	}

	// Build a temporary state binding callee's formal parameters to caller's arguments.
	callSt := st.Clone()
	subst := make(map[string]contract.Expr)
	for i, pname := range sum.paramNames {
		if i >= len(argVals) {
			break
		}
		av := argVals[i]
		if av.sym != "" {
			if av.sym == pname {
				// Same name: keep direct binding.
			} else {
				subst[pname] = astToContractExpr(call.Args[i])
			}
		}
		switch av.kind {
		case valFloat:
			callSt.SetFloat(pname, av.f)
		case valInt:
			callSt.SetInt(pname, av.i)
		case valPtr:
			callSt.SetNull(pname, av.n)
		}
		if av.sym != "" && av.sym != pname {
			callSt.Rels.Assign(pname, av.sym)
		}
	}

	// Verify callee's preconditions at the call site.
	for _, req := range sum.contract.Requires {
		a.checks++
		inst := substExpr(req.Expr, subst)
		if ok, reason, w := CheckContractExpr(callSt, inst); !ok {
			a.addFinding(call.Pos(), "requires", fmt.Sprintf("call to %s violates precondition %s: %s", sum.contract.FuncName, req.Expr, reason), w)
		}
	}

	// Assume callee's postconditions for the returned value.
	resKind := valUnknown
	if len(sum.resultKinds) > 0 {
		resKind = sum.resultKinds[0]
	}
	resSym := "$call_" + sum.contract.FuncName
	retSt := callSt.Clone()
	switch resKind {
	case valFloat:
		retSt.SetFloat("result", domain.FloatTop())
	case valInt:
		retSt.SetInt("result", domain.IntTop())
	case valPtr:
		retSt.SetNull("result", domain.NullMaybe)
	}
	for _, ens := range sum.contract.Ensures {
		inst := substExpr(ens.Expr, subst)
		AssumeContractExpr(retSt, inst, true)
	}
	if sum.contract.NoNaN && resKind == valFloat {
		f := retSt.GetFloat("result")
		f.MayNaN = false
		f.MayPosInf = false
		f.MayNegInf = false
		retSt.SetFloat("result", f)
	}

	// Copy relational facts about "result" into caller's state under resSym.
	res := evalResult{kind: resKind, sym: resSym}
	switch resKind {
	case valFloat:
		res.f = retSt.GetFloat("result")
		st.SetFloat(resSym, res.f)
	case valInt:
		res.i = retSt.GetInt("result")
		st.SetInt(resSym, res.i)
	case valPtr:
		res.n = retSt.GetNull("result")
		st.SetNull(resSym, res.n)
	}
	for _, pname := range sum.paramNames {
		if target, ok := subst[pname]; ok {
			if tsym := symNameOfContract(target); tsym != "" {
				if retSt.Rels.ProvesLE(tsym, "result") {
					st.Rels.AddLE(tsym, resSym)
				}
				if retSt.Rels.ProvesLE("result", tsym) {
					st.Rels.AddLE(resSym, tsym)
				}
			}
		} else {
			if retSt.Rels.ProvesLE(pname, "result") {
				st.Rels.AddLE(pname, resSym)
			}
			if retSt.Rels.ProvesLE("result", pname) {
				st.Rels.AddLE(resSym, pname)
			}
		}
	}
	return res
}

func (a *funcAnalyzer) evalIndex(st *domain.State, idx *ast.IndexExpr) evalResult {
	base := a.evalExpr(st, idx.X)
	index := a.evalExpr(st, idx.Index)

	if a.fc.NoOOB {
		a.checks++
		baseSym := base.sym
		if baseSym == "" {
			baseSym = a.exprSym(idx.X)
		}
		lenSym := "len(" + baseSym + ")"
		lenInt := domain.IntNonNeg()
		if cur, ok := st.Ints[lenSym]; ok {
			lenInt = cur.Meet(domain.IntNonNeg())
		}

		lowerOK := index.i.Min >= 0 || (index.sym != "" && st.Rels.ProvesLE("0", index.sym))
		upperOK := (!index.i.IsBottom() && index.i.Max < lenInt.Min) ||
			(index.sym != "" && baseSym != "" && st.Rels.ProvesLT(index.sym, lenSym))

		// SMT fallback for multi-variable index expressions such as buf[offset + i].
		if (!lowerOK || !upperOK) && baseSym != "" {
			if idxLin, ok := linearizeGoExpr(idx.Index); ok {
				solver := buildSMTSolver(st, a.linearFacts)
				if !lowerOK {
					if g, ok := idxLin.toConstraint(smt.OpGE); ok {
						if proved, _ := solver.Prove(g); proved {
							lowerOK = true
						}
					}
				}
				if !upperOK {
					if g, ok := idxLin.sub(newLinFormVar(lenSym)).toConstraint(smt.OpLT); ok {
						if proved, _ := solver.Prove(g); proved {
							upperOK = true
						}
					}
				}
			}
		}

		if !lowerOK || !upperOK {
			var witness string
			idxName := index.sym
			if idxName == "" {
				idxName = exprText(idx.Index)
			}
			if !lowerOK {
				w := index.i.PickWitness()
				if w >= 0 {
					w = -1
				}
				witness = fmt.Sprintf("%s = %d", idxName, w)
			} else {
				witness = fmt.Sprintf("%s = %s", idxName, lenSym)
			}
			a.addFinding(idx.Pos(), "no_oob", fmt.Sprintf("slice index %s[%s] may be out of bounds", exprText(idx.X), exprText(idx.Index)), witness)
		}
	}

	return evalResult{kind: a.kindOfExpr(idx), f: domain.FloatTop(), i: domain.IntTop(), n: domain.NullMaybe}
}

func (a *funcAnalyzer) evalSlice(st *domain.State, sl *ast.SliceExpr) evalResult {
	base := a.evalExpr(st, sl.X)
	baseSym := base.sym
	if baseSym == "" {
		baseSym = a.exprSym(sl.X)
	}
	lenSym := "len(" + baseSym + ")"
	lenInt := domain.IntNonNeg()
	if cur, ok := st.Ints[lenSym]; ok {
		lenInt = cur.Meet(domain.IntNonNeg())
	}

	var loVal, hiVal evalResult
	if sl.Low != nil {
		loVal = a.evalExpr(st, sl.Low)
	} else {
		loVal = evalResult{kind: valInt, i: domain.IntConst(0), sym: "0"}
	}
	if sl.High != nil {
		hiVal = a.evalExpr(st, sl.High)
	} else {
		hiVal = evalResult{kind: valInt, i: lenInt, sym: lenSym}
	}

	if a.fc.NoOOB {
		a.checks++
		loNonNeg := loVal.i.Min >= 0 || (loVal.sym != "" && st.Rels.ProvesLE("0", loVal.sym))
		loLEHi := (loVal.i.Max <= hiVal.i.Min) || (loVal.sym != "" && hiVal.sym != "" && st.Rels.ProvesLE(loVal.sym, hiVal.sym))
		hiLELen := (hiVal.i.Max <= lenInt.Min) || (hiVal.sym != "" && baseSym != "" && st.Rels.ProvesLE(hiVal.sym, lenSym))

		// SMT fallback for multi-variable slice bounds such as buf[offset : offset+n].
		if (!loNonNeg || !loLEHi || !hiLELen) && baseSym != "" {
			var loLin, hiLin linForm
			loOK, hiOK := false, false
			if sl.Low == nil {
				loLin, loOK = newLinFormInt(0), true
			} else {
				loLin, loOK = linearizeGoExpr(sl.Low)
			}
			if sl.High == nil {
				hiLin, hiOK = newLinFormVar(lenSym), true
			} else {
				hiLin, hiOK = linearizeGoExpr(sl.High)
			}
			if loOK && hiOK {
				solver := buildSMTSolver(st, a.linearFacts)
				if !loNonNeg {
					if g, ok := loLin.toConstraint(smt.OpGE); ok {
						if proved, _ := solver.Prove(g); proved {
							loNonNeg = true
						}
					}
				}
				if !loLEHi {
					if g, ok := loLin.sub(hiLin).toConstraint(smt.OpLE); ok {
						if proved, _ := solver.Prove(g); proved {
							loLEHi = true
						}
					}
				}
				if !hiLELen {
					if g, ok := hiLin.sub(newLinFormVar(lenSym)).toConstraint(smt.OpLE); ok {
						if proved, _ := solver.Prove(g); proved {
							hiLELen = true
						}
					}
				}
			}
		}

		if !loNonNeg || !loLEHi || !hiLELen {
			var w string
			switch {
			case !loNonNeg:
				w = fmt.Sprintf("%s = -1", symOrDefault(loVal.sym, "lo"))
			case !loLEHi:
				w = fmt.Sprintf("%s > %s", symOrDefault(loVal.sym, "lo"), symOrDefault(hiVal.sym, "hi"))
			default:
				w = fmt.Sprintf("%s > %s", symOrDefault(hiVal.sym, "hi"), lenSym)
			}
			a.addFinding(sl.Pos(), "no_oob", fmt.Sprintf("slice expression %s[%s:%s] may be out of bounds", exprText(sl.X), exprText(sl.Low), exprText(sl.High)), w)
		}
	}

	return evalResult{kind: valSlice, n: domain.NullNonNil}
}

func (a *funcAnalyzer) evalDeref(st *domain.State, star *ast.StarExpr) evalResult {
	ptr := a.evalExpr(st, star.X)
	if a.fc.NoNil {
		a.checks++
		if !ptr.n.MustBeNonNil() {
			name := symOrDefault(ptr.sym, exprText(star.X))
			a.addFinding(star.Pos(), "no_nil", fmt.Sprintf("dereference *%s may panic on nil pointer", name), fmt.Sprintf("%s = nil", name))
		}
	}
	return evalResult{kind: a.kindOfExpr(star), f: domain.FloatTop(), i: domain.IntTop(), n: domain.NullMaybe}
}

func (a *funcAnalyzer) evalSelector(st *domain.State, sel *ast.SelectorExpr) evalResult {
	baseKind := a.kindOfExpr(sel.X)
	if baseKind == valPtr && a.fc.NoNil {
		base := a.evalExpr(st, sel.X)
		a.checks++
		if !base.n.MustBeNonNil() {
			name := symOrDefault(base.sym, exprText(sel.X))
			a.addFinding(sel.Pos(), "no_nil", fmt.Sprintf("field access %s.%s may panic on nil pointer", name, sel.Sel.Name), fmt.Sprintf("%s = nil", name))
		}
	}
	sym := a.exprSym(sel)
	k := a.kindOfExpr(sel)
	return evalResult{
		kind: k,
		f:    st.GetFloat(sym),
		i:    st.GetInt(sym),
		n:    st.GetNull(sym),
		sym:  sym,
	}
}

func (a *funcAnalyzer) counterexampleForZero(st *domain.State, e ast.Expr, val evalResult) string {
	name := symOrDefault(val.sym, exprText(e))
	if val.kind == valFloat && val.f.MayNaN && !val.f.MayBeZero() {
		return fmt.Sprintf("%s = NaN", name)
	}
	return fmt.Sprintf("%s = 0", name)
}

func (a *funcAnalyzer) synthesizeDomainWitness(st *domain.State, arg ast.Expr, f domain.FloatInterval, kind string) string {
	// If arg contains a parameter identifier (e.g., 1 - Mach*Mach), report a
	// concrete value of that parameter when possible.
	vars := collectIdents(arg)
	if len(vars) == 1 {
		v := vars[0]
		vf := st.GetFloat(v)
		if vf.MayNaN {
			return fmt.Sprintf("%s = NaN", v)
		}
		if kind == "sqrt" && !vf.Empty {
			// If arg is a composite expression like 1 - Mach*Mach, pick upper bound or 1.0.
			if _, isIdent := arg.(*ast.Ident); !isIdent {
				if !math.IsInf(vf.Max, 0) && math.Abs(vf.Max) < 1e9 {
					return fmt.Sprintf("%s = %g", v, vf.Max)
				}
				return fmt.Sprintf("%s = 1", v)
			}
			if vf.Min < 0 {
				if math.Abs(vf.Min) < 1e9 {
					return fmt.Sprintf("%s = %g", v, vf.Min)
				}
				return fmt.Sprintf("%s = -1", v)
			}
		}
		if kind == "unit" && !vf.Empty {
			if vf.Max > 1 {
				if math.Abs(vf.Max) < 1e9 {
					return fmt.Sprintf("%s = %g", v, vf.Max)
				}
				return fmt.Sprintf("%s = 2", v)
			}
			if vf.Min < -1 {
				if math.Abs(vf.Min) < 1e9 {
					return fmt.Sprintf("%s = %g", v, vf.Min)
				}
				return fmt.Sprintf("%s = -2", v)
			}
		}
		if kind == "log" {
			if vf.MayBeZero() {
				return fmt.Sprintf("%s = 0", v)
			}
			return fmt.Sprintf("%s = -1", v)
		}
	}
	if w, ok := f.PickNonFiniteWitness(); ok {
		return fmt.Sprintf("%s = %s", exprText(arg), w)
	}
	switch kind {
	case "sqrt":
		return fmt.Sprintf("%s = -1", exprText(arg))
	case "unit":
		return fmt.Sprintf("%s = 2", exprText(arg))
	case "log":
		return fmt.Sprintf("%s = 0", exprText(arg))
	default:
		return fmt.Sprintf("%s = %s", exprText(arg), f.PickWitness())
	}
}

func (a *funcAnalyzer) synthesizeExprWitness(st *domain.State, exprs ...ast.Expr) string {
	for _, e := range exprs {
		for _, v := range collectIdents(e) {
			f := st.GetFloat(v)
			if w, ok := f.PickNonFiniteWitness(); ok {
				return fmt.Sprintf("%s = %s", v, w)
			}
		}
	}
	return ""
}

func collectIdents(e ast.Expr) []string {
	seen := make(map[string]bool)
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			if id.Name != "math" && id.Name != "true" && id.Name != "false" && id.Name != "nil" && !seen[id.Name] {
				seen[id.Name] = true
				out = append(out, id.Name)
			}
		}
		return true
	})
	return out
}

func astToContractExpr(e ast.Expr) contract.Expr {
	switch x := e.(type) {
	case *ast.Ident:
		return &contract.IdentExpr{Name: x.Name}
	case *ast.BasicLit:
		if x.Kind == token.INT {
			if v, err := strconv.ParseInt(strings.ReplaceAll(x.Value, "_", ""), 0, 64); err == nil {
				return &contract.NumberExpr{Raw: x.Value, IntVal: v, FloatVal: float64(v), IsInt: true}
			}
		}
		if x.Kind == token.FLOAT {
			if v, err := strconv.ParseFloat(strings.ReplaceAll(x.Value, "_", ""), 64); err == nil {
				return &contract.NumberExpr{Raw: x.Value, FloatVal: v}
			}
		}
	case *ast.UnaryExpr:
		if x.Op == token.SUB {
			return &contract.UnaryExpr{Op: contract.TokMinus, X: astToContractExpr(x.X)}
		}
	case *ast.ParenExpr:
		return astToContractExpr(x.X)
	}
	return &contract.IdentExpr{Name: exprText(e)}
}

func symOrDefault(sym, fallback string) string {
	if sym != "" {
		return sym
	}
	return fallback
}

func exprText(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.BasicLit:
		return x.Value
	case *ast.ParenExpr:
		return "(" + exprText(x.X) + ")"
	case *ast.UnaryExpr:
		return x.Op.String() + exprText(x.X)
	case *ast.BinaryExpr:
		return exprText(x.X) + " " + x.Op.String() + " " + exprText(x.Y)
	case *ast.SelectorExpr:
		return exprText(x.X) + "." + x.Sel.Name
	case *ast.CallExpr:
		args := make([]string, len(x.Args))
		for i, a := range x.Args {
			args[i] = exprText(a)
		}
		return exprText(x.Fun) + "(" + strings.Join(args, ", ") + ")"
	case *ast.IndexExpr:
		return exprText(x.X) + "[" + exprText(x.Index) + "]"
	default:
		return "expr"
	}
}
