package prover

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

func (a *funcAnalyzer) intTypeOfType(t types.Type) domain.IntType {
	if t == nil {
		return domain.IntTypeUnknown
	}
	b, ok := t.Underlying().(*types.Basic)
	if !ok {
		return domain.IntTypeUnknown
	}
	switch b.Kind() {
	case types.Int8:
		return domain.IntTypeInt8
	case types.Int16:
		return domain.IntTypeInt16
	case types.Int32:
		return domain.IntTypeInt32
	case types.Int64:
		return domain.IntTypeInt64
	case types.Int:
		return domain.IntTypeInt
	case types.Uint8:
		return domain.IntTypeUint8
	case types.Uint16:
		return domain.IntTypeUint16
	case types.Uint32:
		return domain.IntTypeUint32
	case types.Uint64:
		return domain.IntTypeUint64
	case types.Uint:
		return domain.IntTypeUint
	case types.Uintptr:
		return domain.IntTypeUintptr
	default:
		return domain.IntTypeUnknown
	}
}

func intTypeFromTypeAST(t ast.Expr) domain.IntType {
	if id, ok := t.(*ast.Ident); ok {
		return domain.ParseIntType(id.Name)
	}
	return domain.IntTypeUnknown
}

func (a *funcAnalyzer) intTypeOfExpr(e ast.Expr) domain.IntType {
	if e == nil {
		return domain.IntTypeUnknown
	}
	if a.info != nil {
		if tv, ok := a.info.Types[e]; ok && tv.Type != nil {
			if it := a.intTypeOfType(tv.Type); it != domain.IntTypeUnknown {
				return it
			}
		}
	}
	if id, ok := e.(*ast.Ident); ok && a.intTypes != nil {
		if it, exists := a.intTypes[id.Name]; exists {
			return it
		}
	}
	return domain.IntTypeUnknown
}

func (a *funcAnalyzer) setVarIntType(name string, it domain.IntType) {
	if name == "" || name == "_" || it == domain.IntTypeUnknown {
		return
	}
	if a.intTypes == nil {
		a.intTypes = make(map[string]domain.IntType)
	}
	a.intTypes[name] = it
}

func (a *funcAnalyzer) resolveBinaryIntType(b *ast.BinaryExpr, l, r evalResult) domain.IntType {
	if it := a.intTypeOfExpr(b); it != domain.IntTypeUnknown {
		return it
	}
	if l.intType != domain.IntTypeUnknown {
		return l.intType
	}
	if r.intType != domain.IntTypeUnknown {
		return r.intType
	}
	return domain.IntTypeInt64
}

func (a *funcAnalyzer) checkIntBinaryOverflow(b *ast.BinaryExpr, l, r evalResult) domain.IntType {
	target := a.resolveBinaryIntType(b, l, r)
	if !a.fc.NoOverflow {
		return target
	}
	lType := l.intType
	if lType == domain.IntTypeUnknown {
		lType = target
	}
	rType := r.intType
	if rType == domain.IntTypeUnknown {
		rType = target
	}

	lb := domain.BigIntervalFromInt(l.i, lType)
	rb := domain.BigIntervalFromInt(r.i, rType)

	var res domain.OverflowResult
	switch b.Op {
	case token.ADD:
		a.checks++
		res = domain.CheckIntAddOverflow(lb, rb, target)
	case token.SUB:
		a.checks++
		res = domain.CheckIntSubOverflow(lb, rb, target)
	case token.MUL:
		a.checks++
		res = domain.CheckIntMulOverflow(lb, rb, target)
	default:
		return target
	}

	if !res.Safe {
		witness := fmt.Sprintf("%s = %s, %s = %s", exprText(b.X), res.WitnessA, exprText(b.Y), res.WitnessB)
		a.addFinding(b.Pos(), "no_overflow", fmt.Sprintf("%s %s %s: %s", exprText(b.X), b.Op, exprText(b.Y), res.Reason), witness)
	}
	return target
}

func (a *funcAnalyzer) checkIntUnaryNegOverflow(u *ast.UnaryExpr, v evalResult) domain.IntType {
	target := a.intTypeOfExpr(u)
	if target == domain.IntTypeUnknown {
		target = v.intType
	}
	if target == domain.IntTypeUnknown {
		target = domain.IntTypeInt64
	}
	if !a.fc.NoOverflow {
		return target
	}
	a.checks++
	vb := domain.BigIntervalFromInt(v.i, target)
	res := domain.CheckIntNegOverflow(vb, target)
	if !res.Safe {
		witness := fmt.Sprintf("%s = %s", exprText(u.X), res.WitnessA)
		a.addFinding(u.Pos(), "no_overflow", fmt.Sprintf("-%s: %s", exprText(u.X), res.Reason), witness)
	}
	return target
}

func (a *funcAnalyzer) checkIntIncDecOverflow(st *domain.State, inc *ast.IncDecStmt, name string) {
	if !a.fc.NoOverflow {
		return
	}
	target := a.intTypeOfExpr(inc.X)
	if target == domain.IntTypeUnknown {
		target = domain.IntTypeInt64
	}
	cur := st.GetInt(name)
	lb := domain.BigIntervalFromInt(cur, target)
	one := domain.BigIntervalFromInt(domain.IntConst(1), target)

	a.checks++
	var res domain.OverflowResult
	if inc.Tok == token.INC {
		res = domain.CheckIntAddOverflow(lb, one, target)
	} else {
		res = domain.CheckIntSubOverflow(lb, one, target)
	}
	if !res.Safe {
		witness := fmt.Sprintf("%s = %s", name, res.WitnessA)
		a.addFinding(inc.Pos(), "no_overflow", fmt.Sprintf("%s%s: %s", name, inc.Tok, res.Reason), witness)
	}
}

func (a *funcAnalyzer) evalIntCast(st *domain.State, call *ast.CallExpr, target domain.IntType) evalResult {
	arg := a.evalExpr(st, call.Args[0])
	if arg.kind != valInt {
		if a.fc.NoOverflow {
			a.checks++
			a.addFinding(call.Pos(), "no_overflow", fmt.Sprintf("%s(%s): non-integer conversion cannot be proved overflow-free", target, exprText(call.Args[0])), "")
		}
		return evalResult{kind: valInt, i: target.DefaultIntInterval(), intType: target, sym: arg.sym}
	}

	srcType := arg.intType
	if srcType == domain.IntTypeUnknown {
		srcType = a.intTypeOfExpr(call.Args[0])
	}
	if a.fc.NoOverflow {
		a.checks++
		ab := domain.BigIntervalFromInt(arg.i, srcType)
		res := domain.CheckIntCastOverflow(ab, target)
		if !res.Safe {
			witness := fmt.Sprintf("%s = %s", exprText(call.Args[0]), res.WitnessA)
			a.addFinding(call.Pos(), "no_overflow", fmt.Sprintf("%s(%s): %s", target, exprText(call.Args[0]), res.Reason), witness)
			return evalResult{kind: valInt, i: target.DefaultIntInterval(), intType: target, sym: arg.sym}
		}
	}

	narrowed := arg.i.Meet(target.DefaultIntInterval())
	if narrowed.IsBottom() {
		narrowed = target.DefaultIntInterval()
	}
	return evalResult{kind: valInt, i: narrowed, intType: target, sym: arg.sym}
}
