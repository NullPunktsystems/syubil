// SPDX-License-Identifier: Apache-2.0

package prover

import (
	"fmt"
	"go/ast"
	"math"

	"github.com/NullPunktsystems/syubil/pkg/domain"
	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/stdcontracts"
)

func (a *funcAnalyzer) evalInferredCall(st *domain.State, call *ast.CallExpr, sum *infer.FuncSummary) evalResult {
	argVals := make([]evalResult, len(call.Args))
	for i, arg := range call.Args {
		argVals[i] = a.evalExpr(st, arg)
	}

	// Enforce inferred non-nil parameter requirements.
	if a.fc.NoNil {
		for _, pIdx := range sum.RequiresNonNilParams {
			if pIdx >= len(argVals) {
				continue
			}
			a.checks++
			av := argVals[pIdx]
			if av.n == domain.NullNil || av.n == domain.NullMaybe {
				chain := infer.FormatParamChain(sum.Key, sum.NonNilParamChains[pIdx])
				a.addFinding(call.Args[pIdx].Pos(), "no_nil",
					fmt.Sprintf("argument %s may be nil when passed to %s (inferred via %s)", exprText(call.Args[pIdx]), sum.Function, chain),
					fmt.Sprintf("%s=nil", exprText(call.Args[pIdx])))
			}
		}
	}

	// Enforce inferred non-zero divisor parameter requirements.
	if a.fc.NoDivZero {
		for _, pIdx := range sum.RequiresNonZeroParams {
			if pIdx >= len(argVals) {
				continue
			}
			a.checks++
			av := argVals[pIdx]
			mayZero := false
			switch av.kind {
			case valFloat:
				mayZero = !av.f.ExcludesZero() && !a.relExcludesZero(st, av.sym)
			case valInt:
				mayZero = !av.i.ExcludesZero() && !a.relExcludesZero(st, av.sym)
			}
			if mayZero {
				chain := infer.FormatParamChain(sum.Key, sum.NonZeroParamChains[pIdx])
				a.addFinding(call.Args[pIdx].Pos(), "no_div_zero",
					fmt.Sprintf("argument %s may be zero when passed to divisor parameter %d of %s (inferred via %s)", exprText(call.Args[pIdx]), pIdx, sum.Function, chain),
					fmt.Sprintf("%s=0", exprText(call.Args[pIdx])))
			}
		}
	}

	resKind := a.kindOfExpr(call)
	resSym := "$inferred_" + sum.Function
	res := evalResult{kind: resKind, f: domain.FloatTop(), i: domain.IntTop(), n: domain.NullMaybe, sym: resSym}

	for _, rIdx := range sum.NonNilReturns {
		if rIdx == 0 {
			res.n = domain.NullNonNil
			if res.kind == valUnknown {
				res.kind = valPtr
			}
			st.SetNull(resSym, domain.NullNonNil)
		}
	}
	for _, rIdx := range sum.FiniteReturns {
		if rIdx == 0 {
			f := res.f
			f.MayNaN = false
			f.MayPosInf = false
			f.MayNegInf = false
			res.f = f
			if res.kind == valUnknown {
				res.kind = valFloat
			}
		}
	}
	if sum.ReturnBounds != nil {
		if iv, ok := sum.ReturnBounds[0]; ok {
			if res.kind == valFloat || res.kind == valUnknown {
				f := res.f
				if iv.HasMin {
					f.Min = iv.Min
					f.MayNegInf = false
				}
				if iv.HasMax {
					f.Max = iv.Max
					f.MayPosInf = false
				}
				f.Empty = false
				res.f = f
				st.SetFloat(resSym, f)
			} else if res.kind == valInt {
				ii := domain.IntTop()
				if iv.HasMin {
					ii.Min = int64(iv.Min)
				}
				if iv.HasMax {
					ii.Max = int64(iv.Max)
				}
				res.i = ii
				st.SetInt(resSym, ii)
			}
		}
	}
	for _, rel := range sum.SliceLenRelations {
		if rel.RetIndex != 0 {
			continue
		}
		lenSym := "len(" + resSym + ")"
		if rel.Op == "==" && rel.ParamIndex >= 0 && rel.ParamIndex < len(argVals) {
			if argSym := argVals[rel.ParamIndex].sym; argSym != "" {
				st.Rels.Assign(lenSym, "len("+argSym+")")
			}
		} else if rel.Op == ">=" && rel.Const > 0 {
			st.SetInt(lenSym, domain.IntRange(int64(rel.Const), math.MaxInt64))
		}
	}
	return res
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
