// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"fmt"
	"go/ast"
	"go/token"
)

type ctrlKind uint8

const (
	ctrlNone ctrlKind = iota
	ctrlReturn
	ctrlBreak
	ctrlContinue
)

type flowCtrl struct {
	kind   ctrlKind
	values []Value
}

type evaluator struct {
	env      *PackageEnv
	fuel     int
	depth    int
	maxDepth int
	scopes   []map[string]*Value
	defers   [][]deferEntry
}

type deferEntry struct {
	call   *ast.CallExpr
	scopes []map[string]*Value
}

func newEvaluator(env *PackageEnv, opts Options) *evaluator {
	opts = opts.withDefaults()
	return &evaluator{
		env:      env,
		fuel:     opts.Fuel,
		maxDepth: opts.MaxDepth,
		scopes:   []map[string]*Value{make(map[string]*Value)},
	}
}

func (e *evaluator) burn() error {
	e.fuel--
	if e.fuel <= 0 {
		return errFallback{reason: "fuel budget exceeded"}
	}
	return nil
}

func (e *evaluator) pushScope() {
	e.scopes = append(e.scopes, make(map[string]*Value))
}

func (e *evaluator) popScope() {
	if len(e.scopes) > 1 {
		e.scopes = e.scopes[:len(e.scopes)-1]
	}
}

func (e *evaluator) define(name string, v Value) {
	if name == "_" {
		return
	}
	cp := v
	e.scopes[len(e.scopes)-1][name] = &cp
}

func (e *evaluator) lookupPtr(name string) (*Value, bool) {
	for i := len(e.scopes) - 1; i >= 0; i-- {
		if p, ok := e.scopes[i][name]; ok {
			return p, true
		}
	}
	return nil, false
}

func (e *evaluator) lookup(name string) (Value, error) {
	if p, ok := e.lookupPtr(name); ok {
		return *p, nil
	}
	switch name {
	case "true":
		return boolVal(true), nil
	case "false":
		return boolVal(false), nil
	case "nil":
		return nilVal(), nil
	}
	if v, ok := e.env.Consts[name]; ok {
		return v, nil
	}
	if v, ok := e.env.VarCache[name]; ok {
		return v, nil
	}
	if expr, ok := e.env.Vars[name]; ok {
		v, err := e.evalExpr(expr)
		if err != nil {
			return Value{}, err
		}
		if v.kind == vkError && v.err != nil {
			v.err.sym = name
		}
		e.env.VarCache[name] = v
		return v, nil
	}
	return Value{}, errFallback{reason: fmt.Sprintf("unresolved identifier %q", name)}
}

func (e *evaluator) assign(name string, v Value) error {
	if name == "_" {
		return nil
	}
	if p, ok := e.lookupPtr(name); ok {
		*p = v
		return nil
	}
	return errFallback{reason: fmt.Sprintf("assign to unknown identifier %q", name)}
}

func (e *evaluator) callFuncDecl(fn *ast.FuncDecl, recv *Value, args []Value) ([]Value, error) {
	if err := e.burn(); err != nil {
		return nil, err
	}
	if e.depth >= e.maxDepth {
		return nil, errFallback{reason: "max recursion depth exceeded"}
	}
	if fn == nil || fn.Body == nil {
		return nil, errFallback{reason: "function has no body"}
	}

	savedScopes := e.scopes
	e.scopes = []map[string]*Value{make(map[string]*Value)}
	e.defers = append(e.defers, nil)
	e.depth++
	defer func() {
		e.depth--
		e.defers = e.defers[:len(e.defers)-1]
		e.scopes = savedScopes
	}()

	// Bind receiver if present.
	if recv != nil && fn.Recv != nil && len(fn.Recv.List) > 0 {
		for _, nm := range fn.Recv.List[0].Names {
			e.define(nm.Name, *recv)
		}
	}

	// Bind parameters (including variadic).
	var paramNames []string
	isVariadic := false
	if fn.Type.Params != nil {
		for idx, fld := range fn.Type.Params.List {
			if _, ok := fld.Type.(*ast.Ellipsis); ok && idx == len(fn.Type.Params.List)-1 {
				isVariadic = true
			}
			if len(fld.Names) == 0 {
				paramNames = append(paramNames, "_")
			} else {
				for _, nm := range fld.Names {
					paramNames = append(paramNames, nm.Name)
				}
			}
		}
	}
	if isVariadic && len(paramNames) > 0 {
		fixed := len(paramNames) - 1
		if len(args) < fixed {
			return nil, errFallback{reason: "too few arguments for variadic call"}
		}
		for i := 0; i < fixed; i++ {
			e.define(paramNames[i], args[i])
		}
		rest := make([]Value, len(args)-fixed)
		copy(rest, args[fixed:])
		e.define(paramNames[fixed], sliceVal(rest))
	} else {
		if len(args) != len(paramNames) {
			return nil, errFallback{reason: fmt.Sprintf("arg count mismatch for %s: got %d want %d", fn.Name.Name, len(args), len(paramNames))}
		}
		for i, nm := range paramNames {
			e.define(nm, args[i])
		}
	}

	// Pre-bind named return values.
	var namedReturns []string
	if fn.Type.Results != nil {
		for _, fld := range fn.Type.Results.List {
			z := e.zeroForTypeExpr(fld.Type)
			for _, nm := range fld.Names {
				namedReturns = append(namedReturns, nm.Name)
				e.define(nm.Name, z)
			}
		}
	}

	fc, err := e.execBlock(fn.Body)
	if err != nil {
		return nil, err
	}
	if fc.kind == ctrlReturn && len(fc.values) > 0 && len(namedReturns) > 0 {
		for i, nm := range namedReturns {
			if i < len(fc.values) {
				_ = e.assign(nm, fc.values[i])
			}
		}
	}
	if derr := e.runDefers(); derr != nil {
		return nil, derr
	}
	if len(namedReturns) > 0 {
		out := make([]Value, len(namedReturns))
		for i, nm := range namedReturns {
			v, _ := e.lookup(nm)
			out[i] = v
		}
		return out, nil
	}
	if fc.kind == ctrlReturn {
		return fc.values, nil
	}
	return nil, nil
}

func (e *evaluator) callFuncLit(fv *funcVal, args []Value) ([]Value, error) {
	if err := e.burn(); err != nil {
		return nil, err
	}
	if e.depth >= e.maxDepth {
		return nil, errFallback{reason: "max recursion depth exceeded"}
	}
	if fv == nil || fv.lit == nil || fv.lit.Body == nil {
		return nil, errFallback{reason: "nil closure"}
	}
	savedScopes := e.scopes
	callScopes := make([]map[string]*Value, len(fv.captured)+1)
	copy(callScopes, fv.captured)
	callScopes[len(fv.captured)] = make(map[string]*Value)
	e.scopes = callScopes
	e.defers = append(e.defers, nil)
	e.depth++
	defer func() {
		e.depth--
		e.defers = e.defers[:len(e.defers)-1]
		e.scopes = savedScopes
	}()

	var paramNames []string
	if fv.lit.Type.Params != nil {
		for _, fld := range fv.lit.Type.Params.List {
			if len(fld.Names) == 0 {
				paramNames = append(paramNames, "_")
			} else {
				for _, nm := range fld.Names {
					paramNames = append(paramNames, nm.Name)
				}
			}
		}
	}
	if len(args) != len(paramNames) {
		return nil, errFallback{reason: "closure arg count mismatch"}
	}
	for i, nm := range paramNames {
		e.define(nm, args[i])
	}

	var namedReturns []string
	if fv.lit.Type.Results != nil {
		for _, fld := range fv.lit.Type.Results.List {
			z := e.zeroForTypeExpr(fld.Type)
			for _, nm := range fld.Names {
				namedReturns = append(namedReturns, nm.Name)
				e.define(nm.Name, z)
			}
		}
	}

	fc, err := e.execBlock(fv.lit.Body)
	if err != nil {
		return nil, err
	}
	if fc.kind == ctrlReturn && len(fc.values) > 0 && len(namedReturns) > 0 {
		for i, nm := range namedReturns {
			if i < len(fc.values) {
				_ = e.assign(nm, fc.values[i])
			}
		}
	}
	if derr := e.runDefers(); derr != nil {
		return nil, derr
	}
	if len(namedReturns) > 0 {
		out := make([]Value, len(namedReturns))
		for i, nm := range namedReturns {
			v, _ := e.lookup(nm)
			out[i] = v
		}
		return out, nil
	}
	if fc.kind == ctrlReturn {
		return fc.values, nil
	}
	return nil, nil
}

func (e *evaluator) runDefers() error {
	if len(e.defers) == 0 {
		return nil
	}
	frameDefers := e.defers[len(e.defers)-1]
	e.defers[len(e.defers)-1] = nil
	for i := len(frameDefers) - 1; i >= 0; i-- {
		d := frameDefers[i]
		saved := e.scopes
		e.scopes = d.scopes
		_, err := e.evalCall(d.call)
		e.scopes = saved
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *evaluator) execBlock(blk *ast.BlockStmt) (flowCtrl, error) {
	if blk == nil {
		return flowCtrl{}, nil
	}
	e.pushScope()
	defer e.popScope()
	for _, stmt := range blk.List {
		fc, err := e.execStmt(stmt)
		if err != nil {
			return flowCtrl{}, err
		}
		if fc.kind != ctrlNone {
			return fc, nil
		}
	}
	return flowCtrl{}, nil
}

func (e *evaluator) execStmt(stmt ast.Stmt) (flowCtrl, error) {
	if err := e.burn(); err != nil {
		return flowCtrl{}, err
	}
	switch s := stmt.(type) {
	case *ast.EmptyStmt:
		return flowCtrl{}, nil
	case *ast.BlockStmt:
		return e.execBlock(s)
	case *ast.ExprStmt:
		_, err := e.evalExprMulti(s.X)
		return flowCtrl{}, err
	case *ast.DeclStmt:
		gd, ok := s.Decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			return flowCtrl{}, nil
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if len(vs.Values) == 0 {
				z := e.zeroForTypeExpr(vs.Type)
				for _, nm := range vs.Names {
					e.define(nm.Name, z)
				}
			} else if len(vs.Values) == 1 && len(vs.Names) > 1 {
				vals, err := e.evalExprMulti(vs.Values[0])
				if err != nil {
					return flowCtrl{}, err
				}
				for i, nm := range vs.Names {
					if i < len(vals) {
						e.define(nm.Name, vals[i])
					}
				}
			} else {
				for i, nm := range vs.Names {
					v, err := e.evalExpr(vs.Values[i])
					if err != nil {
						return flowCtrl{}, err
					}
					e.define(nm.Name, v)
				}
			}
		}
		return flowCtrl{}, nil

	case *ast.AssignStmt:
		return flowCtrl{}, e.execAssign(s)

	case *ast.IncDecStmt:
		v, err := e.evalExpr(s.X)
		if err != nil {
			return flowCtrl{}, err
		}
		delta := int64(1)
		if s.Tok == token.DEC {
			delta = -1
		}
		var next Value
		switch v.kind {
		case vkInt:
			next = intVal(v.i + delta)
		case vkUint:
			next = uintVal(uint64(int64(v.u) + delta))
		case vkFloat:
			next = floatVal(v.f + float64(delta))
		default:
			return flowCtrl{}, errFallback{reason: "inc/dec on non-numeric"}
		}
		return flowCtrl{}, e.assignLHS(s.X, next, false)

	case *ast.ReturnStmt:
		if len(s.Results) == 0 {
			return flowCtrl{kind: ctrlReturn}, nil
		}
		if len(s.Results) == 1 {
			vals, err := e.evalExprMulti(s.Results[0])
			if err != nil {
				return flowCtrl{}, err
			}
			return flowCtrl{kind: ctrlReturn, values: vals}, nil
		}
		vals := make([]Value, len(s.Results))
		for i, r := range s.Results {
			v, err := e.evalExpr(r)
			if err != nil {
				return flowCtrl{}, err
			}
			vals[i] = v
		}
		return flowCtrl{kind: ctrlReturn, values: vals}, nil

	case *ast.IfStmt:
		e.pushScope()
		defer e.popScope()
		if s.Init != nil {
			if _, err := e.execStmt(s.Init); err != nil {
				return flowCtrl{}, err
			}
		}
		cond, err := e.evalExpr(s.Cond)
		if err != nil {
			return flowCtrl{}, err
		}
		if cond.kind != vkBool {
			return flowCtrl{}, errFallback{reason: "non-bool if condition"}
		}
		if cond.b {
			return e.execBlock(s.Body)
		}
		if s.Else != nil {
			return e.execStmt(s.Else)
		}
		return flowCtrl{}, nil

	case *ast.ForStmt:
		e.pushScope()
		defer e.popScope()
		if s.Init != nil {
			if _, err := e.execStmt(s.Init); err != nil {
				return flowCtrl{}, err
			}
		}
		for {
			if err := e.burn(); err != nil {
				return flowCtrl{}, err
			}
			if s.Cond != nil {
				c, err := e.evalExpr(s.Cond)
				if err != nil {
					return flowCtrl{}, err
				}
				if c.kind != vkBool {
					return flowCtrl{}, errFallback{reason: "non-bool for condition"}
				}
				if !c.b {
					break
				}
			}
			fc, err := e.execBlock(s.Body)
			if err != nil {
				return flowCtrl{}, err
			}
			if fc.kind == ctrlReturn {
				return fc, nil
			}
			if fc.kind == ctrlBreak {
				break
			}
			if s.Post != nil {
				if _, err := e.execStmt(s.Post); err != nil {
					return flowCtrl{}, err
				}
			}
		}
		return flowCtrl{}, nil

	case *ast.RangeStmt:
		return e.execRange(s)

	case *ast.SwitchStmt:
		return e.execSwitch(s)

	case *ast.DeferStmt:
		if len(e.defers) > 0 {
			snap := make([]map[string]*Value, len(e.scopes))
			copy(snap, e.scopes)
			e.defers[len(e.defers)-1] = append(e.defers[len(e.defers)-1], deferEntry{
				call:   s.Call,
				scopes: snap,
			})
		}
		return flowCtrl{}, nil

	case *ast.BranchStmt:
		if s.Label != nil {
			return flowCtrl{}, errFallback{reason: "labeled branch statement"}
		}
		switch s.Tok {
		case token.BREAK:
			return flowCtrl{kind: ctrlBreak}, nil
		case token.CONTINUE:
			return flowCtrl{kind: ctrlContinue}, nil
		default:
			return flowCtrl{}, errFallback{reason: "unsupported branch " + s.Tok.String()}
		}

	default:
		return flowCtrl{}, errFallback{reason: fmt.Sprintf("unsupported statement %T", stmt)}
	}
}

func (e *evaluator) execRange(s *ast.RangeStmt) (flowCtrl, error) {
	target, err := e.evalExpr(s.X)
	if err != nil {
		return flowCtrl{}, err
	}
	isDefine := s.Tok == token.DEFINE
	runIter := func(k, v Value) (flowCtrl, error) {
		if err := e.burn(); err != nil {
			return flowCtrl{}, err
		}
		e.pushScope()
		defer e.popScope()
		if s.Key != nil {
			if err := e.assignLHS(s.Key, k, isDefine); err != nil {
				return flowCtrl{}, err
			}
		}
		if s.Value != nil {
			if err := e.assignLHS(s.Value, v, isDefine); err != nil {
				return flowCtrl{}, err
			}
		}
		return e.execBlock(s.Body)
	}

	switch target.kind {
	case vkSlice:
		for i, el := range target.sl {
			fc, err := runIter(intVal(int64(i)), el)
			if err != nil {
				return flowCtrl{}, err
			}
			if fc.kind == ctrlReturn {
				return fc, nil
			}
			if fc.kind == ctrlBreak {
				break
			}
		}
	case vkString:
		for i, r := range target.s {
			fc, err := runIter(intVal(int64(i)), intVal(int64(r)))
			if err != nil {
				return flowCtrl{}, err
			}
			if fc.kind == ctrlReturn {
				return fc, nil
			}
			if fc.kind == ctrlBreak {
				break
			}
		}
	case vkInt:
		for i := int64(0); i < target.i; i++ {
			fc, err := runIter(intVal(i), nilVal())
			if err != nil {
				return flowCtrl{}, err
			}
			if fc.kind == ctrlReturn {
				return fc, nil
			}
			if fc.kind == ctrlBreak {
				break
			}
		}
	default:
		return flowCtrl{}, errFallback{reason: "unsupported range target"}
	}
	return flowCtrl{}, nil
}

func (e *evaluator) execSwitch(s *ast.SwitchStmt) (flowCtrl, error) {
	e.pushScope()
	defer e.popScope()
	if s.Init != nil {
		if _, err := e.execStmt(s.Init); err != nil {
			return flowCtrl{}, err
		}
	}
	hasTag := s.Tag != nil
	var tagVal Value
	if hasTag {
		var err error
		tagVal, err = e.evalExpr(s.Tag)
		if err != nil {
			return flowCtrl{}, err
		}
	}

	var defaultClause *ast.CaseClause
	for _, st := range s.Body.List {
		cc, ok := st.(*ast.CaseClause)
		if !ok {
			continue
		}
		if len(cc.List) == 0 {
			defaultClause = cc
			continue
		}
		matched := false
		for _, ce := range cc.List {
			cv, err := e.evalExpr(ce)
			if err != nil {
				return flowCtrl{}, err
			}
			if hasTag {
				if valuesEqual(tagVal, cv) {
					matched = true
					break
				}
			} else if cv.kind == vkBool && cv.b {
				matched = true
				break
			}
		}
		if matched {
			return e.execCaseBody(cc.Body)
		}
	}
	if defaultClause != nil {
		return e.execCaseBody(defaultClause.Body)
	}
	return flowCtrl{}, nil
}

func (e *evaluator) execCaseBody(body []ast.Stmt) (flowCtrl, error) {
	e.pushScope()
	defer e.popScope()
	for _, st := range body {
		fc, err := e.execStmt(st)
		if err != nil {
			return flowCtrl{}, err
		}
		if fc.kind == ctrlBreak {
			return flowCtrl{}, nil
		}
		if fc.kind != ctrlNone {
			return fc, nil
		}
	}
	return flowCtrl{}, nil
}

func (e *evaluator) execAssign(s *ast.AssignStmt) error {
	isDefine := s.Tok == token.DEFINE
	if s.Tok != token.ASSIGN && s.Tok != token.DEFINE {
		// Compound assignment (+=, -=, *=, /=, etc.)
		if len(s.Lhs) != 1 || len(s.Rhs) != 1 {
			return errFallback{reason: "multi-target compound assignment"}
		}
		lhsVal, err := e.evalExpr(s.Lhs[0])
		if err != nil {
			return err
		}
		rhsVal, err := e.evalExpr(s.Rhs[0])
		if err != nil {
			return err
		}
		op := compoundToBinary(s.Tok)
		res, err := e.applyBinary(op, lhsVal, rhsVal)
		if err != nil {
			return err
		}
		return e.assignLHS(s.Lhs[0], res, false)
	}

	var vals []Value
	if len(s.Rhs) == 1 && len(s.Lhs) > 1 {
		// Handle comma-ok map lookup `v, ok := m[k]` or multi-return call.
		if idx, ok := s.Rhs[0].(*ast.IndexExpr); ok {
			mv, err := e.evalExpr(idx.X)
			if err != nil {
				return err
			}
			kv, err := e.evalExpr(idx.Index)
			if err != nil {
				return err
			}
			if mv.kind == vkMap {
				if mv.isNil || mv.mp == nil {
					vals = []Value{nilVal(), boolVal(false)}
				} else if mk, ok := kv.mapKey(); ok {
					v, exists := mv.mp.entries[mk]
					if !exists {
						v = nilVal()
					}
					vals = []Value{v, boolVal(exists)}
				} else {
					return errFallback{reason: "unhashable map key"}
				}
			}
		}
		if vals == nil {
			var err error
			vals, err = e.evalExprMulti(s.Rhs[0])
			if err != nil {
				return err
			}
		}
	} else {
		vals = make([]Value, len(s.Rhs))
		for i, r := range s.Rhs {
			v, err := e.evalExpr(r)
			if err != nil {
				return err
			}
			vals[i] = v
		}
	}

	if len(vals) != len(s.Lhs) {
		return errFallback{reason: "assignment arity mismatch"}
	}
	for i, lhs := range s.Lhs {
		if err := e.assignLHS(lhs, vals[i], isDefine); err != nil {
			return err
		}
	}
	return nil
}

func (e *evaluator) assignLHS(lhs ast.Expr, v Value, isDefine bool) error {
	switch t := lhs.(type) {
	case *ast.Ident:
		if t.Name == "_" {
			return nil
		}
		if isDefine {
			e.define(t.Name, v)
			return nil
		}
		return e.assign(t.Name, v)
	case *ast.IndexExpr:
		cont, err := e.evalExpr(t.X)
		if err != nil {
			return err
		}
		idx, err := e.evalExpr(t.Index)
		if err != nil {
			return err
		}
		switch cont.kind {
		case vkSlice:
			i, ok := idx.asInt()
			if !ok {
				return errFallback{reason: "non-int slice index"}
			}
			if i < 0 || int(i) >= len(cont.sl) {
				return errPanic{msg: fmt.Sprintf("runtime error: index out of range [%d] with length %d", i, len(cont.sl))}
			}
			cont.sl[i] = v
			return nil
		case vkMap:
			if cont.isNil || cont.mp == nil {
				return errPanic{msg: "assignment to entry in nil map"}
			}
			mk, ok := idx.mapKey()
			if !ok {
				return errFallback{reason: "unhashable map key"}
			}
			cont.mp.entries[mk] = v
			return nil
		}
	case *ast.SelectorExpr:
		recv, err := e.evalExpr(t.X)
		if err != nil {
			return err
		}
		if recv.kind == vkPtr {
			if recv.isNil || recv.ptr == nil || recv.ptr.elem == nil {
				return errPanic{msg: "nil pointer dereference"}
			}
			recv = *recv.ptr.elem
		}
		if recv.kind == vkStruct && recv.st != nil {
			recv.st.fields[t.Sel.Name] = v
			return nil
		}
	case *ast.StarExpr:
		ptr, err := e.evalExpr(t.X)
		if err != nil {
			return err
		}
		if ptr.kind == vkPtr {
			if ptr.isNil || ptr.ptr == nil || ptr.ptr.elem == nil {
				return errPanic{msg: "nil pointer dereference"}
			}
			*ptr.ptr.elem = v
			return nil
		}
	}
	return errFallback{reason: fmt.Sprintf("unsupported assignment target %T", lhs)}
}

