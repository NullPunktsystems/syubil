// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"fmt"
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

func (e *evaluator) evalExprMulti(expr ast.Expr) ([]Value, error) {
	if call, ok := expr.(*ast.CallExpr); ok {
		return e.evalCall(call)
	}
	v, err := e.evalExpr(expr)
	if err != nil {
		return nil, err
	}
	return []Value{v}, nil
}

func (e *evaluator) evalExpr(expr ast.Expr) (Value, error) {
	if err := e.burn(); err != nil {
		return Value{}, err
	}
	switch x := expr.(type) {
	case *ast.ParenExpr:
		return e.evalExpr(x.X)

	case *ast.BasicLit:
		return evalBasicLit(x)

	case *ast.Ident:
		return e.lookup(x.Name)

	case *ast.UnaryExpr:
		if x.Op == token.AND {
			if id, ok := x.X.(*ast.Ident); ok {
				if p, exists := e.lookupPtr(id.Name); exists {
					return Value{kind: vkPtr, ptr: &ptrVal{elem: p}}, nil
				}
			}
			v, err := e.evalExpr(x.X)
			if err != nil {
				return Value{}, err
			}
			cp := v
			return Value{kind: vkPtr, ptr: &ptrVal{elem: &cp}}, nil
		}
		v, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		return evalUnary(x.Op, v)

	case *ast.StarExpr:
		v, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		if v.kind != vkPtr || v.isNil || v.ptr == nil || v.ptr.elem == nil {
			return Value{}, errPanic{msg: "nil pointer dereference"}
		}
		return *v.ptr.elem, nil

	case *ast.BinaryExpr:
		if x.Op == token.LAND {
			lv, err := e.evalExpr(x.X)
			if err != nil {
				return Value{}, err
			}
			if lv.kind != vkBool {
				return Value{}, errFallback{reason: "non-bool && operand"}
			}
			if !lv.b {
				return boolVal(false), nil
			}
			return e.evalExpr(x.Y)
		}
		if x.Op == token.LOR {
			lv, err := e.evalExpr(x.X)
			if err != nil {
				return Value{}, err
			}
			if lv.kind != vkBool {
				return Value{}, errFallback{reason: "non-bool || operand"}
			}
			if lv.b {
				return boolVal(true), nil
			}
			return e.evalExpr(x.Y)
		}
		lv, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		rv, err := e.evalExpr(x.Y)
		if err != nil {
			return Value{}, err
		}
		return e.applyBinary(x.Op, lv, rv)

	case *ast.CallExpr:
		vals, err := e.evalCall(x)
		if err != nil {
			return Value{}, err
		}
		if len(vals) == 0 {
			return nilVal(), nil
		}
		return vals[0], nil

	case *ast.IndexExpr:
		cont, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		idx, err := e.evalExpr(x.Index)
		if err != nil {
			return Value{}, err
		}
		switch cont.kind {
		case vkSlice:
			i, ok := idx.asInt()
			if !ok {
				return Value{}, errFallback{reason: "non-int slice index"}
			}
			if i < 0 || int(i) >= len(cont.sl) {
				return Value{}, errPanic{msg: fmt.Sprintf("runtime error: index out of range [%d] with length %d", i, len(cont.sl))}
			}
			return cont.sl[i], nil
		case vkString:
			i, ok := idx.asInt()
			if !ok {
				return Value{}, errFallback{reason: "non-int string index"}
			}
			if i < 0 || int(i) >= len(cont.s) {
				return Value{}, errPanic{msg: fmt.Sprintf("runtime error: index out of range [%d] with length %d", i, len(cont.s))}
			}
			return intVal(int64(cont.s[i])), nil
		case vkMap:
			if cont.isNil || cont.mp == nil {
				return nilVal(), nil
			}
			mk, ok := idx.mapKey()
			if !ok {
				return Value{}, errFallback{reason: "unhashable map key"}
			}
			if v, ok := cont.mp.entries[mk]; ok {
				return v, nil
			}
			return nilVal(), nil
		default:
			return Value{}, errFallback{reason: "unsupported index expression"}
		}

	case *ast.SliceExpr:
		cont, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		var length int
		switch cont.kind {
		case vkSlice:
			length = len(cont.sl)
		case vkString:
			length = len(cont.s)
		default:
			return Value{}, errFallback{reason: "unsupported slice target"}
		}
		lo, hi := 0, length
		if x.Low != nil {
			lv, err := e.evalExpr(x.Low)
			if err != nil {
				return Value{}, err
			}
			li, ok := lv.asInt()
			if !ok {
				return Value{}, errFallback{reason: "non-int slice low"}
			}
			lo = int(li)
		}
		if x.High != nil {
			hv, err := e.evalExpr(x.High)
			if err != nil {
				return Value{}, err
			}
			hi64, ok := hv.asInt()
			if !ok {
				return Value{}, errFallback{reason: "non-int slice high"}
			}
			hi = int(hi64)
		}
		if lo < 0 || hi > length || lo > hi {
			return Value{}, errPanic{msg: fmt.Sprintf("runtime error: slice bounds out of range [%d:%d] with length %d", lo, hi, length)}
		}
		if cont.kind == vkString {
			return stringVal(cont.s[lo:hi]), nil
		}
		sub := make([]Value, hi-lo)
		copy(sub, cont.sl[lo:hi])
		return sliceVal(sub), nil

	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if pkgPath, isImp := e.env.Imports[id.Name]; isImp {
				if v, ok := evalStdlibConst(pkgPath, x.Sel.Name); ok {
					return v, nil
				}
				return Value{}, errFallback{reason: fmt.Sprintf("unsupported import symbol %s.%s", pkgPath, x.Sel.Name)}
			}
		}
		recv, err := e.evalExpr(x.X)
		if err != nil {
			return Value{}, err
		}
		if recv.kind == vkPtr {
			if recv.isNil || recv.ptr == nil || recv.ptr.elem == nil {
				return Value{}, errPanic{msg: "nil pointer dereference"}
			}
			recv = *recv.ptr.elem
		}
		if recv.kind == vkStruct && recv.st != nil {
			if fv, ok := recv.st.fields[x.Sel.Name]; ok {
				return fv, nil
			}
			if ftypes := e.env.StructFieldTypes[recv.st.typeName]; ftypes != nil {
				if ft, ok := ftypes[x.Sel.Name]; ok {
					return e.zeroForTypeExpr(ft), nil
				}
			}
			return nilVal(), nil
		}
		return Value{}, errFallback{reason: "unsupported selector " + x.Sel.Name}

	case *ast.CompositeLit:
		return e.evalCompositeLit(x)

	case *ast.FuncLit:
		snap := make([]map[string]*Value, len(e.scopes))
		copy(snap, e.scopes)
		return Value{kind: vkFunc, fn: &funcVal{lit: x, captured: snap}}, nil

	default:
		return Value{}, errFallback{reason: fmt.Sprintf("unsupported expression %T", expr)}
	}
}

func (e *evaluator) evalCompositeLit(lit *ast.CompositeLit) (Value, error) {
	switch t := lit.Type.(type) {
	case *ast.ArrayType:
		elems := make([]Value, 0, len(lit.Elts))
		for _, el := range lit.Elts {
			v, err := e.evalExpr(el)
			if err != nil {
				return Value{}, err
			}
			elems = append(elems, v)
		}
		return sliceVal(elems), nil
	case *ast.MapType:
		mv := newMapVal()
		for _, el := range lit.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				return Value{}, errFallback{reason: "non-kv map literal"}
			}
			k, err := e.evalExpr(kv.Key)
			if err != nil {
				return Value{}, err
			}
			v, err := e.evalExpr(kv.Value)
			if err != nil {
				return Value{}, err
			}
			mk, ok := k.mapKey()
			if !ok {
				return Value{}, errFallback{reason: "unhashable map key"}
			}
			mv.mp.entries[mk] = v
		}
		return mv, nil
	case *ast.Ident:
		sv := &structVal{typeName: t.Name, fields: make(map[string]Value)}
		fieldNames := e.env.Structs[t.Name]
		for i, el := range lit.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				if kid, ok := kv.Key.(*ast.Ident); ok {
					v, err := e.evalExpr(kv.Value)
					if err != nil {
						return Value{}, err
					}
					sv.fields[kid.Name] = v
				}
			} else if i < len(fieldNames) {
				v, err := e.evalExpr(el)
				if err != nil {
					return Value{}, err
				}
				sv.fields[fieldNames[i]] = v
			}
		}
		return Value{kind: vkStruct, st: sv}, nil
	default:
		return Value{}, errFallback{reason: "unsupported composite literal type"}
	}
}

func (e *evaluator) evalCall(call *ast.CallExpr) ([]Value, error) {
	// Type conversion `[]byte(s)`, `[]rune(s)`, `int(x)`, `string(x)`, etc.
	if arr, ok := call.Fun.(*ast.ArrayType); ok && len(call.Args) == 1 {
		if id, ok := arr.Elt.(*ast.Ident); ok {
			v, err := e.evalExpr(call.Args[0])
			if err != nil {
				return nil, err
			}
			if (id.Name == "byte" || id.Name == "uint8") && v.kind == vkString {
				elems := make([]Value, len(v.s))
				for i := 0; i < len(v.s); i++ {
					elems[i] = intVal(int64(v.s[i]))
				}
				return []Value{sliceVal(elems)}, nil
			}
			if (id.Name == "rune" || id.Name == "int32") && v.kind == vkString {
				rs := []rune(v.s)
				elems := make([]Value, len(rs))
				for i, r := range rs {
					elems[i] = intVal(int64(r))
				}
				return []Value{sliceVal(elems)}, nil
			}
		}
	}

	// Selector call: pkg.Func(...) or obj.Method(...)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			if pkgPath, isImp := e.env.Imports[id.Name]; isImp {
				args, err := e.evalArgs(call.Args)
				if err != nil {
					return nil, err
				}
				return evalStdlibCall(pkgPath, sel.Sel.Name, args)
			}
		}
		recv, err := e.evalExpr(sel.X)
		if err != nil {
			return nil, err
		}
		if recv.kind == vkError && sel.Sel.Name == "Error" && len(call.Args) == 0 {
			if recv.err == nil {
				return nil, errPanic{msg: "nil pointer dereference"}
			}
			return []Value{stringVal(recv.err.msg)}, nil
		}
		tname := ""
		if recv.kind == vkStruct && recv.st != nil {
			tname = recv.st.typeName
		} else if recv.kind == vkPtr && recv.ptr != nil && recv.ptr.elem != nil && recv.ptr.elem.kind == vkStruct && recv.ptr.elem.st != nil {
			tname = recv.ptr.elem.st.typeName
		}
		if tname != "" {
			if md, ok := e.env.Methods[tname][sel.Sel.Name]; ok {
				args, err := e.evalArgs(call.Args)
				if err != nil {
					return nil, err
				}
				return e.callFuncDecl(md, &recv, args)
			}
		}
		return nil, errFallback{reason: "unsupported method call " + sel.Sel.Name}
	}

	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		// Support immediately-invoked or expression-returned closures: `func(...) { ... }(args)`
		fnVal, err := e.evalExpr(call.Fun)
		if err != nil {
			return nil, err
		}
		if fnVal.kind == vkFunc && fnVal.fn != nil {
			args, err := e.evalArgs(call.Args)
			if err != nil {
				return nil, err
			}
			return e.callFuncLit(fnVal.fn, args)
		}
		return nil, errFallback{reason: "indirect function call"}
	}

	// Builtins & primitive type conversions.
	if handled, vals, err := e.evalBuiltinOrConv(id.Name, call.Args); handled {
		return vals, err
	}

	// Local variable holding a closure.
	if p, exists := e.lookupPtr(id.Name); exists && p.kind == vkFunc && p.fn != nil {
		args, err := e.evalArgs(call.Args)
		if err != nil {
			return nil, err
		}
		return e.callFuncLit(p.fn, args)
	}

	// Local package function.
	if fn, ok := e.env.Funcs[id.Name]; ok {
		args, err := e.evalArgs(call.Args)
		if err != nil {
			return nil, err
		}
		return e.callFuncDecl(fn, nil, args)
	}

	return nil, errFallback{reason: fmt.Sprintf("unknown function %q", id.Name)}
}

func (e *evaluator) evalArgs(exprs []ast.Expr) ([]Value, error) {
	out := make([]Value, len(exprs))
	for i, ex := range exprs {
		v, err := e.evalExpr(ex)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (e *evaluator) evalBuiltinOrConv(name string, argExprs []ast.Expr) (bool, []Value, error) {
	switch name {
	case "len", "cap":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "len arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		switch v.kind {
		case vkString:
			return true, []Value{intVal(int64(len(v.s)))}, nil
		case vkSlice:
			return true, []Value{intVal(int64(len(v.sl)))}, nil
		case vkMap:
			if v.isNil || v.mp == nil {
				return true, []Value{intVal(0)}, nil
			}
			return true, []Value{intVal(int64(len(v.mp.entries)))}, nil
		case vkNil:
			return true, []Value{intVal(0)}, nil
		default:
			return true, nil, errFallback{reason: "len on unsupported type"}
		}

	case "append":
		if len(argExprs) < 1 {
			return true, nil, errFallback{reason: "append arity"}
		}
		args, err := e.evalArgs(argExprs)
		if err != nil {
			return true, nil, err
		}
		var base []Value
		if args[0].kind == vkSlice && !args[0].isNil {
			base = make([]Value, len(args[0].sl), len(args[0].sl)+len(args)-1)
			copy(base, args[0].sl)
		} else if args[0].isZeroNil() {
			base = make([]Value, 0, len(args)-1)
		} else {
			return true, nil, errFallback{reason: "append to non-slice"}
		}
		base = append(base, args[1:]...)
		return true, []Value{sliceVal(base)}, nil

	case "copy":
		if len(argExprs) != 2 {
			return true, nil, errFallback{reason: "copy arity"}
		}
		args, err := e.evalArgs(argExprs)
		if err != nil {
			return true, nil, err
		}
		if args[0].kind != vkSlice || args[1].kind != vkSlice {
			return true, nil, errFallback{reason: "copy non-slice"}
		}
		n := copy(args[0].sl, args[1].sl)
		return true, []Value{intVal(int64(n))}, nil

	case "make":
		if len(argExprs) < 1 {
			return true, nil, errFallback{reason: "make arity"}
		}
		switch t := argExprs[0].(type) {
		case *ast.ArrayType:
			n := 0
			if len(argExprs) >= 2 {
				nv, err := e.evalExpr(argExprs[1])
				if err != nil {
					return true, nil, err
				}
				ni, ok := nv.asInt()
				if !ok || ni < 0 || ni > 100_000 {
					return true, nil, errFallback{reason: "invalid make slice length"}
				}
				n = int(ni)
			}
			z := e.zeroForTypeExpr(t.Elt)
			elems := make([]Value, n)
			for i := range elems {
				elems[i] = z
			}
			return true, []Value{sliceVal(elems)}, nil
		case *ast.MapType:
			return true, []Value{newMapVal()}, nil
		default:
			return true, nil, errFallback{reason: "unsupported make type"}
		}

	case "delete":
		if len(argExprs) != 2 {
			return true, nil, errFallback{reason: "delete arity"}
		}
		args, err := e.evalArgs(argExprs)
		if err != nil {
			return true, nil, err
		}
		if args[0].kind == vkMap && !args[0].isNil && args[0].mp != nil {
			if mk, ok := args[1].mapKey(); ok {
				delete(args[0].mp.entries, mk)
			}
		}
		return true, nil, nil

	case "clear":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "clear arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		if v.kind == vkMap && !v.isNil && v.mp != nil {
			clear(v.mp.entries)
			return true, nil, nil
		}
		if v.kind == vkSlice && !v.isNil {
			for i := range v.sl {
				v.sl[i] = nilVal()
			}
			return true, nil, nil
		}
		return true, nil, errFallback{reason: "clear on unsupported type"}

	case "new":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "new arity"}
		}
		z := e.zeroForTypeExpr(argExprs[0])
		return true, []Value{{kind: vkPtr, ptr: &ptrVal{elem: &z}}}, nil

	case "min", "max":
		if len(argExprs) < 1 {
			return true, nil, errFallback{reason: "min/max arity"}
		}
		args, err := e.evalArgs(argExprs)
		if err != nil {
			return true, nil, err
		}
		best := args[0]
		for _, cur := range args[1:] {
			cmp, err := compareValues(cur, best)
			if err != nil {
				return true, nil, err
			}
			if (name == "min" && cmp < 0) || (name == "max" && cmp > 0) {
				best = cur
			}
		}
		return true, []Value{best}, nil

	case "panic":
		msg := "panic"
		if len(argExprs) == 1 {
			if v, err := e.evalExpr(argExprs[0]); err == nil {
				msg = formatValue(v)
			}
		}
		return true, nil, errPanic{msg: msg}

	case "int", "int8", "int16", "int32", "int64", "rune":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "int conversion arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		switch v.kind {
		case vkInt:
			return true, []Value{intVal(v.i)}, nil
		case vkUint:
			return true, []Value{intVal(int64(v.u))}, nil
		case vkFloat:
			return true, []Value{intVal(int64(v.f))}, nil
		default:
			return true, nil, errFallback{reason: "cannot convert to int"}
		}

	case "uint", "uint8", "uint16", "uint32", "uint64", "byte":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "uint conversion arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		switch v.kind {
		case vkInt:
			return true, []Value{uintVal(uint64(v.i))}, nil
		case vkUint:
			return true, []Value{uintVal(v.u)}, nil
		case vkFloat:
			return true, []Value{uintVal(uint64(v.f))}, nil
		default:
			return true, nil, errFallback{reason: "cannot convert to uint"}
		}

	case "float32", "float64":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "float conversion arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		if f, ok := v.asFloat(); ok {
			return true, []Value{floatVal(f)}, nil
		}
		return true, nil, errFallback{reason: "cannot convert to float"}

	case "string":
		if len(argExprs) != 1 {
			return true, nil, errFallback{reason: "string conversion arity"}
		}
		v, err := e.evalExpr(argExprs[0])
		if err != nil {
			return true, nil, err
		}
		switch v.kind {
		case vkString:
			return true, []Value{v}, nil
		case vkInt:
			return true, []Value{stringVal(string(rune(v.i)))}, nil
		case vkSlice:
			var b strings.Builder
			for _, el := range v.sl {
				n, ok := el.asInt()
				if !ok {
					return true, nil, errFallback{reason: "string([]T) non-byte"}
				}
				b.WriteByte(byte(n))
			}
			return true, []Value{stringVal(b.String())}, nil
		default:
			return true, nil, errFallback{reason: "cannot convert to string"}
		}
	}
	return false, nil, nil
}

func (e *evaluator) zeroForTypeExpr(t ast.Expr) Value {
	switch x := t.(type) {
	case *ast.Ident:
		switch x.Name {
		case "int", "int8", "int16", "int32", "int64", "rune":
			return intVal(0)
		case "uint", "uint8", "uint16", "uint32", "uint64", "byte":
			return uintVal(0)
		case "float32", "float64":
			return floatVal(0)
		case "bool":
			return boolVal(false)
		case "string":
			return stringVal("")
		case "error":
			return nilVal()
		default:
			if _, ok := e.env.Structs[x.Name]; ok {
				return Value{kind: vkStruct, st: &structVal{typeName: x.Name, fields: make(map[string]Value)}}
			}
		}
	case *ast.ArrayType:
		return sliceVal(nil)
	case *ast.MapType:
		return Value{kind: vkMap, isNil: true}
	case *ast.StarExpr:
		return Value{kind: vkPtr, isNil: true}
	}
	return nilVal()
}

func evalBasicLit(lit *ast.BasicLit) (Value, error) {
	switch lit.Kind {
	case token.INT:
		if v, err := strconv.ParseInt(lit.Value, 0, 64); err == nil {
			return intVal(v), nil
		}
		if u, err := strconv.ParseUint(lit.Value, 0, 64); err == nil {
			return uintVal(u), nil
		}
	case token.FLOAT:
		if f, err := strconv.ParseFloat(lit.Value, 64); err == nil {
			return floatVal(f), nil
		}
	case token.CHAR:
		if s, err := strconv.Unquote(lit.Value); err == nil {
			rs := []rune(s)
			if len(rs) == 1 {
				return intVal(int64(rs[0])), nil
			}
		}
	case token.STRING:
		if s, err := strconv.Unquote(lit.Value); err == nil {
			return stringVal(s), nil
		}
	}
	return Value{}, errFallback{reason: "unsupported literal " + lit.Value}
}

func evalUnary(op token.Token, v Value) (Value, error) {
	switch op {
	case token.SUB:
		switch v.kind {
		case vkInt:
			return intVal(-v.i), nil
		case vkFloat:
			return floatVal(-v.f), nil
		}
	case token.ADD:
		return v, nil
	case token.NOT:
		if v.kind == vkBool {
			return boolVal(!v.b), nil
		}
	case token.XOR:
		if v.kind == vkInt {
			return intVal(^v.i), nil
		}
		if v.kind == vkUint {
			return uintVal(^v.u), nil
		}
	}
	return Value{}, errFallback{reason: "unsupported unary op " + op.String()}
}

func (e *evaluator) applyBinary(op token.Token, a, b Value) (Value, error) {
	switch op {
	case token.EQL:
		return boolVal(valuesEqual(a, b)), nil
	case token.NEQ:
		return boolVal(!valuesEqual(a, b)), nil
	case token.LSS, token.LEQ, token.GTR, token.GEQ:
		cmp, err := compareValues(a, b)
		if err != nil {
			return Value{}, err
		}
		switch op {
		case token.LSS:
			return boolVal(cmp < 0), nil
		case token.LEQ:
			return boolVal(cmp <= 0), nil
		case token.GTR:
			return boolVal(cmp > 0), nil
		case token.GEQ:
			return boolVal(cmp >= 0), nil
		}
	}

	if a.kind == vkString && b.kind == vkString && op == token.ADD {
		return stringVal(a.s + b.s), nil
	}

	if a.kind == vkFloat || b.kind == vkFloat {
		fa, ok1 := a.asFloat()
		fb, ok2 := b.asFloat()
		if !ok1 || !ok2 {
			return Value{}, errFallback{reason: "non-numeric float op"}
		}
		switch op {
		case token.ADD:
			return floatVal(fa + fb), nil
		case token.SUB:
			return floatVal(fa - fb), nil
		case token.MUL:
			return floatVal(fa * fb), nil
		case token.QUO:
			return floatVal(fa / fb), nil
		}
	}

	ia, ok1 := a.asInt()
	ib, ok2 := b.asInt()
	if ok1 && ok2 {
		switch op {
		case token.ADD:
			return intVal(ia + ib), nil
		case token.SUB:
			return intVal(ia - ib), nil
		case token.MUL:
			return intVal(ia * ib), nil
		case token.QUO:
			if ib == 0 {
				return Value{}, errPanic{msg: "runtime error: integer divide by zero"}
			}
			return intVal(ia / ib), nil
		case token.REM:
			if ib == 0 {
				return Value{}, errPanic{msg: "runtime error: integer divide by zero"}
			}
			return intVal(ia % ib), nil
		case token.AND:
			return intVal(ia & ib), nil
		case token.OR:
			return intVal(ia | ib), nil
		case token.XOR:
			return intVal(ia ^ ib), nil
		case token.AND_NOT:
			return intVal(ia &^ ib), nil
		case token.SHL:
			if ib < 0 {
				return Value{}, errPanic{msg: "runtime error: negative shift amount"}
			}
			return intVal(ia << uint(ib)), nil
		case token.SHR:
			if ib < 0 {
				return Value{}, errPanic{msg: "runtime error: negative shift amount"}
			}
			return intVal(ia >> uint(ib)), nil
		}
	}
	return Value{}, errFallback{reason: "unsupported binary op " + op.String()}
}

func compoundToBinary(tok token.Token) token.Token {
	switch tok {
	case token.ADD_ASSIGN:
		return token.ADD
	case token.SUB_ASSIGN:
		return token.SUB
	case token.MUL_ASSIGN:
		return token.MUL
	case token.QUO_ASSIGN:
		return token.QUO
	case token.REM_ASSIGN:
		return token.REM
	case token.AND_ASSIGN:
		return token.AND
	case token.OR_ASSIGN:
		return token.OR
	case token.XOR_ASSIGN:
		return token.XOR
	case token.SHL_ASSIGN:
		return token.SHL
	case token.SHR_ASSIGN:
		return token.SHR
	default:
		return token.ILLEGAL
	}
}

func baseTypeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return baseTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return baseTypeName(t.X)
	case *ast.IndexListExpr:
		return baseTypeName(t.X)
	default:
		return ""
	}
}
