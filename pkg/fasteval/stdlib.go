// SPDX-License-Identifier: Apache-2.0

package fasteval

import (
	"bytes"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func evalStdlibConst(pkgPath, name string) (Value, bool) {
	if pkgPath == "math" {
		switch name {
		case "MaxInt":
			return intVal(math.MaxInt), true
		case "MinInt":
			return intVal(math.MinInt), true
		case "MaxInt64":
			return intVal(math.MaxInt64), true
		case "MinInt64":
			return intVal(math.MinInt64), true
		case "MaxInt32":
			return intVal(math.MaxInt32), true
		case "MinInt32":
			return intVal(math.MinInt32), true
		case "MaxUint64":
			return uintVal(math.MaxUint64), true
		case "Pi":
			return floatVal(math.Pi), true
		case "E":
			return floatVal(math.E), true
		case "MaxFloat64":
			return floatVal(math.MaxFloat64), true
		}
	}
	return Value{}, false
}

func evalStdlibCall(pkgPath, fn string, args []Value) ([]Value, error) {
	switch pkgPath {
	case "strings":
		return evalStringsCall(fn, args)
	case "math":
		return evalMathCall(fn, args)
	case "strconv":
		return evalStrconvCall(fn, args)
	case "errors":
		if fn == "New" && len(args) == 1 && args[0].kind == vkString {
			return []Value{errorVal(args[0].s, "")}, nil
		}
		if fn == "Is" && len(args) == 2 {
			return []Value{boolVal(valuesEqual(args[0], args[1]))}, nil
		}
	case "fmt":
		return evalFmtCall(fn, args)
	case "bytes":
		return evalBytesCall(fn, args)
	case "unicode":
		return evalUnicodeCall(fn, args)
	case "sort":
		return evalSortCall(fn, args)
	case "slices":
		return evalSlicesCall(fn, args)
	}
	return nil, errFallback{reason: fmt.Sprintf("unsupported stdlib call %s.%s", pkgPath, fn)}
}

func evalStringsCall(fn string, args []Value) ([]Value, error) {
	strArg := func(i int) (string, bool) {
		if i < len(args) && args[i].kind == vkString {
			return args[i].s, true
		}
		return "", false
	}
	switch fn {
	case "Contains":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{boolVal(strings.Contains(a, b))}, nil
		}
	case "HasPrefix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{boolVal(strings.HasPrefix(a, b))}, nil
		}
	case "HasSuffix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{boolVal(strings.HasSuffix(a, b))}, nil
		}
	case "TrimSpace":
		if a, ok := strArg(0); ok {
			return []Value{stringVal(strings.TrimSpace(a))}, nil
		}
	case "TrimPrefix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{stringVal(strings.TrimPrefix(a, b))}, nil
		}
	case "TrimSuffix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{stringVal(strings.TrimSuffix(a, b))}, nil
		}
	case "Trim":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{stringVal(strings.Trim(a, b))}, nil
		}
	case "ToLower":
		if a, ok := strArg(0); ok {
			return []Value{stringVal(strings.ToLower(a))}, nil
		}
	case "ToUpper":
		if a, ok := strArg(0); ok {
			return []Value{stringVal(strings.ToUpper(a))}, nil
		}
	case "EqualFold":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{boolVal(strings.EqualFold(a, b))}, nil
		}
	case "Index":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{intVal(int64(strings.Index(a, b)))}, nil
		}
	case "Count":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{intVal(int64(strings.Count(a, b)))}, nil
		}
	case "Repeat":
		a, ok1 := strArg(0)
		if ok1 && len(args) == 2 {
			n, ok2 := args[1].asInt()
			if ok2 && n >= 0 && n <= 10_000 {
				return []Value{stringVal(strings.Repeat(a, int(n)))}, nil
			}
		}
	case "ReplaceAll":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		c, ok3 := strArg(2)
		if ok1 && ok2 && ok3 {
			return []Value{stringVal(strings.ReplaceAll(a, b, c))}, nil
		}
	case "Replace":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		c, ok3 := strArg(2)
		if ok1 && ok2 && ok3 && len(args) == 4 {
			n, ok4 := args[3].asInt()
			if ok4 {
				return []Value{stringVal(strings.Replace(a, b, c, int(n)))}, nil
			}
		}
	case "Split":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			parts := strings.Split(a, b)
			elems := make([]Value, len(parts))
			for i, p := range parts {
				elems[i] = stringVal(p)
			}
			return []Value{sliceVal(elems)}, nil
		}
	case "Fields":
		if a, ok := strArg(0); ok {
			parts := strings.Fields(a)
			elems := make([]Value, len(parts))
			for i, p := range parts {
				elems[i] = stringVal(p)
			}
			return []Value{sliceVal(elems)}, nil
		}
	case "Join":
		if len(args) == 2 && args[0].kind == vkSlice && args[1].kind == vkString {
			parts := make([]string, len(args[0].sl))
			for i, el := range args[0].sl {
				if el.kind != vkString {
					return nil, errFallback{reason: "strings.Join non-string element"}
				}
				parts[i] = el.s
			}
			return []Value{stringVal(strings.Join(parts, args[1].s))}, nil
		}
	case "Cut":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			before, after, found := strings.Cut(a, b)
			return []Value{stringVal(before), stringVal(after), boolVal(found)}, nil
		}
	case "CutPrefix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			after, found := strings.CutPrefix(a, b)
			return []Value{stringVal(after), boolVal(found)}, nil
		}
	case "CutSuffix":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			before, found := strings.CutSuffix(a, b)
			return []Value{stringVal(before), boolVal(found)}, nil
		}
	case "LastIndex":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{intVal(int64(strings.LastIndex(a, b)))}, nil
		}
	case "TrimLeft":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{stringVal(strings.TrimLeft(a, b))}, nil
		}
	case "TrimRight":
		a, ok1 := strArg(0)
		b, ok2 := strArg(1)
		if ok1 && ok2 {
			return []Value{stringVal(strings.TrimRight(a, b))}, nil
		}
	}
	return nil, errFallback{reason: "unsupported strings." + fn}
}

func evalMathCall(fn string, args []Value) ([]Value, error) {
	fArg := func(i int) (float64, bool) {
		if i < len(args) {
			return args[i].asFloat()
		}
		return 0, false
	}
	switch fn {
	case "Abs":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Abs(x))}, nil
		}
	case "Floor":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Floor(x))}, nil
		}
	case "Ceil":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Ceil(x))}, nil
		}
	case "Round":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Round(x))}, nil
		}
	case "Trunc":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Trunc(x))}, nil
		}
	case "Sqrt":
		if x, ok := fArg(0); ok {
			return []Value{floatVal(math.Sqrt(x))}, nil
		}
	case "Max":
		x, ok1 := fArg(0)
		y, ok2 := fArg(1)
		if ok1 && ok2 {
			return []Value{floatVal(math.Max(x, y))}, nil
		}
	case "Min":
		x, ok1 := fArg(0)
		y, ok2 := fArg(1)
		if ok1 && ok2 {
			return []Value{floatVal(math.Min(x, y))}, nil
		}
	case "Pow":
		x, ok1 := fArg(0)
		y, ok2 := fArg(1)
		if ok1 && ok2 {
			return []Value{floatVal(math.Pow(x, y))}, nil
		}
	case "IsNaN":
		if x, ok := fArg(0); ok {
			return []Value{boolVal(math.IsNaN(x))}, nil
		}
	case "IsInf":
		x, ok1 := fArg(0)
		if ok1 && len(args) == 2 {
			sign, ok2 := args[1].asInt()
			if ok2 {
				return []Value{boolVal(math.IsInf(x, int(sign)))}, nil
			}
		}
	case "NaN":
		return []Value{floatVal(math.NaN())}, nil
	case "Inf":
		if len(args) == 1 {
			sign, ok := args[0].asInt()
			if ok {
				return []Value{floatVal(math.Inf(int(sign)))}, nil
			}
		}
	}
	return nil, errFallback{reason: "unsupported math." + fn}
}

func evalStrconvCall(fn string, args []Value) ([]Value, error) {
	switch fn {
	case "Atoi":
		if len(args) == 1 && args[0].kind == vkString {
			v, err := strconv.Atoi(args[0].s)
			if err != nil {
				return []Value{intVal(0), errorVal(err.Error(), "")}, nil
			}
			return []Value{intVal(int64(v)), nilVal()}, nil
		}
	case "Itoa":
		if len(args) == 1 {
			if n, ok := args[0].asInt(); ok {
				return []Value{stringVal(strconv.Itoa(int(n)))}, nil
			}
		}
	case "FormatInt":
		if len(args) == 2 {
			n, ok1 := args[0].asInt()
			base, ok2 := args[1].asInt()
			if ok1 && ok2 && base >= 2 && base <= 36 {
				return []Value{stringVal(strconv.FormatInt(n, int(base)))}, nil
			}
		}
	case "ParseInt":
		if len(args) == 3 && args[0].kind == vkString {
			base, ok1 := args[1].asInt()
			bits, ok2 := args[2].asInt()
			if ok1 && ok2 {
				v, err := strconv.ParseInt(args[0].s, int(base), int(bits))
				if err != nil {
					return []Value{intVal(0), errorVal(err.Error(), "")}, nil
				}
				return []Value{intVal(v), nilVal()}, nil
			}
		}
	case "FormatBool":
		if len(args) == 1 && args[0].kind == vkBool {
			return []Value{stringVal(strconv.FormatBool(args[0].b))}, nil
		}
	case "ParseBool":
		if len(args) == 1 && args[0].kind == vkString {
			v, err := strconv.ParseBool(args[0].s)
			if err != nil {
				return []Value{boolVal(false), errorVal(err.Error(), "")}, nil
			}
			return []Value{boolVal(v), nilVal()}, nil
		}
	case "Quote":
		if len(args) == 1 && args[0].kind == vkString {
			return []Value{stringVal(strconv.Quote(args[0].s))}, nil
		}
	case "Unquote":
		if len(args) == 1 && args[0].kind == vkString {
			v, err := strconv.Unquote(args[0].s)
			if err != nil {
				return []Value{stringVal(""), errorVal(err.Error(), "")}, nil
			}
			return []Value{stringVal(v), nilVal()}, nil
		}
	case "ParseFloat":
		if len(args) == 2 && args[0].kind == vkString {
			bits, ok := args[1].asInt()
			if ok {
				v, err := strconv.ParseFloat(args[0].s, int(bits))
				if err != nil {
					return []Value{floatVal(0), errorVal(err.Error(), "")}, nil
				}
				return []Value{floatVal(v), nilVal()}, nil
			}
		}
	}
	return nil, errFallback{reason: "unsupported strconv." + fn}
}

func evalFmtCall(fn string, args []Value) ([]Value, error) {
	if (fn == "Sprintf" || fn == "Errorf") && len(args) >= 1 && args[0].kind == vkString {
		goArgs := make([]any, len(args)-1)
		for i, a := range args[1:] {
			goArgs[i] = valueToGoAny(a)
		}
		s := fmt.Sprintf(args[0].s, goArgs...)
		if fn == "Errorf" {
			return []Value{errorVal(s, "")}, nil
		}
		return []Value{stringVal(s)}, nil
	}
	return nil, errFallback{reason: "unsupported fmt." + fn}
}

func evalBytesCall(fn string, args []Value) ([]Value, error) {
	toBytes := func(v Value) ([]byte, bool) {
		if v.kind != vkSlice {
			return nil, false
		}
		b := make([]byte, len(v.sl))
		for i, el := range v.sl {
			n, ok := el.asInt()
			if !ok {
				return nil, false
			}
			b[i] = byte(n)
		}
		return b, true
	}
	fromBytes := func(b []byte) Value {
		elems := make([]Value, len(b))
		for i, x := range b {
			elems[i] = intVal(int64(x))
		}
		return sliceVal(elems)
	}
	switch fn {
	case "Equal":
		if len(args) == 2 {
			a, ok1 := toBytes(args[0])
			b, ok2 := toBytes(args[1])
			if ok1 && ok2 {
				return []Value{boolVal(bytes.Equal(a, b))}, nil
			}
		}
	case "Contains":
		if len(args) == 2 {
			a, ok1 := toBytes(args[0])
			b, ok2 := toBytes(args[1])
			if ok1 && ok2 {
				return []Value{boolVal(bytes.Contains(a, b))}, nil
			}
		}
	case "TrimSpace":
		if len(args) == 1 {
			if a, ok := toBytes(args[0]); ok {
				return []Value{fromBytes(bytes.TrimSpace(a))}, nil
			}
		}
	case "ToLower":
		if len(args) == 1 {
			if a, ok := toBytes(args[0]); ok {
				return []Value{fromBytes(bytes.ToLower(a))}, nil
			}
		}
	case "ToUpper":
		if len(args) == 1 {
			if a, ok := toBytes(args[0]); ok {
				return []Value{fromBytes(bytes.ToUpper(a))}, nil
			}
		}
	}
	return nil, errFallback{reason: "unsupported bytes." + fn}
}

func evalUnicodeCall(fn string, args []Value) ([]Value, error) {
	if len(args) != 1 {
		return nil, errFallback{reason: "unsupported unicode." + fn}
	}
	r, ok := args[0].asInt()
	if !ok {
		return nil, errFallback{reason: "unicode non-rune arg"}
	}
	rn := rune(r)
	switch fn {
	case "IsLetter":
		return []Value{boolVal(unicode.IsLetter(rn))}, nil
	case "IsDigit":
		return []Value{boolVal(unicode.IsDigit(rn))}, nil
	case "IsSpace":
		return []Value{boolVal(unicode.IsSpace(rn))}, nil
	case "IsUpper":
		return []Value{boolVal(unicode.IsUpper(rn))}, nil
	case "IsLower":
		return []Value{boolVal(unicode.IsLower(rn))}, nil
	case "ToLower":
		return []Value{intVal(int64(unicode.ToLower(rn)))}, nil
	case "ToUpper":
		return []Value{intVal(int64(unicode.ToUpper(rn)))}, nil
	}
	return nil, errFallback{reason: "unsupported unicode." + fn}
}

func evalSortCall(fn string, args []Value) ([]Value, error) {
	if len(args) != 1 || args[0].kind != vkSlice {
		return nil, errFallback{reason: "unsupported sort." + fn}
	}
	switch fn {
	case "Ints":
		vals := make([]int, len(args[0].sl))
		for i, el := range args[0].sl {
			n, ok := el.asInt()
			if !ok {
				return nil, errFallback{reason: "sort.Ints non-int"}
			}
			vals[i] = int(n)
		}
		sort.Ints(vals)
		for i, v := range vals {
			args[0].sl[i] = intVal(int64(v))
		}
		return nil, nil
	case "Strings":
		vals := make([]string, len(args[0].sl))
		for i, el := range args[0].sl {
			if el.kind != vkString {
				return nil, errFallback{reason: "sort.Strings non-string"}
			}
			vals[i] = el.s
		}
		sort.Strings(vals)
		for i, v := range vals {
			args[0].sl[i] = stringVal(v)
		}
		return nil, nil
	}
	return nil, errFallback{reason: "unsupported sort." + fn}
}

func evalSlicesCall(fn string, args []Value) ([]Value, error) {
	switch fn {
	case "Contains":
		if len(args) == 2 && args[0].kind == vkSlice {
			for _, el := range args[0].sl {
				if valuesEqual(el, args[1]) {
					return []Value{boolVal(true)}, nil
				}
			}
			return []Value{boolVal(false)}, nil
		}
	case "Index":
		if len(args) == 2 && args[0].kind == vkSlice {
			for i, el := range args[0].sl {
				if valuesEqual(el, args[1]) {
					return []Value{intVal(int64(i))}, nil
				}
			}
			return []Value{intVal(-1)}, nil
		}
	case "Equal":
		if len(args) == 2 && args[0].kind == vkSlice && args[1].kind == vkSlice {
			return []Value{boolVal(valuesEqual(args[0], args[1]))}, nil
		}
	case "Clone":
		if len(args) == 1 && args[0].kind == vkSlice {
			if args[0].isNil {
				return []Value{sliceVal(nil)}, nil
			}
			cp := make([]Value, len(args[0].sl))
			copy(cp, args[0].sl)
			return []Value{sliceVal(cp)}, nil
		}
	case "Reverse":
		if len(args) == 1 && args[0].kind == vkSlice {
			sl := args[0].sl
			for i, j := 0, len(sl)-1; i < j; i, j = i+1, j-1 {
				sl[i], sl[j] = sl[j], sl[i]
			}
			return nil, nil
		}
	case "Min", "Max":
		if len(args) == 1 && args[0].kind == vkSlice {
			if len(args[0].sl) == 0 {
				return nil, errPanic{msg: "slices." + fn + ": empty list"}
			}
			best := args[0].sl[0]
			for _, cur := range args[0].sl[1:] {
				cmp, err := compareValues(cur, best)
				if err != nil {
					return nil, err
				}
				if (fn == "Min" && cmp < 0) || (fn == "Max" && cmp > 0) {
					best = cur
				}
			}
			return []Value{best}, nil
		}
	case "Sort":
		if len(args) == 1 && args[0].kind == vkSlice {
			sl := args[0].sl
			var cmpErr error
			sort.SliceStable(sl, func(i, j int) bool {
				if cmpErr != nil {
					return false
				}
				c, err := compareValues(sl[i], sl[j])
				if err != nil {
					cmpErr = err
					return false
				}
				return c < 0
			})
			if cmpErr != nil {
				return nil, cmpErr
			}
			return nil, nil
		}
	case "Compact":
		if len(args) == 1 && args[0].kind == vkSlice {
			sl := args[0].sl
			if len(sl) <= 1 {
				return []Value{args[0]}, nil
			}
			out := []Value{sl[0]}
			for _, el := range sl[1:] {
				if !valuesEqual(el, out[len(out)-1]) {
					out = append(out, el)
				}
			}
			return []Value{sliceVal(out)}, nil
		}
	}
	return nil, errFallback{reason: "unsupported slices." + fn}
}

func valueToGoAny(v Value) any {
	switch v.kind {
	case vkNil:
		return nil
	case vkBool:
		return v.b
	case vkInt:
		return v.i
	case vkUint:
		return v.u
	case vkFloat:
		return v.f
	case vkString:
		return v.s
	case vkError:
		if v.err == nil {
			return nil
		}
		return v.err.msg
	default:
		return formatValue(v)
	}
}
