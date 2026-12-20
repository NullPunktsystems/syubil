// Package testengine provides contract-guided adversarial property & boundary
// test generation, counterexample shrinking, and a two-stage fast test
// orchestrator (millisecond static fail-fast + parallel go test -json + JUnit).
package testengine

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
)

// ParamSpec describes a Go function parameter or return value.
type ParamSpec struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// FuncSpec describes a parsed Go function and its optional //syubil: contract.
type FuncSpec struct {
	Package  string                 `json:"package"`
	Name     string                 `json:"name"`
	RecvType string                 `json:"recv_type,omitempty"`
	File     string                 `json:"file"`
	Line     int                    `json:"line"`
	Params   []ParamSpec            `json:"params"`
	Results  []ParamSpec            `json:"results"`
	Contract *contract.FuncContract `json:"-"`
}

// Vector represents a single synthesized adversarial or boundary input value
// along with its valid Go source literal representation.
type Vector struct {
	Kind        string  `json:"kind"`
	GoLiteral   string  `json:"go_literal"`
	FloatVal    float64 `json:"float_val,omitempty"`
	IntVal      int64   `json:"int_val,omitempty"`
	HasNumeric  bool    `json:"has_numeric,omitempty"`
	StringVal   string  `json:"string_val,omitempty"`
	BoolVal     bool    `json:"bool_val,omitempty"`
	IsNil       bool    `json:"is_nil,omitempty"`
	NeedsMath   bool    `json:"needs_math,omitempty"`
	Description string  `json:"description,omitempty"`
}

// BoundaryHints captures numeric and length constants extracted from
// //syubil:requires contract directives for a specific parameter.
type BoundaryHints struct {
	Floats       []float64
	Ints         []int64
	Lengths      []int
	RequireNonNil bool
	RequireFinite bool
}

// ExtractBoundaryHints walks all //syubil:requires expressions on fc and
// collects constant boundary values referencing paramName.
func ExtractBoundaryHints(paramName string, fc *contract.FuncContract) BoundaryHints {
	var hints BoundaryHints
	if fc == nil || paramName == "" {
		return hints
	}
	floatSeen := make(map[uint64]struct{})
	intSeen := make(map[int64]struct{})
	lenSeen := make(map[int]struct{})

	addFloat := func(v float64) {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return
		}
		bits := math.Float64bits(v)
		if _, ok := floatSeen[bits]; !ok {
			floatSeen[bits] = struct{}{}
			hints.Floats = append(hints.Floats, v)
		}
	}
	addInt := func(v int64) {
		if _, ok := intSeen[v]; !ok {
			intSeen[v] = struct{}{}
			hints.Ints = append(hints.Ints, v)
		}
	}
	addLen := func(n int) {
		if n < 0 {
			n = 0
		}
		if n > 64 {
			n = 64
		}
		if _, ok := lenSeen[n]; !ok {
			lenSeen[n] = struct{}{}
			hints.Lengths = append(hints.Lengths, n)
		}
	}

	var walk func(e contract.Expr)
	walk = func(e contract.Expr) {
		if e == nil {
			return
		}
		switch n := e.(type) {
		case *contract.CallExpr:
			if len(n.Args) == 1 {
				if id, ok := n.Args[0].(*contract.IdentExpr); ok && id.Name == paramName {
					switch n.Name {
					case "finite":
						hints.RequireFinite = true
					case "nonnil":
						hints.RequireNonNil = true
					}
				}
			}
			for _, a := range n.Args {
				walk(a)
			}
		case *contract.UnaryExpr:
			walk(n.X)
		case *contract.BinaryExpr:
			if isComparisonOp(n.Op) {
				extractComparisonHint(paramName, n.Left, n.Right, &hints, addFloat, addInt, addLen)
				extractComparisonHint(paramName, n.Right, n.Left, &hints, addFloat, addInt, addLen)
			}
			walk(n.Left)
			walk(n.Right)
		}
	}

	for _, dir := range fc.Requires {
		walk(dir.Expr)
	}
	sort.Float64s(hints.Floats)
	sort.Slice(hints.Ints, func(i, j int) bool { return hints.Ints[i] < hints.Ints[j] })
	sort.Ints(hints.Lengths)
	return hints
}

func isComparisonOp(op contract.TokenKind) bool {
	switch op {
	case contract.TokLT, contract.TokLE, contract.TokGT, contract.TokGE, contract.TokEQ, contract.TokNE:
		return true
	default:
		return false
	}
}

func extractComparisonHint(
	paramName string,
	lhs, rhs contract.Expr,
	hints *BoundaryHints,
	addFloat func(float64),
	addInt func(int64),
	addLen func(int),
) {
	// Check param != nil
	if id, ok := lhs.(*contract.IdentExpr); ok && id.Name == paramName {
		if _, isNil := rhs.(*contract.NilExpr); isNil {
			hints.RequireNonNil = true
			return
		}
		if f, i, isInt, ok := evalConstNumber(rhs); ok {
			addFloat(f)
			if isInt {
				addInt(i)
			} else if f >= float64(math.MinInt64) && f <= float64(math.MaxInt64) && math.Trunc(f) == f {
				addInt(int64(f))
			}
		}
		return
	}

	// Check len(param) op C or abs(param) op C
	if call, ok := lhs.(*contract.CallExpr); ok && len(call.Args) == 1 {
		id, ok := call.Args[0].(*contract.IdentExpr)
		if !ok || id.Name != paramName {
			return
		}
		f, i, isInt, ok := evalConstNumber(rhs)
		if !ok {
			return
		}
		switch call.Name {
		case "len":
			c := int(f)
			if isInt {
				c = int(i)
			}
			if c > 0 {
				addLen(c - 1)
			}
			addLen(c)
			addLen(c + 1)
		case "abs":
			addFloat(f)
			addFloat(-f)
			if isInt {
				addInt(i)
				if i != math.MinInt64 {
					addInt(-i)
				}
			}
		}
	}
}

func evalConstNumber(e contract.Expr) (float64, int64, bool, bool) {
	switch n := e.(type) {
	case *contract.NumberExpr:
		return n.FloatVal, n.IntVal, n.IsInt, true
	case *contract.UnaryExpr:
		f, i, isInt, ok := evalConstNumber(n.X)
		if !ok {
			return 0, 0, false, false
		}
		if n.Op == contract.TokMinus {
			if isInt && i != math.MinInt64 {
				return -f, -i, true, true
			}
			return -f, 0, false, true
		}
		if n.Op == contract.TokPlus {
			return f, i, isInt, true
		}
	}
	return 0, 0, false, false
}

// GenerateBoundaryVectors synthesizes comprehensive, deterministic adversarial
// edge-case and contract-boundary vectors for a single Go parameter.
func GenerateBoundaryVectors(param ParamSpec, fc *contract.FuncContract) []Vector {
	hints := ExtractBoundaryHints(param.Name, fc)
	typ := strings.TrimSpace(param.Type)

	switch typ {
	case "float64":
		return generateFloat64Vectors(hints)
	case "float32":
		return generateFloat32Vectors(hints)
	case "int":
		return generateSignedIntVectors("int", math.MinInt, math.MaxInt, hints)
	case "int64":
		return generateSignedIntVectors("int64", math.MinInt64, math.MaxInt64, hints)
	case "int32":
		return generateSignedIntVectors("int32", math.MinInt32, math.MaxInt32, hints)
	case "int16":
		return generateSignedIntVectors("int16", math.MinInt16, math.MaxInt16, hints)
	case "int8":
		return generateSignedIntVectors("int8", math.MinInt8, math.MaxInt8, hints)
	case "uint":
		return generateUnsignedIntVectors("uint", math.MaxUint, hints)
	case "uint64":
		return generateUnsignedIntVectors("uint64", math.MaxUint64, hints)
	case "uint32":
		return generateUnsignedIntVectors("uint32", math.MaxUint32, hints)
	case "uint16":
		return generateUnsignedIntVectors("uint16", math.MaxUint16, hints)
	case "uint8", "byte":
		return generateUnsignedIntVectors(typ, math.MaxUint8, hints)
	case "string":
		return generateStringVectors(hints)
	case "[]byte":
		return generateByteSliceVectors(hints)
	case "bool":
		return []Vector{
			{Kind: "bool_false", GoLiteral: "false", BoolVal: false, Description: "boolean false"},
			{Kind: "bool_true", GoLiteral: "true", BoolVal: true, Description: "boolean true"},
		}
	}

	if strings.HasPrefix(typ, "[]") {
		return generateSliceVectors(typ, typ[2:], hints)
	}
	if strings.HasPrefix(typ, "*") {
		return generatePointerVectors(typ, typ[1:])
	}
	return nil
}

func generateFloat64Vectors(hints BoundaryHints) []Vector {
	out := []Vector{
		{Kind: "nan", GoLiteral: "math.NaN()", FloatVal: math.NaN(), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 NaN"},
		{Kind: "pos_inf", GoLiteral: "math.Inf(1)", FloatVal: math.Inf(1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 +Inf"},
		{Kind: "neg_inf", GoLiteral: "math.Inf(-1)", FloatVal: math.Inf(-1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 -Inf"},
		{Kind: "neg_zero", GoLiteral: "math.Copysign(0, -1)", FloatVal: math.Copysign(0, -1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 -0.0"},
		{Kind: "zero", GoLiteral: "0.0", FloatVal: 0.0, HasNumeric: true, Description: "zero"},
		{Kind: "smallest_nonzero", GoLiteral: "math.SmallestNonzeroFloat64", FloatVal: math.SmallestNonzeroFloat64, HasNumeric: true, NeedsMath: true, Description: "smallest positive subnormal float64"},
		{Kind: "neg_smallest_nonzero", GoLiteral: "-math.SmallestNonzeroFloat64", FloatVal: -math.SmallestNonzeroFloat64, HasNumeric: true, NeedsMath: true, Description: "largest negative subnormal float64"},
		{Kind: "max_float", GoLiteral: "math.MaxFloat64", FloatVal: math.MaxFloat64, HasNumeric: true, NeedsMath: true, Description: "maximum finite float64"},
		{Kind: "neg_max_float", GoLiteral: "-math.MaxFloat64", FloatVal: -math.MaxFloat64, HasNumeric: true, NeedsMath: true, Description: "minimum finite float64"},
		{Kind: "neg_one", GoLiteral: "-1.0", FloatVal: -1.0, HasNumeric: true, Description: "negative unity"},
		{Kind: "one", GoLiteral: "1.0", FloatVal: 1.0, HasNumeric: true, Description: "positive unity"},
	}

	seen := make(map[string]struct{}, len(out)+len(hints.Floats)*5)
	for _, v := range out {
		seen[v.GoLiteral] = struct{}{}
	}
	appendFloat := func(kind string, val float64, desc string) {
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return
		}
		lit := formatFloat64Literal(val)
		if _, dup := seen[lit]; dup {
			return
		}
		seen[lit] = struct{}{}
		out = append(out, Vector{
			Kind:        kind,
			GoLiteral:   lit,
			FloatVal:    val,
			HasNumeric:  true,
			Description: desc,
		})
	}

	for _, c := range hints.Floats {
		appendFloat("boundary_minus_ulp", math.Nextafter(c, math.Inf(-1)), fmt.Sprintf("1 ULP below requires constant %g", c))
		appendFloat("boundary_eq", c, fmt.Sprintf("exact requires constant %g", c))
		appendFloat("boundary_plus_ulp", math.Nextafter(c, math.Inf(1)), fmt.Sprintf("1 ULP above requires constant %g", c))
		appendFloat("boundary_minus_one", c-1.0, fmt.Sprintf("requires constant %g - 1", c))
		appendFloat("boundary_plus_one", c+1.0, fmt.Sprintf("requires constant %g + 1", c))
	}
	return out
}

func generateFloat32Vectors(hints BoundaryHints) []Vector {
	out := []Vector{
		{Kind: "nan", GoLiteral: "float32(math.NaN())", FloatVal: math.NaN(), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 float32 NaN"},
		{Kind: "pos_inf", GoLiteral: "float32(math.Inf(1))", FloatVal: math.Inf(1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 float32 +Inf"},
		{Kind: "neg_inf", GoLiteral: "float32(math.Inf(-1))", FloatVal: math.Inf(-1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 float32 -Inf"},
		{Kind: "neg_zero", GoLiteral: "float32(math.Copysign(0, -1))", FloatVal: math.Copysign(0, -1), HasNumeric: true, NeedsMath: true, Description: "IEEE-754 float32 -0.0"},
		{Kind: "zero", GoLiteral: "float32(0)", FloatVal: 0, HasNumeric: true, Description: "zero"},
		{Kind: "smallest_nonzero", GoLiteral: "float32(math.SmallestNonzeroFloat32)", FloatVal: math.SmallestNonzeroFloat32, HasNumeric: true, NeedsMath: true, Description: "smallest positive subnormal float32"},
		{Kind: "max_float", GoLiteral: "float32(math.MaxFloat32)", FloatVal: math.MaxFloat32, HasNumeric: true, NeedsMath: true, Description: "maximum finite float32"},
		{Kind: "neg_max_float", GoLiteral: "float32(-math.MaxFloat32)", FloatVal: -math.MaxFloat32, HasNumeric: true, NeedsMath: true, Description: "minimum finite float32"},
		{Kind: "neg_one", GoLiteral: "float32(-1)", FloatVal: -1, HasNumeric: true, Description: "negative unity"},
		{Kind: "one", GoLiteral: "float32(1)", FloatVal: 1, HasNumeric: true, Description: "positive unity"},
	}

	seen := make(map[string]struct{}, len(out)+len(hints.Floats)*3)
	for _, v := range out {
		seen[v.GoLiteral] = struct{}{}
	}
	for _, c := range hints.Floats {
		if math.Abs(c) > math.MaxFloat32 {
			continue
		}
		f32 := float32(c)
		candidates := []struct {
			kind string
			val  float32
		}{
			{"boundary_minus_ulp", math.Nextafter32(f32, float32(math.Inf(-1)))},
			{"boundary_eq", f32},
			{"boundary_plus_ulp", math.Nextafter32(f32, float32(math.Inf(1)))},
		}
		for _, cand := range candidates {
			if math.IsNaN(float64(cand.val)) || math.IsInf(float64(cand.val), 0) {
				continue
			}
			lit := fmt.Sprintf("float32(%s)", strconv.FormatFloat(float64(cand.val), 'g', 9, 32))
			if _, dup := seen[lit]; dup {
				continue
			}
			seen[lit] = struct{}{}
			out = append(out, Vector{
				Kind:        cand.kind,
				GoLiteral:   lit,
				FloatVal:    float64(cand.val),
				HasNumeric:  true,
				Description: fmt.Sprintf("float32 boundary near %g", c),
			})
		}
	}
	return out
}

func generateSignedIntVectors(typ string, minVal, maxVal int64, hints BoundaryHints) []Vector {
	minConst, maxConst, needsMath := signedBoundsLiteral(typ, minVal, maxVal)
	out := []Vector{
		{Kind: "min_int", GoLiteral: minConst, IntVal: minVal, FloatVal: float64(minVal), HasNumeric: true, NeedsMath: needsMath, Description: "minimum " + typ},
		{Kind: "max_int", GoLiteral: maxConst, IntVal: maxVal, FloatVal: float64(maxVal), HasNumeric: true, NeedsMath: needsMath, Description: "maximum " + typ},
		{Kind: "zero", GoLiteral: wrapIntLit(typ, 0), IntVal: 0, FloatVal: 0, HasNumeric: true, Description: "zero"},
		{Kind: "neg_one", GoLiteral: wrapIntLit(typ, -1), IntVal: -1, FloatVal: -1, HasNumeric: true, Description: "negative one"},
		{Kind: "one", GoLiteral: wrapIntLit(typ, 1), IntVal: 1, FloatVal: 1, HasNumeric: true, Description: "positive one"},
	}

	seen := map[int64]struct{}{
		minVal: {},
		maxVal: {},
		0:      {},
		-1:     {},
		1:      {},
	}
	appendInt := func(kind string, v int64, desc string) {
		if v < minVal || v > maxVal {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, Vector{
			Kind:        kind,
			GoLiteral:   wrapIntLit(typ, v),
			IntVal:      v,
			FloatVal:    float64(v),
			HasNumeric:  true,
			Description: desc,
		})
	}

	for _, c := range hints.Ints {
		if c > minVal {
			appendInt("boundary_minus", c-1, fmt.Sprintf("requires constant %d - 1", c))
		}
		appendInt("boundary_eq", c, fmt.Sprintf("exact requires constant %d", c))
		if c < maxVal {
			appendInt("boundary_plus", c+1, fmt.Sprintf("requires constant %d + 1", c))
		}
	}
	return out
}

func signedBoundsLiteral(typ string, minVal, maxVal int64) (string, string, bool) {
	switch typ {
	case "int":
		return "math.MinInt", "math.MaxInt", true
	case "int64":
		return "int64(math.MinInt64)", "int64(math.MaxInt64)", true
	case "int32":
		return "int32(math.MinInt32)", "int32(math.MaxInt32)", true
	case "int16":
		return "int16(math.MinInt16)", "int16(math.MaxInt16)", true
	case "int8":
		return "int8(math.MinInt8)", "int8(math.MaxInt8)", true
	default:
		return wrapIntLit(typ, minVal), wrapIntLit(typ, maxVal), false
	}
}

//syubil:table wrapIntLit | ("int", 42)->"42" | ("int64", -1)->"int64(-1)" | ("int32", 0)->"int32(0)"
func wrapIntLit(typ string, v int64) string {
	if typ == "int" {
		return strconv.FormatInt(v, 10)
	}
	return fmt.Sprintf("%s(%d)", typ, v)
}

func generateUnsignedIntVectors(typ string, maxVal uint64, hints BoundaryHints) []Vector {
	maxLit, needsMath := unsignedMaxLiteral(typ, maxVal)
	out := []Vector{
		{Kind: "zero", GoLiteral: fmt.Sprintf("%s(0)", typ), IntVal: 0, FloatVal: 0, HasNumeric: true, Description: "zero"},
		{Kind: "one", GoLiteral: fmt.Sprintf("%s(1)", typ), IntVal: 1, FloatVal: 1, HasNumeric: true, Description: "one"},
		{Kind: "max_uint", GoLiteral: maxLit, FloatVal: float64(maxVal), HasNumeric: true, NeedsMath: needsMath, Description: "maximum " + typ},
	}

	seen := map[uint64]struct{}{0: {}, 1: {}, maxVal: {}}
	appendUint := func(kind string, v uint64, desc string) {
		if v > maxVal {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, Vector{
			Kind:        kind,
			GoLiteral:   fmt.Sprintf("%s(%d)", typ, v),
			FloatVal:    float64(v),
			HasNumeric:  true,
			Description: desc,
		})
	}
	for _, c := range hints.Ints {
		if c < 0 {
			continue
		}
		u := uint64(c)
		if u > 0 {
			appendUint("boundary_minus", u-1, fmt.Sprintf("requires constant %d - 1", c))
		}
		appendUint("boundary_eq", u, fmt.Sprintf("exact requires constant %d", c))
		if u < maxVal {
			appendUint("boundary_plus", u+1, fmt.Sprintf("requires constant %d + 1", c))
		}
	}
	return out
}

func unsignedMaxLiteral(typ string, maxVal uint64) (string, bool) {
	switch typ {
	case "uint":
		return "uint(math.MaxUint)", true
	case "uint64":
		return "uint64(math.MaxUint64)", true
	case "uint32":
		return "uint32(math.MaxUint32)", true
	case "uint16":
		return "uint16(math.MaxUint16)", true
	case "uint8", "byte":
		return fmt.Sprintf("%s(math.MaxUint8)", typ), true
	default:
		return fmt.Sprintf("%s(%d)", typ, maxVal), false
	}
}

func generateStringVectors(hints BoundaryHints) []Vector {
	out := []Vector{
		{Kind: "empty_string", GoLiteral: `""`, StringVal: "", Description: "empty string"},
		{Kind: "invalid_utf8", GoLiteral: `string([]byte{0xff, 0xfe, 0xfd})`, StringVal: string([]byte{0xff, 0xfe, 0xfd}), Description: "invalid UTF-8 byte sequence"},
		{Kind: "null_byte", GoLiteral: `"\x00"`, StringVal: "\x00", Description: "embedded NUL byte"},
		{Kind: "unicode_zwsp", GoLiteral: `"a\u200b\U0001f680"`, StringVal: "a\u200b🚀", Description: "multi-byte UTF-8 and zero-width space"},
		{Kind: "whitespace", GoLiteral: `" \t\r\n"`, StringVal: " \t\r\n", Description: "whitespace only"},
		{Kind: "path_traversal", GoLiteral: `"../../../etc/passwd"`, StringVal: "../../../etc/passwd", Description: "path traversal payload"},
	}
	seen := make(map[string]struct{}, len(out)+len(hints.Lengths))
	for _, v := range out {
		seen[v.GoLiteral] = struct{}{}
	}
	for _, n := range hints.Lengths {
		s := strings.Repeat("a", n)
		lit := strconv.Quote(s)
		if _, dup := seen[lit]; dup {
			continue
		}
		seen[lit] = struct{}{}
		out = append(out, Vector{
			Kind:        "boundary_len",
			GoLiteral:   lit,
			StringVal:   s,
			Description: fmt.Sprintf("string of boundary length %d", n),
		})
	}
	return out
}

func generateByteSliceVectors(hints BoundaryHints) []Vector {
	out := []Vector{
		{Kind: "nil_slice", GoLiteral: "[]byte(nil)", IsNil: true, Description: "nil byte slice"},
		{Kind: "empty_slice", GoLiteral: "[]byte{}", Description: "empty non-nil byte slice"},
		{Kind: "invalid_utf8", GoLiteral: "[]byte{0xff, 0xfe, 0xfd}", Description: "invalid UTF-8 bytes"},
		{Kind: "single_zero", GoLiteral: "[]byte{0x00}", Description: "single NUL byte"},
	}
	seen := make(map[string]struct{}, len(out)+len(hints.Lengths))
	for _, v := range out {
		seen[v.GoLiteral] = struct{}{}
	}
	for _, n := range hints.Lengths {
		if n == 0 {
			continue
		}
		elems := make([]string, n)
		for i := range elems {
			elems[i] = "0x61"
		}
		lit := "[]byte{" + strings.Join(elems, ", ") + "}"
		if _, dup := seen[lit]; dup {
			continue
		}
		seen[lit] = struct{}{}
		out = append(out, Vector{
			Kind:        "boundary_len",
			GoLiteral:   lit,
			Description: fmt.Sprintf("byte slice of boundary length %d", n),
		})
	}
	return out
}

func generateSliceVectors(sliceType, elemType string, hints BoundaryHints) []Vector {
	out := []Vector{
		{Kind: "nil_slice", GoLiteral: fmt.Sprintf("%s(nil)", sliceType), IsNil: true, Description: "nil " + sliceType},
		{Kind: "empty_slice", GoLiteral: fmt.Sprintf("%s{}", sliceType), Description: "empty " + sliceType},
	}

	elemVecs := GenerateBoundaryVectors(ParamSpec{Name: "elem", Type: elemType}, nil)
	if len(elemVecs) > 0 {
		// Single-element slices for the first few distinct adversarial values.
		limit := 4
		if len(elemVecs) < limit {
			limit = len(elemVecs)
		}
		for i := 0; i < limit; i++ {
			ev := elemVecs[i]
			out = append(out, Vector{
				Kind:        "single_" + ev.Kind,
				GoLiteral:   fmt.Sprintf("%s{%s}", sliceType, ev.GoLiteral),
				NeedsMath:   ev.NeedsMath,
				Description: fmt.Sprintf("1-element %s with %s", sliceType, ev.Kind),
			})
		}
		// Boundary-length slices derived from len(s) contract constraints.
		zeroElem := defaultElemLiteral(elemType)
		if zeroElem != "" {
			for _, n := range hints.Lengths {
				if n <= 1 {
					continue
				}
				elems := make([]string, n)
				for i := range elems {
					elems[i] = zeroElem
				}
				out = append(out, Vector{
					Kind:        "boundary_len",
					GoLiteral:   fmt.Sprintf("%s{%s}", sliceType, strings.Join(elems, ", ")),
					Description: fmt.Sprintf("%s of boundary length %d", sliceType, n),
				})
			}
		}
	}
	return out
}

func generatePointerVectors(ptrType, elemType string) []Vector {
	out := []Vector{
		{Kind: "nil_ptr", GoLiteral: fmt.Sprintf("(%s)(nil)", ptrType), IsNil: true, Description: "nil " + ptrType},
	}
	if zeroLit := defaultElemLiteral(elemType); zeroLit != "" {
		out = append(out, Vector{
			Kind:        "nonnil_zero",
			GoLiteral:   fmt.Sprintf("func() %s { v := %s(%s); return &v }()", ptrType, elemType, zeroLit),
			Description: "non-nil pointer to zero " + elemType,
		})
	}
	return out
}

//syubil:table defaultElemLiteral | ("float64")->"0.0" | ("int")->"0" | ("bool")->"false" | ("unknown")->""
func defaultElemLiteral(elemType string) string {
	switch elemType {
	case "float64", "float32":
		return "0.0"
	case "int", "int64", "int32", "int16", "int8", "uint", "uint64", "uint32", "uint16", "uint8", "byte":
		return "0"
	case "string":
		return `""`
	case "bool":
		return "false"
	default:
		return ""
	}
}

func formatFloat64Literal(v float64) string {
	s := strconv.FormatFloat(v, 'g', 17, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s
}

// ShrinkInt shrinks a failing int64 counterexample toward zero using binary
// search, returning the smallest-magnitude value that still satisfies fails.
func ShrinkInt(initial int64, fails func(int64) bool) (int64, int) {
	if fails == nil || !fails(initial) {
		return initial, 0
	}
	steps := 0
	best := initial
	if best == 0 {
		return 0, 0
	}
	// Quick canonical probes.
	for _, cand := range []int64{0, 1, -1} {
		if cand == best {
			continue
		}
		steps++
		if fails(cand) {
			best = cand
			if best == 0 {
				return 0, steps
			}
			break
		}
	}

	// Binary search between 0 and best without signed overflow.
	lo := int64(0)
	hi := best
	for i := 0; i < 64; i++ {
		diff := hi - lo
		if diff == 0 || diff == 1 || diff == -1 {
			break
		}
		mid := lo + diff/2
		if mid == lo || mid == hi {
			break
		}
		steps++
		if fails(mid) {
			best = mid
			hi = mid
		} else {
			lo = mid
		}
	}
	return best, steps
}

// ShrinkFloat shrinks a failing float64 counterexample toward simple finite
// values and zero using binary search + decimal rounding probes.
func ShrinkFloat(initial float64, fails func(float64) bool) (float64, int) {
	if fails == nil || !fails(initial) {
		return initial, 0
	}
	steps := 0
	best := initial

	// Probe canonical simple values first.
	for _, cand := range []float64{0.0, 1.0, -1.0, 0.5, -0.5} {
		if !math.IsNaN(best) && cand == best {
			continue
		}
		steps++
		if fails(cand) {
			best = cand
			if best == 0.0 {
				return 0.0, steps
			}
			break
		}
	}

	if math.IsNaN(best) || math.IsInf(best, 0) {
		return best, steps
	}

	lo := 0.0
	hi := best
	for i := 0; i < 60; i++ {
		mid := lo + (hi-lo)/2.0
		if mid == lo || mid == hi || math.IsNaN(mid) || math.IsInf(mid, 0) {
			break
		}
		steps++
		if fails(mid) {
			best = mid
			hi = mid
		} else {
			lo = mid
		}
	}

	// Try snapping best to cleaner integer or 1-decimal/2-decimal representation.
	for _, scale := range []float64{1, 10, 100} {
		snapped := math.Trunc(best*scale) / scale
		if snapped != best {
			steps++
			if fails(snapped) {
				best = snapped
				break
			}
		}
	}
	return best, steps
}

// ShrinkString shrinks a failing string counterexample via ddmin chunk
// elimination and character simplification.
func ShrinkString(initial string, fails func(string) bool) (string, int) {
	if fails == nil || !fails(initial) {
		return initial, 0
	}
	steps := 0
	best := initial
	if best == "" {
		return "", 0
	}
	steps++
	if fails("") {
		return "", steps
	}

	// Delta-debugging chunk deletion.
	chunk := len(best) / 2
	for chunk >= 1 {
		reduced := false
		for i := 0; i < len(best); i += chunk {
			end := i + chunk
			if end > len(best) {
				end = len(best)
			}
			cand := best[:i] + best[end:]
			if cand == best {
				continue
			}
			steps++
			if fails(cand) {
				best = cand
				reduced = true
				break
			}
		}
		if !reduced {
			chunk /= 2
		}
	}

	// Character simplification toward 'a'.
	buf := []byte(best)
	for i := range buf {
		if buf[i] == 'a' {
			continue
		}
		orig := buf[i]
		buf[i] = 'a'
		steps++
		if fails(string(buf)) {
			best = string(buf)
		} else {
			buf[i] = orig
		}
	}
	return best, steps
}

// ShrinkBytes shrinks a failing byte slice counterexample via ddmin chunk
// elimination and byte zeroing.
func ShrinkBytes(initial []byte, fails func([]byte) bool) ([]byte, int) {
	if fails == nil || !fails(initial) {
		return initial, 0
	}
	steps := 0
	best := append([]byte(nil), initial...)

	if best != nil {
		steps++
		if fails(nil) {
			return nil, steps
		}
	}
	if len(best) > 0 {
		steps++
		if fails([]byte{}) {
			return []byte{}, steps
		}
	}

	shrunk, extra := ShrinkSlice(best, fails)
	steps += extra
	best = shrunk

	for i := range best {
		if best[i] == 0 {
			continue
		}
		orig := best[i]
		best[i] = 0
		steps++
		if !fails(best) {
			best[i] = orig
		}
	}
	return best, steps
}

// ShrinkSlice shrinks a failing slice of any element type using ddmin chunk
// removal while preserving element order.
func ShrinkSlice[T any](initial []T, fails func([]T) bool) ([]T, int) {
	if fails == nil || !fails(initial) {
		return initial, 0
	}
	steps := 0
	best := append([]T(nil), initial...)
	if len(best) == 0 {
		return best, 0
	}

	chunk := len(best) / 2
	if chunk == 0 {
		chunk = 1
	}
	for chunk >= 1 && len(best) > 0 {
		reduced := false
		for i := 0; i < len(best); i += chunk {
			end := i + chunk
			if end > len(best) {
				end = len(best)
			}
			cand := make([]T, 0, len(best)-(end-i))
			cand = append(cand, best[:i]...)
			cand = append(cand, best[end:]...)
			steps++
			if fails(cand) {
				best = cand
				reduced = true
				break
			}
		}
		if !reduced {
			chunk /= 2
		} else if chunk > len(best) {
			chunk = len(best)
		}
	}
	return best, steps
}
