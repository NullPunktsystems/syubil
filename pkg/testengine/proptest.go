package testengine

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
)

// PropTestOptions controls contract-guided property test generation.
type PropTestOptions struct {
	// MaxCasesPerFunc caps the number of synthesized test cases per function.
	// Defaults to 64 when <= 0.
	MaxCasesPerFunc int
	// IncludeUncontracted generates panic/NaN boundary tests for functions
	// without explicit //syubil: directives.
	IncludeUncontracted bool
	// CheckRequires emits precondition guards from //syubil:requires so
	// postconditions are only asserted on contract-valid inputs. Default true
	// when DefaultPropTestOptions is used.
	CheckRequires bool
	// Seed controls deterministic pseudo-random boundary fuzzing.
	Seed int64
	// GoBinary overrides the go executable used by RunGeneratedPropTests.
	GoBinary string
}

// DefaultPropTestOptions returns sensible defaults for property test generation.
func DefaultPropTestOptions() PropTestOptions {
	return PropTestOptions{
		MaxCasesPerFunc:     64,
		IncludeUncontracted: false,
		CheckRequires:       true,
		Seed:                0x57B11,
		GoBinary:            "go",
	}
}

// ExtractFuncSpecs scans parsed AST files and extracts top-level function
// signatures and their //syubil: contracts.
func ExtractFuncSpecs(fset *token.FileSet, files []*ast.File, pkgName string, onlyContracted bool) []FuncSpec {
	var specs []FuncSpec
	for _, f := range files {
		if f == nil {
			continue
		}
		if pkgName == "" && f.Name != nil {
			pkgName = f.Name.Name
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name == nil {
				continue
			}
			// Skip methods (require receiver construction) and special Go funcs.
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				continue
			}
			name := fn.Name.Name
			if name == "init" || name == "main" ||
				strings.HasPrefix(name, "Test") ||
				strings.HasPrefix(name, "Benchmark") ||
				strings.HasPrefix(name, "Fuzz") ||
				strings.HasPrefix(name, "Example") {
				continue
			}
			// Skip generic functions (cannot instantiate without type args).
			if fn.Type.TypeParams != nil && len(fn.Type.TypeParams.List) > 0 {
				continue
			}

			fc, _ := contract.Extract(fset, fn)
			if onlyContracted && fc.Empty() {
				continue
			}

			params, okParams := extractFieldList(fn.Type.Params, "p")
			if !okParams || len(params) == 0 {
				continue
			}
			results, _ := extractFieldList(fn.Type.Results, "r")

			var file string
			var line int
			if fset != nil && fn.Pos().IsValid() {
				pos := fset.Position(fn.Pos())
				file = pos.Filename
				line = pos.Line
			}
			specs = append(specs, FuncSpec{
				Package:  pkgName,
				Name:     name,
				File:     file,
				Line:     line,
				Params:   params,
				Results:  results,
				Contract: fc,
			})
		}
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].File != specs[j].File {
			return specs[i].File < specs[j].File
		}
		if specs[i].Line != specs[j].Line {
			return specs[i].Line < specs[j].Line
		}
		return specs[i].Name < specs[j].Name
	})
	return specs
}

// ExtractDirFuncSpecs parses all non-test Go files in dir and extracts FuncSpecs.
func ExtractDirFuncSpecs(dir string, onlyContracted bool) (string, []FuncSpec, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	pkgName := ""
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		f, err := parser.ParseFile(fset, full, nil, parser.ParseComments)
		if err != nil {
			return "", nil, fmt.Errorf("parse %s: %w", full, err)
		}
		if pkgName == "" {
			pkgName = f.Name.Name
		}
		if f.Name.Name == pkgName {
			files = append(files, f)
		}
	}
	return pkgName, ExtractFuncSpecs(fset, files, pkgName, onlyContracted), nil
}

func extractFieldList(fl *ast.FieldList, prefix string) ([]ParamSpec, bool) {
	if fl == nil || len(fl.List) == 0 {
		return nil, true
	}
	var out []ParamSpec
	idx := 0
	for _, field := range fl.List {
		// Reject variadic parameters for direct positional synthesis.
		if _, isEllipsis := field.Type.(*ast.Ellipsis); isEllipsis {
			return nil, false
		}
		typ := astTypeString(field.Type)
		if typ == "" {
			return nil, false
		}
		if len(field.Names) == 0 {
			out = append(out, ParamSpec{
				Name: fmt.Sprintf("%s%d", prefix, idx),
				Type: typ,
			})
			idx++
			continue
		}
		for _, id := range field.Names {
			name := id.Name
			if name == "_" {
				name = fmt.Sprintf("%s%d", prefix, idx)
			}
			out = append(out, ParamSpec{Name: name, Type: typ})
			idx++
		}
	}
	return out, true
}

func astTypeString(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		inner := astTypeString(t.X)
		if inner == "" {
			return ""
		}
		return "*" + inner
	case *ast.ArrayType:
		if t.Len != nil {
			return ""
		}
		inner := astTypeString(t.Elt)
		if inner == "" {
			return ""
		}
		return "[]" + inner
	default:
		return ""
	}
}

// ExprToGo translates a parsed //syubil: contract expression into a valid Go
// boolean or numeric expression. resultVar is substituted for the contract
// keyword "result". It returns (goExpr, needsMath, ok).
func ExprToGo(expr contract.Expr, resultVar string) (string, bool, bool) {
	if expr == nil {
		return "", false, false
	}
	switch n := expr.(type) {
	case *contract.IdentExpr:
		if n.Name == "result" && resultVar != "" {
			return resultVar, false, true
		}
		return n.Name, false, true
	case *contract.SelectorExpr:
		x, nm, ok := ExprToGo(n.X, resultVar)
		if !ok {
			return "", false, false
		}
		return x + "." + n.Sel, nm, true
	case *contract.NumberExpr:
		switch strings.ToLower(n.Raw) {
		case "nan":
			return "math.NaN()", true, true
		case "inf", "+inf":
			return "math.Inf(1)", true, true
		case "-inf":
			return "math.Inf(-1)", true, true
		default:
			return n.Raw, false, true
		}
	case *contract.BoolExpr:
		if n.Val {
			return "true", false, true
		}
		return "false", false, true
	case *contract.NilExpr:
		return "nil", false, true
	case *contract.UnaryExpr:
		x, nm, ok := ExprToGo(n.X, resultVar)
		if !ok {
			return "", false, false
		}
		return fmt.Sprintf("(%s%s)", n.Op.String(), x), nm, true
	case *contract.BinaryExpr:
		l, lm, lok := ExprToGo(n.Left, resultVar)
		r, rm, rok := ExprToGo(n.Right, resultVar)
		if !lok || !rok {
			return "", false, false
		}
		if n.Op == contract.TokImplies {
			return fmt.Sprintf("(!(%s) || (%s))", l, r), lm || rm, true
		}
		return fmt.Sprintf("(%s %s %s)", l, n.Op.String(), r), lm || rm, true
	case *contract.CallExpr:
		if len(n.Args) != 1 {
			return "", false, false
		}
		arg, am, ok := ExprToGo(n.Args[0], resultVar)
		if !ok {
			return "", false, false
		}
		switch n.Name {
		case "finite":
			return fmt.Sprintf("(!math.IsNaN(float64(%s)) && !math.IsInf(float64(%s), 0))", arg, arg), true, true
		case "nan":
			return fmt.Sprintf("math.IsNaN(float64(%s))", arg), true, true
		case "nonnil":
			return fmt.Sprintf("(%s != nil)", arg), am, true
		case "len":
			return fmt.Sprintf("len(%s)", arg), am, true
		case "abs":
			return fmt.Sprintf("math.Abs(float64(%s))", arg), true, true
		default:
			return "", false, false
		}
	default:
		return "", false, false
	}
}

// GeneratePropTestFile synthesizes a formatted, standalone Go test file
// (*_syubil_gen_test.go) containing contract-guided boundary & property tests
// for all supported functions in specs.
func GeneratePropTestFile(pkgName string, specs []FuncSpec, opts PropTestOptions) (string, int, error) {
	if pkgName == "" {
		return "", 0, fmt.Errorf("package name is required")
	}
	if opts.MaxCasesPerFunc <= 0 {
		opts.MaxCasesPerFunc = 64
	}
	if opts.Seed == 0 {
		opts.Seed = 0x57B11
	}

	var body bytes.Buffer
	needsMath := false
	generated := 0
	rng := rand.New(rand.NewSource(opts.Seed))

	for _, spec := range specs {
		if !opts.IncludeUncontracted && spec.Contract.Empty() {
			continue
		}
		paramVecs := make([][]Vector, len(spec.Params))
		supported := true
		for i, p := range spec.Params {
			vecs := GenerateBoundaryVectors(p, spec.Contract)
			if len(vecs) == 0 {
				supported = false
				break
			}
			// Append a few deterministic pseudo-random numeric vectors for coverage.
			vecs = appendRandomVectors(vecs, p.Type, rng, 4)
			paramVecs[i] = vecs
		}
		if !supported {
			continue
		}

		tuples := combineVectors(paramVecs, opts.MaxCasesPerFunc)
		if len(tuples) == 0 {
			continue
		}
		for _, tup := range tuples {
			for _, v := range tup {
				if v.NeedsMath {
					needsMath = true
				}
			}
		}

		fnCode, fnNeedsMath := emitFuncPropTest(spec, tuples, opts.CheckRequires)
		if fnNeedsMath {
			needsMath = true
		}
		body.WriteString(fnCode)
		body.WriteString("\n")
		generated++
	}

	if generated == 0 {
		return "", 0, nil
	}

	var full bytes.Buffer
	full.WriteString("// Code generated by syubil testengine; DO NOT EDIT.\n\n")
	fmt.Fprintf(&full, "package %s\n\n", pkgName)
	full.WriteString("import (\n")
	if needsMath {
		full.WriteString("\t\"math\"\n")
	}
	full.WriteString("\t\"testing\"\n")
	full.WriteString(")\n\n")
	full.Write(body.Bytes())

	formatted, err := format.Source(full.Bytes())
	if err != nil {
		return full.String(), generated, fmt.Errorf("format generated prop test: %w", err)
	}
	return string(formatted), generated, nil
}

func emitFuncPropTest(spec FuncSpec, tuples [][]Vector, checkRequires bool) (string, bool) {
	var buf bytes.Buffer
	needsMath := false

	fmt.Fprintf(&buf, "func TestSyubilProp_%s(t *testing.T) {\n", spec.Name)
	buf.WriteString("\tcases := []struct {\n")
	buf.WriteString("\t\tname string\n")
	for _, p := range spec.Params {
		fmt.Fprintf(&buf, "\t\t%s %s\n", p.Name, p.Type)
	}
	buf.WriteString("\t}{\n")
	for idx, tup := range tuples {
		kindParts := make([]string, len(tup))
		for i, v := range tup {
			kindParts[i] = v.Kind
		}
		caseName := fmt.Sprintf("case_%d_%s", idx, strings.Join(kindParts, "_"))
		fmt.Fprintf(&buf, "\t\t{name: %s", strconv.Quote(caseName))
		for i, p := range spec.Params {
			fmt.Fprintf(&buf, ", %s: %s", p.Name, tup[i].GoLiteral)
		}
		buf.WriteString("},\n")
	}
	buf.WriteString("\t}\n\n")

	buf.WriteString("\tfor _, tc := range cases {\n")
	for _, p := range spec.Params {
		fmt.Fprintf(&buf, "\t\t%s := tc.%s\n", p.Name, p.Name)
	}

	// Emit precondition guards from //syubil:requires.
	if checkRequires && spec.Contract != nil {
		for _, req := range spec.Contract.Requires {
			goExpr, nm, ok := ExprToGo(req.Expr, "")
			if !ok {
				continue
			}
			if nm {
				needsMath = true
			}
			fmt.Fprintf(&buf, "\t\tif !(%s) {\n\t\t\tcontinue\n\t\t}\n", goExpr)
		}
	}

	// Execute inside closure with panic recovery.
	buf.WriteString("\t\tfunc() {\n")
	buf.WriteString("\t\t\tdefer func() {\n")
	buf.WriteString("\t\t\t\tif r := recover(); r != nil {\n")
	fmt.Fprintf(&buf, "\t\t\t\t\tt.Errorf(\"%s(%%s) panicked: %%v\", tc.name, r)\n", spec.Name)
	buf.WriteString("\t\t\t\t}\n")
	buf.WriteString("\t\t\t}()\n")

	argNames := make([]string, len(spec.Params))
	for i, p := range spec.Params {
		argNames[i] = p.Name
	}

	resVar := ""
	if len(spec.Results) == 0 {
		fmt.Fprintf(&buf, "\t\t\t%s(%s)\n", spec.Name, strings.Join(argNames, ", "))
	} else {
		resNames := make([]string, len(spec.Results))
		for i := range spec.Results {
			resNames[i] = fmt.Sprintf("syubilRes%d", i)
		}
		resVar = resNames[0]
		fmt.Fprintf(&buf, "\t\t\t%s := %s(%s)\n", strings.Join(resNames, ", "), spec.Name, strings.Join(argNames, ", "))
		for _, rn := range resNames {
			fmt.Fprintf(&buf, "\t\t\t_ = %s\n", rn)
		}

		// Emit //syubil:no_nan check on float results.
		if spec.Contract != nil && spec.Contract.NoNaN {
			for i, r := range spec.Results {
				if r.Type == "float64" || r.Type == "float32" {
					needsMath = true
					fmt.Fprintf(&buf, "\t\t\tif math.IsNaN(float64(%s)) {\n", resNames[i])
					fmt.Fprintf(&buf, "\t\t\t\tt.Errorf(\"%s(%%s) violated //syubil:no_nan: got NaN\", tc.name)\n", spec.Name)
					buf.WriteString("\t\t\t}\n")
				}
			}
		}

		// Emit //syubil:no_nil check on nillable first result.
		if spec.Contract != nil && spec.Contract.NoNil {
			for i, r := range spec.Results {
				if isNillableType(r.Type) {
					fmt.Fprintf(&buf, "\t\t\tif %s == nil {\n", resNames[i])
					fmt.Fprintf(&buf, "\t\t\t\tt.Errorf(\"%s(%%s) violated //syubil:no_nil: got nil\", tc.name)\n", spec.Name)
					buf.WriteString("\t\t\t}\n")
				}
			}
		}

		// Emit //syubil:ensures postcondition checks.
		if spec.Contract != nil {
			for _, ens := range spec.Contract.Ensures {
				goExpr, nm, ok := ExprToGo(ens.Expr, resVar)
				if !ok {
					continue
				}
				if nm {
					needsMath = true
				}
				fmt.Fprintf(&buf, "\t\t\tif !(%s) {\n", goExpr)
				fmt.Fprintf(&buf, "\t\t\t\tt.Errorf(\"%s(%%s) violated ensures %s: got %%v\", tc.name, %s)\n",
					spec.Name, escapePercent(ens.Raw), resVar)
				buf.WriteString("\t\t\t}\n")
			}
		}
	}

	buf.WriteString("\t\t}()\n")
	buf.WriteString("\t}\n")
	buf.WriteString("}\n")
	return buf.String(), needsMath
}

func escapePercent(s string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	s = strings.ReplaceAll(s, `"`, `'`)
	return s
}

func isNillableType(typ string) bool {
	return strings.HasPrefix(typ, "*") || strings.HasPrefix(typ, "[]") || strings.HasPrefix(typ, "map[")
}

func appendRandomVectors(base []Vector, typ string, rng *rand.Rand, count int) []Vector {
	if rng == nil || count <= 0 {
		return base
	}
	switch typ {
	case "float64":
		for i := 0; i < count; i++ {
			v := (rng.Float64()*2.0 - 1.0) * 1e4
			base = append(base, Vector{
				Kind:        fmt.Sprintf("rand_%d", i),
				GoLiteral:   formatFloat64Literal(v),
				FloatVal:    v,
				HasNumeric:  true,
				Description: "seeded pseudo-random float64",
			})
		}
	case "int", "int64":
		for i := 0; i < count; i++ {
			v := rng.Int63n(20001) - 10000
			base = append(base, Vector{
				Kind:        fmt.Sprintf("rand_%d", i),
				GoLiteral:   wrapIntLit(typ, v),
				IntVal:      v,
				FloatVal:    float64(v),
				HasNumeric:  true,
				Description: "seeded pseudo-random " + typ,
			})
		}
	}
	return base
}

// combineVectors produces bounded parameter combinations prioritizing diagonal
// coverage of every boundary vector before filling remaining slots with
// Cartesian pairs.
func combineVectors(paramVecs [][]Vector, maxCases int) [][]Vector {
	if len(paramVecs) == 0 || maxCases <= 0 {
		return nil
	}
	if len(paramVecs) == 1 {
		n := len(paramVecs[0])
		if n > maxCases {
			n = maxCases
		}
		out := make([][]Vector, n)
		for i := 0; i < n; i++ {
			out[i] = []Vector{paramVecs[0][i]}
		}
		return out
	}

	var out [][]Vector
	seen := make(map[string]struct{}, maxCases)
	addTuple := func(t []Vector) bool {
		if len(out) >= maxCases {
			return false
		}
		var key strings.Builder
		for i, v := range t {
			if i > 0 {
				key.WriteByte(0)
			}
			key.WriteString(v.GoLiteral)
		}
		k := key.String()
		if _, dup := seen[k]; dup {
			return true
		}
		seen[k] = struct{}{}
		cp := make([]Vector, len(t))
		copy(cp, t)
		out = append(out, cp)
		return len(out) < maxCases
	}

	// Phase 1: zip/diagonal pass so every parameter exercises all its vectors.
	maxLen := 0
	for _, pv := range paramVecs {
		if len(pv) > maxLen {
			maxLen = len(pv)
		}
	}
	tup := make([]Vector, len(paramVecs))
	for i := 0; i < maxLen && len(out) < maxCases; i++ {
		for p, pv := range paramVecs {
			tup[p] = pv[i%len(pv)]
		}
		addTuple(tup)
	}

	// Phase 2: fill remaining budget with Cartesian combinations.
	var dfs func(depth int)
	dfs = func(depth int) {
		if len(out) >= maxCases {
			return
		}
		if depth == len(paramVecs) {
			addTuple(tup)
			return
		}
		for _, v := range paramVecs[depth] {
			tup[depth] = v
			dfs(depth + 1)
			if len(out) >= maxCases {
				return
			}
		}
	}
	dfs(0)
	return out
}

// WritePropTestFile generates and writes a standalone *_syubil_gen_test.go file
// into dir. Returns the written file path, number of test functions, and error.
func WritePropTestFile(dir, pkgName string, specs []FuncSpec, opts PropTestOptions) (string, int, error) {
	src, count, err := GeneratePropTestFile(pkgName, specs, opts)
	if err != nil {
		return "", count, err
	}
	if count == 0 {
		return "", 0, nil
	}
	outPath := filepath.Join(dir, "syubil_prop_syubil_gen_test.go")
	if err := os.WriteFile(outPath, []byte(src), 0o644); err != nil {
		return "", 0, fmt.Errorf("write %s: %w", outPath, err)
	}
	return outPath, count, nil
}

// RunGeneratedPropTests generates a temporary *_syubil_gen_test.go file in
// pkgDir, executes it via `go test -json -run ^TestSyubilProp_`, and cleans up
// the generated file unless keepFile is true.
func RunGeneratedPropTests(ctx context.Context, pkgDir string, opts PropTestOptions, keepFile bool) (*GoTestResult, string, error) {
	pkgName, specs, err := ExtractDirFuncSpecs(pkgDir, !opts.IncludeUncontracted)
	if err != nil {
		return nil, "", err
	}
	if len(specs) == 0 {
		return &GoTestResult{}, "", nil
	}
	genPath, count, err := WritePropTestFile(pkgDir, pkgName, specs, opts)
	if err != nil {
		return nil, "", err
	}
	if count == 0 {
		return &GoTestResult{}, "", nil
	}
	if !keepFile {
		defer os.Remove(genPath)
	}

	goBin := opts.GoBinary
	if goBin == "" {
		goBin = "go"
	}
	cmd := exec.CommandContext(ctx, goBin, "test", "-json", "-count=1", "-run", "^TestSyubilProp_", ".")
	cmd.Dir = pkgDir
	outBytes, runErr := cmd.CombinedOutput()
	res, parseErr := ParseGoTestJSON(bytes.NewReader(outBytes), nil)
	if parseErr != nil {
		return nil, genPath, parseErr
	}
	if runErr != nil && res.Failed == 0 {
		// Compilation or harness failure that didn't emit a test fail event.
		res.Failed = 1
		res.Total++
		res.Tests = append(res.Tests, TestCaseResult{
			Package: pkgName,
			Name:    "TestSyubilProp_build",
			Status:  "FAIL",
			Output:  string(outBytes),
		})
	}
	return res, genPath, nil
}
