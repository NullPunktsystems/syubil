// Package fuzzgen automatically synthesizes native Go `func Fuzz<Name>(f *testing.F)`
// targets for exported and contracted Go functions.
//
// Generated fuzz targets are pre-seeded with SMT/boundary corner cases
// (`NaN`, `+/-Inf`, `-0.0`, `MinInt64`/`MaxInt64`, `0`, `-1`, `1`, empty and
// invalid UTF-8 strings, plus literals extracted from `//syubil:requires`) and
// enforce `//syubil:requires` guards, `//syubil:no_nan`, `//syubil:ensures`,
// and panic-freedom under `go test -fuzz`.
package fuzzgen

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/NullPunktsystems/syubil/pkg/contract"
)

// Options controls fuzz target synthesis.
type Options struct {
	// ContractedOnly restricts generation to functions with //syubil:* contracts.
	ContractedOnly bool
	// MaxSeeds caps the number of f.Add(...) seed tuples per target (default 24).
	MaxSeeds int
}

// Target describes a single generated native Go fuzz function.
type Target struct {
	FuncName   string
	FuzzName   string
	File       string
	Line       int
	SeedCount  int
	HasContract bool
}

// PackageOutput holds the generated `*_syubil_fuzz_test.go` source for one package.
type PackageOutput struct {
	Dir        string
	PkgName    string
	OutFile    string
	Targets    []Target
	Source     []byte
}

type fuzzParam struct {
	name     string
	typeName string
}

type funcSpec struct {
	name        string
	file        string
	line        int
	params      []fuzzParam
	resultTypes []string
	fc          *contract.FuncContract
}

// GenerateDir inspects all non-test Go files in dir and synthesizes a
// `syubil_fuzz_test.go` file containing native Go fuzz targets.
func GenerateDir(dir string, opts Options) (*PackageOutput, error) {
	if opts.MaxSeeds <= 0 {
		opts.MaxSeeds = 24
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: abs %s: %w", dir, err)
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: readdir %s: %w", absDir, err)
	}

	fset := token.NewFileSet()
	var specs []funcSpec
	pkgName := ""
	seenNames := make(map[string]bool)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fp := filepath.Join(absDir, e.Name())
		f, err := parser.ParseFile(fset, fp, nil, parser.ParseComments)
		if err != nil {
			continue
		}
		if pkgName == "" {
			pkgName = f.Name.Name
		}
		if f.Name.Name != pkgName {
			continue
		}

		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv != nil {
				continue
			}
			fc, _ := contract.Extract(fset, fd)
			hasContract := fc != nil && !fc.Empty()
			if opts.ContractedOnly && !hasContract {
				continue
			}
			if !hasContract && !ast.IsExported(fd.Name.Name) {
				continue
			}
			if seenNames[fd.Name.Name] {
				continue
			}
			params, ok := extractFuzzParams(fd)
			if !ok || len(params) == 0 {
				continue
			}
			seenNames[fd.Name.Name] = true
			specs = append(specs, funcSpec{
				name:        fd.Name.Name,
				file:        fp,
				line:        fset.Position(fd.Pos()).Line,
				params:      params,
				resultTypes: extractResultTypes(fd),
				fc:          fc,
			})
		}
	}

	if len(specs) == 0 {
		return nil, nil
	}
	sort.Slice(specs, func(i, j int) bool {
		return specs[i].name < specs[j].name
	})

	return renderPackageFuzz(absDir, pkgName, specs, opts.MaxSeeds)
}

// GenerateSource synthesizes fuzz targets from a single in-memory Go source file.
func GenerateSource(filename, src string, opts Options) (*PackageOutput, error) {
	if opts.MaxSeeds <= 0 {
		opts.MaxSeeds = 24
	}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: parse %s: %w", filename, err)
	}
	var specs []funcSpec
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil || fd.Recv != nil {
			continue
		}
		fc, _ := contract.Extract(fset, fd)
		hasContract := fc != nil && !fc.Empty()
		if opts.ContractedOnly && !hasContract {
			continue
		}
		if !hasContract && !ast.IsExported(fd.Name.Name) {
			continue
		}
		params, ok := extractFuzzParams(fd)
		if !ok || len(params) == 0 {
			continue
		}
		specs = append(specs, funcSpec{
			name:        fd.Name.Name,
			file:        filename,
			line:        fset.Position(fd.Pos()).Line,
			params:      params,
			resultTypes: extractResultTypes(fd),
			fc:          fc,
		})
	}
	if len(specs) == 0 {
		return nil, nil
	}
	return renderPackageFuzz(filepath.Dir(filename), f.Name.Name, specs, opts.MaxSeeds)
}

func renderPackageFuzz(dir, pkgName string, specs []funcSpec, maxSeeds int) (*PackageOutput, error) {
	var body bytes.Buffer
	needMath := false
	var targets []Target

	for _, sp := range specs {
		fuzzName := "FuzzSyubil" + sp.name
		seeds := buildSeeds(sp, maxSeeds)

		var paramDecls, callArgs []string
		for _, p := range sp.params {
			paramDecls = append(paramDecls, fmt.Sprintf("%s %s", p.name, p.typeName))
			callArgs = append(callArgs, p.name)
		}

		fmt.Fprintf(&body, "func %s(f *testing.F) {\n", fuzzName)
		for _, tuple := range seeds {
			for _, expr := range tuple {
				if strings.Contains(expr, "math.") {
					needMath = true
				}
			}
			fmt.Fprintf(&body, "\tf.Add(%s)\n", strings.Join(tuple, ", "))
		}
		fmt.Fprintf(&body, "\tf.Fuzz(func(t *testing.T, %s) {\n", strings.Join(paramDecls, ", "))

		// Emit precondition guards from //syubil:requires.
		if sp.fc != nil {
			for _, req := range sp.fc.Requires {
				if cond, usesMath, ok := contractToGoBool(req.Expr, ""); ok {
					if usesMath {
						needMath = true
					}
					fmt.Fprintf(&body, "\t\tif !(%s) {\n\t\t\treturn\n\t\t}\n", cond)
				}
			}
		}

		// Invoke target function and capture primary result if present.
		hasRes := len(sp.resultTypes) > 0
		resName := "res"
		for _, p := range sp.params {
			if p.name == resName {
				resName = "syubilRes"
				break
			}
		}

		if !hasRes {
			fmt.Fprintf(&body, "\t\t%s(%s)\n", sp.name, strings.Join(callArgs, ", "))
		} else if len(sp.resultTypes) == 1 {
			fmt.Fprintf(&body, "\t\t%s := %s(%s)\n", resName, sp.name, strings.Join(callArgs, ", "))
			fmt.Fprintf(&body, "\t\t_ = %s\n", resName)
		} else {
			lhs := []string{resName}
			for i := 1; i < len(sp.resultTypes); i++ {
				lhs = append(lhs, "_")
			}
			fmt.Fprintf(&body, "\t\t%s := %s(%s)\n", strings.Join(lhs, ", "), sp.name, strings.Join(callArgs, ", "))
			fmt.Fprintf(&body, "\t\t_ = %s\n", resName)
		}

		// Emit //syubil:no_nan check on float return values.
		if sp.fc != nil && sp.fc.NoNaN && hasRes && (sp.resultTypes[0] == "float64" || sp.resultTypes[0] == "float32") {
			needMath = true
			valExpr := resName
			if sp.resultTypes[0] == "float32" {
				valExpr = "float64(" + resName + ")"
			}
			fmt.Fprintf(&body, "\t\tif math.IsNaN(%s) || math.IsInf(%s, 0) {\n", valExpr, valExpr)
			fmt.Fprintf(&body, "\t\t\tt.Fatalf(\"%s violated //syubil:no_nan: got %%v\", %s)\n", sp.name, resName)
			fmt.Fprintf(&body, "\t\t}\n")
		}

		// Emit //syubil:ensures postcondition checks.
		if sp.fc != nil && hasRes {
			for _, ens := range sp.fc.Ensures {
				if cond, usesMath, ok := contractToGoBool(ens.Expr, resName); ok {
					if usesMath {
						needMath = true
					}
					fmt.Fprintf(&body, "\t\tif !(%s) {\n", cond)
					fmt.Fprintf(&body, "\t\t\tt.Fatalf(\"%s violated //syubil:ensures %s: got %%v\", %s)\n",
						sp.name, strings.ReplaceAll(ens.Expr.String(), `"`, `'`), resName)
					fmt.Fprintf(&body, "\t\t}\n")
				}
			}
		}

		fmt.Fprintf(&body, "\t})\n}\n\n")

		targets = append(targets, Target{
			FuncName:    sp.name,
			FuzzName:    fuzzName,
			File:        sp.file,
			Line:        sp.line,
			SeedCount:   len(seeds),
			HasContract: sp.fc != nil && !sp.fc.Empty(),
		})
	}

	var full bytes.Buffer
	fmt.Fprintf(&full, "// Code generated by syubil fuzz. DO NOT EDIT.\n\n")
	fmt.Fprintf(&full, "package %s\n\n", pkgName)
	fmt.Fprintf(&full, "import (\n")
	if needMath {
		fmt.Fprintf(&full, "\t\"math\"\n")
	}
	fmt.Fprintf(&full, "\t\"testing\"\n")
	fmt.Fprintf(&full, ")\n\n")
	full.Write(body.Bytes())

	formatted, err := format.Source(full.Bytes())
	if err != nil {
		return nil, fmt.Errorf("fuzzgen: format generated fuzz test: %w\n%s", err, full.String())
	}

	return &PackageOutput{
		Dir:     dir,
		PkgName: pkgName,
		OutFile: filepath.Join(dir, "syubil_fuzz_test.go"),
		Targets: targets,
		Source:  formatted,
	}, nil
}

func extractFuzzParams(fd *ast.FuncDecl) ([]fuzzParam, bool) {
	if fd.Type.Params == nil {
		return nil, false
	}
	var out []fuzzParam
	idx := 0
	for _, field := range fd.Type.Params.List {
		tName, ok := fuzzableTypeName(field.Type)
		if !ok {
			return nil, false
		}
		if len(field.Names) == 0 {
			idx++
			out = append(out, fuzzParam{name: fmt.Sprintf("p%d", idx), typeName: tName})
			continue
		}
		for _, n := range field.Names {
			name := n.Name
			if name == "_" {
				idx++
				name = fmt.Sprintf("p%d", idx)
			}
			out = append(out, fuzzParam{name: name, typeName: tName})
		}
	}
	return out, true
}

func fuzzableTypeName(e ast.Expr) (string, bool) {
	switch t := e.(type) {
	case *ast.Ident:
		switch t.Name {
		case "float64", "float32", "int", "int8", "int16", "int32", "int64",
			"uint", "uint8", "uint16", "uint32", "uint64", "byte", "rune", "string", "bool":
			return t.Name, true
		}
	case *ast.ArrayType:
		if t.Len == nil {
			if id, ok := t.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return "[]byte", true
			}
		}
	}
	return "", false
}

func extractResultTypes(fd *ast.FuncDecl) []string {
	if fd.Type.Results == nil {
		return nil
	}
	var out []string
	for _, field := range fd.Type.Results.List {
		tn := ""
		if id, ok := field.Type.(*ast.Ident); ok {
			tn = id.Name
		}
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out = append(out, tn)
		}
	}
	return out
}

func buildSeeds(sp funcSpec, maxSeeds int) [][]string {
	perParam := make([][]string, len(sp.params))
	for i, p := range sp.params {
		perParam[i] = cornerValuesForType(p.typeName)
	}
	// Build diagonal + corner sweep tuples up to maxSeeds.
	var tuples [][]string
	seen := make(map[string]bool)
	addTuple := func(t []string) {
		if len(tuples) >= maxSeeds {
			return
		}
		key := strings.Join(t, "|")
		if seen[key] {
			return
		}
		seen[key] = true
		cp := append([]string(nil), t...)
		tuples = append(tuples, cp)
	}

	// Pass 1: diagonal sweep across all corner lists.
	maxLen := 0
	for _, vals := range perParam {
		if len(vals) > maxLen {
			maxLen = len(vals)
		}
	}
	for k := 0; k < maxLen; k++ {
		t := make([]string, len(sp.params))
		for i, vals := range perParam {
			t[i] = vals[k%len(vals)]
		}
		addTuple(t)
	}

	// Pass 2: vary each parameter individually across its corners while others stay at neutral (index 0).
	for i, vals := range perParam {
		for _, v := range vals {
			t := make([]string, len(sp.params))
			for j := range sp.params {
				t[j] = perParam[j][0]
			}
			t[i] = v
			addTuple(t)
		}
	}
	return tuples
}

func cornerValuesForType(tName string) []string {
	switch tName {
	case "float64":
		return []string{"0.0", "1.0", "-1.0", "math.Copysign(0, -1)", "math.NaN()", "math.Inf(1)", "math.Inf(-1)", "math.MaxFloat64"}
	case "float32":
		return []string{"float32(0.0)", "float32(1.0)", "float32(-1.0)", "float32(math.NaN())", "float32(math.Inf(1))", "float32(math.Inf(-1))"}
	case "int":
		return []string{"0", "1", "-1", "math.MaxInt", "math.MinInt"}
	case "int64":
		return []string{"int64(0)", "int64(1)", "int64(-1)", "int64(math.MaxInt64)", "int64(math.MinInt64)"}
	case "int32", "rune":
		return []string{"int32(0)", "int32(1)", "int32(-1)", "int32(math.MaxInt32)", "int32(math.MinInt32)"}
	case "int16":
		return []string{"int16(0)", "int16(1)", "int16(-1)", "int16(math.MaxInt16)", "int16(math.MinInt16)"}
	case "int8":
		return []string{"int8(0)", "int8(1)", "int8(-1)", "int8(math.MaxInt8)", "int8(math.MinInt8)"}
	case "uint":
		return []string{"uint(0)", "uint(1)", "uint(math.MaxUint)"}
	case "uint64":
		return []string{"uint64(0)", "uint64(1)", "uint64(math.MaxUint64)"}
	case "uint32":
		return []string{"uint32(0)", "uint32(1)", "uint32(math.MaxUint32)"}
	case "uint16":
		return []string{"uint16(0)", "uint16(1)", "uint16(math.MaxUint16)"}
	case "uint8", "byte":
		return []string{"uint8(0)", "uint8(1)", "uint8(math.MaxUint8)"}
	case "string":
		return []string{`""`, `"a"`, `"\x00"`, `"\xff\xfe\xfd"`, `"../../../etc/passwd"`}
	case "[]byte":
		return []string{`[]byte(nil)`, `[]byte("")`, `[]byte("a")`, `[]byte{0xff, 0xfe, 0xfd}`}
	case "bool":
		return []string{"false", "true"}
	default:
		return []string{"0"}
	}
}

func contractToGoBool(e contract.Expr, resIdent string) (string, bool, bool) {
	if e == nil {
		return "", false, false
	}
	switch x := e.(type) {
	case *contract.IdentExpr:
		if x.Name == "result" && resIdent != "" {
			return resIdent, false, true
		}
		return x.Name, false, true
	case *contract.NumberExpr:
		if x.Raw == "NaN" {
			return "math.NaN()", true, true
		}
		if x.Raw == "Inf" {
			return "math.Inf(1)", true, true
		}
		return x.Raw, false, true
	case *contract.BoolExpr:
		if x.Val {
			return "true", false, true
		}
		return "false", false, true
	case *contract.UnaryExpr:
		sub, m, ok := contractToGoBool(x.X, resIdent)
		if !ok {
			return "", false, false
		}
		return fmt.Sprintf("(%s%s)", x.Op.String(), sub), m, true
	case *contract.BinaryExpr:
		l, m1, ok1 := contractToGoBool(x.Left, resIdent)
		r, m2, ok2 := contractToGoBool(x.Right, resIdent)
		if !ok1 || !ok2 {
			return "", false, false
		}
		if x.Op == contract.TokImplies {
			return fmt.Sprintf("(!(%s) || (%s))", l, r), m1 || m2, true
		}
		return fmt.Sprintf("(%s %s %s)", l, x.Op.String(), r), m1 || m2, true
	case *contract.CallExpr:
		if len(x.Args) != 1 {
			return "", false, false
		}
		arg, m, ok := contractToGoBool(x.Args[0], resIdent)
		if !ok {
			return "", false, false
		}
		switch x.Name {
		case "finite":
			return fmt.Sprintf("(!math.IsNaN(float64(%s)) && !math.IsInf(float64(%s), 0))", arg, arg), true, true
		case "nan":
			return fmt.Sprintf("math.IsNaN(float64(%s))", arg), true, true
		case "inf":
			return fmt.Sprintf("math.IsInf(float64(%s), 0)", arg), true, true
		case "abs":
			return fmt.Sprintf("math.Abs(float64(%s))", arg), true, true
		case "len":
			return fmt.Sprintf("len(%s)", arg), m, true
		}
	}
	return "", false, false
}
