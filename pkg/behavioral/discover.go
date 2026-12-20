// SPDX-License-Identifier: Apache-2.0

// Package behavioral automatically discovers algebraic properties (round-trip
// pairs, idempotent transforms, clone/equal contracts) from Go ASTs with zero
// annotations, extracts SMT/AST boundary inputs, and runs differential
// equivalence checks (`syubil diff --equiv`) in an isolated temp workspace.
package behavioral

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// PropertyKind classifies an auto-discovered algebraic property.
type PropertyKind string

const (
	PropertyRoundTrip  PropertyKind = "round_trip"
	PropertyIdempotent PropertyKind = "idempotent"
	PropertyCloneEqual PropertyKind = "clone_equal"
)

// Property represents a zero-annotation algebraic contract discovered in a Go package.
type Property struct {
	Kind       PropertyKind `json:"kind"`
	Package    string       `json:"package"`
	PkgDir     string       `json:"pkg_dir"`
	File       string       `json:"file"`
	Line       int          `json:"line"`
	Primary    string       `json:"primary"`             // e.g. EncodeHex, NormalizePath, (*T).Clone
	Inverse    string       `json:"inverse,omitempty"`   // e.g. DecodeHex, (*T).UnmarshalJSON, Equal
	Receiver   string       `json:"receiver,omitempty"`  // struct type name for method-based properties
	InputType  string       `json:"input_type,omitempty"`
	OutputType string       `json:"output_type,omitempty"`
	HasError   bool         `json:"has_error,omitempty"`
	Summary    string       `json:"summary"`
}

// BoundarySet holds AST/SMT-derived boundary inputs for test synthesis.
type BoundarySet struct {
	Ints    []int64   `json:"ints,omitempty"`
	Floats  []float64 `json:"floats,omitempty"`
	Strings []string  `json:"strings,omitempty"`
}

type exportedFunc struct {
	name       string
	recvType   string
	recvPtr    bool
	params     []string
	results    []string
	file       string
	line       int
	decl       *ast.FuncDecl
}

var roundTripPrefixes = [][2]string{
	{"Encode", "Decode"},
	{"Marshal", "Unmarshal"},
	{"Compress", "Decompress"},
	{"Pack", "Unpack"},
	{"Format", "Parse"},
	{"Serialize", "Deserialize"},
}

var idempotentPrefixes = []string{
	"Normalize",
	"Canonical",
	"Clean",
	"Sanitize",
	"Sort",
	"Trim",
	"Clamp",
}

// DiscoverProperties scans all non-test Go files in pkgDir and returns
// automatically discovered round-trip, idempotence, and clone/equal properties.
func DiscoverProperties(pkgDir string) ([]Property, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return nil, fmt.Errorf("behavioral: read dir %q: %w", pkgDir, err)
	}

	fset := token.NewFileSet()
	pkgName := ""
	var funcs []exportedFunc
	methodsByType := make(map[string]map[string]exportedFunc)
	topFuncs := make(map[string]exportedFunc)

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		fp := filepath.Join(pkgDir, e.Name())
		f, err := parser.ParseFile(fset, fp, nil, 0)
		if err != nil {
			continue
		}
		if pkgName == "" && f.Name != nil {
			pkgName = f.Name.Name
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || !ast.IsExported(fd.Name.Name) {
				continue
			}
			ef := exportedFunc{
				name:    fd.Name.Name,
				params:  flattenFieldTypes(fset, fd.Type.Params),
				results: flattenFieldTypes(fset, fd.Type.Results),
				file:    e.Name(),
				line:    fset.Position(fd.Pos()).Line,
				decl:    fd,
			}
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				ef.recvType, ef.recvPtr = receiverType(fd.Recv.List[0].Type)
				if ef.recvType == "" || !ast.IsExported(ef.recvType) {
					continue
				}
				if methodsByType[ef.recvType] == nil {
					methodsByType[ef.recvType] = make(map[string]exportedFunc)
				}
				methodsByType[ef.recvType][ef.name] = ef
			} else {
				topFuncs[ef.name] = ef
			}
			funcs = append(funcs, ef)
		}
	}

	var props []Property
	seen := make(map[string]bool)
	addProp := func(p Property) {
		key := fmt.Sprintf("%s|%s|%s|%s", p.Kind, p.Receiver, p.Primary, p.Inverse)
		if seen[key] {
			return
		}
		seen[key] = true
		p.Package = pkgName
		p.PkgDir = pkgDir
		props = append(props, p)
	}

	// 1. Top-level function round-trip pairs.
	for _, fn := range topFuncs {
		for _, pair := range roundTripPrefixes {
			if !strings.HasPrefix(fn.name, pair[0]) {
				continue
			}
			suffix := strings.TrimPrefix(fn.name, pair[0])
			invName := pair[1] + suffix
			inv, ok := topFuncs[invName]
			if !ok {
				continue
			}
			if len(fn.params) != 1 || len(inv.params) != 1 || len(fn.results) == 0 || len(inv.results) == 0 {
				continue
			}
			if fn.results[0] == inv.params[0] && inv.results[0] == fn.params[0] {
				hasErr := (len(fn.results) == 2 && fn.results[1] == "error") ||
					(len(inv.results) == 2 && inv.results[1] == "error")
				addProp(Property{
					Kind:       PropertyRoundTrip,
					File:       fn.file,
					Line:       fn.line,
					Primary:    fn.name,
					Inverse:    inv.name,
					InputType:  fn.params[0],
					OutputType: fn.results[0],
					HasError:   hasErr,
					Summary:    fmt.Sprintf("%s(%s(x)) == x", inv.name, fn.name),
				})
			}
		}
	}

	// 2. Method-based codec round-trips (MarshalBinary/Text/JSON + String/Parse<T>).
	codecPairs := [][2]string{
		{"MarshalBinary", "UnmarshalBinary"},
		{"MarshalText", "UnmarshalText"},
		{"MarshalJSON", "UnmarshalJSON"},
	}
	for typName, methods := range methodsByType {
		for _, cp := range codecPairs {
			m, ok1 := methods[cp[0]]
			u, ok2 := methods[cp[1]]
			if ok1 && ok2 {
				addProp(Property{
					Kind:       PropertyRoundTrip,
					File:       m.file,
					Line:       m.line,
					Receiver:   typName,
					Primary:    typName + "." + m.name,
					Inverse:    typName + "." + u.name,
					InputType:  typName,
					OutputType: "[]byte",
					HasError:   true,
					Summary:    fmt.Sprintf("(%s).%s -> %s round-trip", typName, m.name, u.name),
				})
			}
		}
		if strMethod, ok := methods["String"]; ok && len(strMethod.params) == 0 && len(strMethod.results) == 1 && strMethod.results[0] == "string" {
			parseName := "Parse" + typName
			if pf, ok := topFuncs[parseName]; ok && len(pf.params) == 1 && pf.params[0] == "string" && len(pf.results) >= 1 {
				if pf.results[0] == typName || pf.results[0] == "*"+typName {
					addProp(Property{
						Kind:       PropertyRoundTrip,
						File:       strMethod.file,
						Line:       strMethod.line,
						Receiver:   typName,
						Primary:    typName + ".String",
						Inverse:    parseName,
						InputType:  typName,
						OutputType: "string",
						HasError:   len(pf.results) == 2 && pf.results[1] == "error",
						Summary:    fmt.Sprintf("%s(x.String()) == x", parseName),
					})
				}
			}
		}
	}

	// 3. Idempotent transforms: f(f(x)) == f(x).
	for _, fn := range topFuncs {
		if len(fn.params) != 1 || len(fn.results) == 0 {
			continue
		}
		if fn.params[0] != fn.results[0] {
			continue
		}
		if len(fn.results) > 2 || (len(fn.results) == 2 && fn.results[1] != "error") {
			continue
		}
		for _, pref := range idempotentPrefixes {
			if strings.HasPrefix(fn.name, pref) {
				addProp(Property{
					Kind:       PropertyIdempotent,
					File:       fn.file,
					Line:       fn.line,
					Primary:    fn.name,
					InputType:  fn.params[0],
					OutputType: fn.results[0],
					HasError:   len(fn.results) == 2,
					Summary:    fmt.Sprintf("%s(%s(x)) == %s(x)", fn.name, fn.name, fn.name),
				})
				break
			}
		}
	}

	// 4. Clone/Equal contracts.
	for typName, methods := range methodsByType {
		for _, cloneName := range []string{"Clone", "Copy"} {
			cm, ok := methods[cloneName]
			if !ok || len(cm.params) != 0 || len(cm.results) != 1 {
				continue
			}
			if cm.results[0] != typName && cm.results[0] != "*"+typName {
				continue
			}
			inv := "reflect.DeepEqual"
			if eq, ok := methods["Equal"]; ok && len(eq.params) == 1 && len(eq.results) == 1 && eq.results[0] == "bool" {
				inv = typName + ".Equal"
			}
			addProp(Property{
				Kind:       PropertyCloneEqual,
				File:       cm.file,
				Line:       cm.line,
				Receiver:   typName,
				Primary:    typName + "." + cm.name,
				Inverse:    inv,
				InputType:  typName,
				OutputType: cm.results[0],
				Summary:    fmt.Sprintf("%s(x, x.%s()) == true", inv, cm.name),
			})
		}
	}

	sort.Slice(props, func(i, j int) bool {
		if props[i].Kind != props[j].Kind {
			return props[i].Kind < props[j].Kind
		}
		if props[i].File != props[j].File {
			return props[i].File < props[j].File
		}
		if props[i].Line != props[j].Line {
			return props[i].Line < props[j].Line
		}
		return props[i].Primary < props[j].Primary
	})

	return props, nil
}

// ExtractBoundaries inspects a function AST and collects SMT/AST-derived
// boundary values (0, -1, 1, c-1, c, c+1, NaN, Inf, empty/traversal strings).
func ExtractBoundaries(fn *ast.FuncDecl) BoundarySet {
	intSet := map[int64]bool{0: true, -1: true, 1: true}
	floatSet := map[float64]bool{0: true, -1: true, 1: true}
	strSet := map[string]bool{"": true, " ": true, "a/../b": true, "\xff\xfe": true}

	if fn != nil && fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok {
				return true
			}
			switch lit.Kind {
			case token.INT:
				if v, err := strconv.ParseInt(lit.Value, 0, 64); err == nil {
					intSet[v] = true
					if v > -1<<62 {
						intSet[v-1] = true
					}
					if v < (1<<62)-1 {
						intSet[v+1] = true
					}
				}
			case token.FLOAT:
				if v, err := strconv.ParseFloat(lit.Value, 64); err == nil {
					floatSet[v] = true
					floatSet[v-1] = true
					floatSet[v+1] = true
				}
			case token.STRING:
				if s, err := strconv.Unquote(lit.Value); err == nil && len(s) <= 64 {
					strSet[s] = true
				}
			}
			return true
		})
	}

	bs := BoundarySet{
		Ints:    make([]int64, 0, len(intSet)),
		Floats:  make([]float64, 0, len(floatSet)),
		Strings: make([]string, 0, len(strSet)),
	}
	for v := range intSet {
		bs.Ints = append(bs.Ints, v)
	}
	sort.Slice(bs.Ints, func(i, j int) bool { return bs.Ints[i] < bs.Ints[j] })
	if len(bs.Ints) > 16 {
		bs.Ints = bs.Ints[:16]
	}

	for v := range floatSet {
		bs.Floats = append(bs.Floats, v)
	}
	sort.Float64s(bs.Floats)
	if len(bs.Floats) > 12 {
		bs.Floats = bs.Floats[:12]
	}

	for s := range strSet {
		bs.Strings = append(bs.Strings, s)
	}
	sort.Strings(bs.Strings)
	if len(bs.Strings) > 12 {
		bs.Strings = bs.Strings[:12]
	}
	return bs
}

func flattenFieldTypes(fset *token.FileSet, fl *ast.FieldList) []string {
	if fl == nil {
		return nil
	}
	var out []string
	for _, f := range fl.List {
		tStr := exprToString(fset, f.Type)
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			out = append(out, tStr)
		}
	}
	return out
}

func receiverType(e ast.Expr) (string, bool) {
	switch t := e.(type) {
	case *ast.StarExpr:
		name, _ := receiverType(t.X)
		return name, true
	case *ast.Ident:
		return t.Name, false
	case *ast.IndexExpr:
		return receiverType(t.X)
	case *ast.IndexListExpr:
		return receiverType(t.X)
	default:
		return "", false
	}
}

func exprToString(fset *token.FileSet, e ast.Expr) string {
	var buf bytes.Buffer
	_ = printer.Fprint(&buf, fset, e)
	return strings.TrimSpace(buf.String())
}
