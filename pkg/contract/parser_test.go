package contract

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"strings"
	"testing"
)

func TestParseDirectiveLine(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		wantOK   bool
		wantErr  bool
		wantKind DirectiveKind
		wantPfx  string
	}{
		{
			name:     "syubil requires",
			line:     "//syubil:requires finite(x) && lo <= hi && finite(lo) && finite(hi)",
			wantOK:   true,
			wantKind: KindRequires,
			wantPfx:  "syubil",
		},
		{
			name:     "prove alias ensures",
			line:     "//prove:ensures finite(result) && result >= lo && result <= hi",
			wantOK:   true,
			wantKind: KindEnsures,
			wantPfx:  "prove",
		},
		{
			name:     "space after comment slashes",
			line:     "// syubil:no_nan",
			wantOK:   true,
			wantKind: KindNoNaN,
			wantPfx:  "syubil",
		},
		{
			name:     "no_div_zero",
			line:     "//prove:no_div_zero",
			wantOK:   true,
			wantKind: KindNoDivZero,
			wantPfx:  "prove",
		},
		{
			name:     "no_oob",
			line:     "//syubil:no_oob",
			wantOK:   true,
			wantKind: KindNoOOB,
			wantPfx:  "syubil",
		},
		{
			name:     "no_nil",
			line:     "//syubil:no_nil",
			wantOK:   true,
			wantKind: KindNoNil,
			wantPfx:  "syubil",
		},
		{
			name:   "plain comment ignored",
			line:   "// Clamp restricts x to [lo, hi].",
			wantOK: false,
		},
		{
			name:    "unknown directive",
			line:    "//syubil:magic x > 0",
			wantOK:  true,
			wantErr: true,
		},
		{
			name:    "missing expr in requires",
			line:    "//syubil:requires",
			wantOK:  true,
			wantErr: true,
		},
		{
			name:    "unexpected arg to no_nan",
			line:    "//syubil:no_nan x",
			wantOK:  true,
			wantErr: true,
		},
		{
			name:    "single equals syntax error",
			line:    "//syubil:requires x = 0",
			wantOK:  true,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir, ok, err := ParseDirectiveLine(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (err=%v)", ok, tc.wantOK, err)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if tc.wantErr || !tc.wantOK {
				return
			}
			if dir.Kind != tc.wantKind {
				t.Errorf("kind = %v, want %v", dir.Kind, tc.wantKind)
			}
			if dir.Prefix != tc.wantPfx {
				t.Errorf("prefix = %q, want %q", dir.Prefix, tc.wantPfx)
			}
		})
	}
}

func TestParseChainedComparisonAndImplication(t *testing.T) {
	expr, err := ParseExpr("lo <= hi => 0 <= i < len(s)")
	if err != nil {
		t.Fatalf("ParseExpr failed: %v", err)
	}
	got := expr.String()
	want := "((lo <= hi) => ((0 <= i) && (i < len(s))))"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestExtractFromGoSource(t *testing.T) {
	src := `package sample

// Clamp keeps x inside [lo, hi].
//syubil:requires finite(x) && finite(lo) && finite(hi) && lo <= hi
//prove:ensures finite(result) && lo <= result <= hi
//syubil:no_nan
//prove:no_div_zero
func Clamp(x, lo, hi float64) float64 {
	return x
}
`
	fset := token.NewFileSet()
	file, err := goparser.ParseFile(fset, "sample.go", src, goparser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	fn := file.Decls[0].(*ast.FuncDecl)
	fc, diags := Extract(fset, fn)
	if len(diags) != 0 {
		t.Fatalf("unexpected diagnostics: %v", diags)
	}
	if fc == nil {
		t.Fatal("expected non-nil FuncContract")
	}
	if fc.FuncName != "Clamp" {
		t.Errorf("FuncName = %q, want Clamp", fc.FuncName)
	}
	if len(fc.Requires) != 1 || len(fc.Ensures) != 1 {
		t.Errorf("Requires=%d Ensures=%d, want 1, 1", len(fc.Requires), len(fc.Ensures))
	}
	if !fc.NoNaN || !fc.NoDivZero || fc.NoOOB || fc.NoNil {
		t.Errorf("flags = (nan:%v div0:%v oob:%v nil:%v)", fc.NoNaN, fc.NoDivZero, fc.NoOOB, fc.NoNil)
	}
}

func TestDiagnosticFormatting(t *testing.T) {
	src := `package sample

//syubil:requires x ==
func Bad(x float64) float64 { return x }
`
	fset := token.NewFileSet()
	file, err := goparser.ParseFile(fset, "bad.go", src, goparser.ParseComments)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	fn := file.Decls[0].(*ast.FuncDecl)
	_, diags := Extract(fset, fn)
	if len(diags) != 1 {
		t.Fatalf("got %d diagnostics, want 1", len(diags))
	}
	if !strings.Contains(diags[0].Error(), "bad.go:3:") {
		t.Errorf("unexpected diagnostic: %q", diags[0].Error())
	}
}

func FuzzParse(f *testing.F) {
	seeds := []string{
		"finite(x) && lo <= hi",
		"0 <= i < len(s)",
		"!nan(x) && nonnil(p)",
		"Mach >= 0 && Mach < 1.0 => finite(result)",
		"a.b + c.d * -1.5e-3 >= 0",
		"x == NaN || y == Inf",
		"((((x))))",
		"x = 1",
		"x &&",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		expr, err := ParseExpr(input)
		if err == nil && expr != nil {
			_ = expr.String()
		}
		_, _, _ = ParseDirectiveLine("//syubil:requires " + input)
	})
}
