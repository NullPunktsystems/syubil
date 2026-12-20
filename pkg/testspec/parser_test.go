// SPDX-License-Identifier: Apache-2.0

package testspec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseDirectiveLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		line     string
		wantOK   bool
		wantErr  bool
		wantKind Kind
		check    func(t *testing.T, d Directive)
	}{
		{
			name:   "regular comment ignored",
			line:   "// Foo adds two numbers.",
			wantOK: false,
		},
		{
			name:   "contract directive ignored",
			line:   "//syubil:requires x > 0",
			wantOK: false,
		},
		{
			name:     "simple case equality",
			line:     "//syubil:case Foo(1, 2) == 3",
			wantOK:   true,
			wantKind: KindCase,
			check: func(t *testing.T, d Directive) {
				if d.Case == nil || d.Case.LHS != "Foo(1, 2)" || d.Case.Op != "==" || d.Case.RHS != "3" {
					t.Fatalf("unexpected case: %+v", d.Case)
				}
			},
		},
		{
			name:     "case with string containing comparison op",
			line:     `//syubil:case Format("a==b") == "a==b"`,
			wantOK:   true,
			wantKind: KindCase,
			check: func(t *testing.T, d Directive) {
				if d.Case.LHS != `Format("a==b")` || d.Case.Op != "==" || d.Case.RHS != `"a==b"` {
					t.Fatalf("unexpected case: %+v", d.Case)
				}
			},
		},
		{
			name:     "case multi-return tuple",
			line:     `//syubil:case Div(10, 2) == (5, nil)`,
			wantOK:   true,
			wantKind: KindCase,
			check: func(t *testing.T, d Directive) {
				if len(d.Case.RHSExprs) != 2 {
					t.Fatalf("expected 2 RHS exprs, got %d", len(d.Case.RHSExprs))
				}
			},
		},
		{
			name:     "error_case basic",
			line:     `//syubil:error_case Parse("")`,
			wantOK:   true,
			wantKind: KindErrorCase,
			check: func(t *testing.T, d Directive) {
				if d.ErrorCase == nil || d.ErrorCase.Call != `Parse("")` {
					t.Fatalf("unexpected error_case: %+v", d.ErrorCase)
				}
			},
		},
		{
			name:     "error_case with contains",
			line:     `//syubil:error_case Parse("") contains "empty"`,
			wantOK:   true,
			wantKind: KindErrorCase,
			check: func(t *testing.T, d Directive) {
				if d.ErrorCase.Contains != "empty" || d.ErrorCase.Call != `Parse("")` {
					t.Fatalf("unexpected error_case: %+v", d.ErrorCase)
				}
			},
		},
		{
			name:     "table with multiple rows and err",
			line:     `//syubil:table Add | (1,2)->3 | (0,0)->0 | (-1,5)->4 | (9,9)->err`,
			wantOK:   true,
			wantKind: KindTable,
			check: func(t *testing.T, d Directive) {
				if d.Table == nil || d.Table.Target != "Add" || len(d.Table.Rows) != 4 {
					t.Fatalf("unexpected table: %+v", d.Table)
				}
				if len(d.Table.Rows[0].Args) != 2 || len(d.Table.Rows[0].Expected) != 1 {
					t.Fatalf("unexpected row 0: %+v", d.Table.Rows[0])
				}
				if !d.Table.Rows[3].ExpectErr {
					t.Fatalf("expected row 3 ExpectErr=true")
				}
			},
		},
		{
			name:     "prop with range",
			line:     `//syubil:prop forall x in [-100..100]: Abs(x) >= 0`,
			wantOK:   true,
			wantKind: KindProp,
			check: func(t *testing.T, d Directive) {
				if d.Prop == nil || len(d.Prop.Vars) != 1 {
					t.Fatalf("unexpected prop: %+v", d.Prop)
				}
				v := d.Prop.Vars[0]
				if v.Name != "x" || !v.IsRange || v.RangeStart != -100 || v.RangeEnd != 100 {
					t.Fatalf("unexpected var: %+v", v)
				}
				if d.Prop.Predicate != "Abs(x) >= 0" {
					t.Fatalf("unexpected predicate: %q", d.Prop.Predicate)
				}
			},
		},
		{
			name:     "prop with multi-var and set domain",
			line:     `//syubil:prop forall x in [-5..5], s in {"", "a", "hi"}: len(s) >= 0 && x-x == 0`,
			wantOK:   true,
			wantKind: KindProp,
			check: func(t *testing.T, d Directive) {
				if len(d.Prop.Vars) != 2 || len(d.Prop.Vars[1].Values) != 3 {
					t.Fatalf("unexpected vars: %+v", d.Prop.Vars)
				}
			},
		},
		{
			name:     "roundtrip",
			line:     `//syubil:roundtrip Decode(Encode(x)) == x`,
			wantOK:   true,
			wantKind: KindRoundTrip,
			check: func(t *testing.T, d Directive) {
				if d.RoundTrip.OuterFunc != "Decode" || d.RoundTrip.InnerFunc != "Encode" || d.RoundTrip.VarName != "x" {
					t.Fatalf("unexpected roundtrip: %+v", d.RoundTrip)
				}
			},
		},
		{
			name:     "idempotent full",
			line:     `//syubil:idempotent Normalize(Normalize(x)) == Normalize(x)`,
			wantOK:   true,
			wantKind: KindIdempotent,
			check: func(t *testing.T, d Directive) {
				if d.Idempotent.FuncName != "Normalize" || d.Idempotent.VarName != "x" {
					t.Fatalf("unexpected idempotent: %+v", d.Idempotent)
				}
			},
		},
		{
			name:     "idempotent shorthand",
			line:     `//syubil:idempotent Clean`,
			wantOK:   true,
			wantKind: KindIdempotent,
			check: func(t *testing.T, d Directive) {
				if d.Idempotent.FuncName != "Clean" {
					t.Fatalf("unexpected idempotent: %+v", d.Idempotent)
				}
			},
		},
		{
			name:     "state_machine",
			line:     `//syubil:state_machine NewPool -> Put,Get,Reset,Close`,
			wantOK:   true,
			wantKind: KindStateMachine,
			check: func(t *testing.T, d Directive) {
				if d.StateMachine.Constructor != "NewPool" || len(d.StateMachine.Methods) != 4 {
					t.Fatalf("unexpected state_machine: %+v", d.StateMachine)
				}
			},
		},
		{
			name:     "scenario stateful sequence",
			line:     `//syubil:scenario add_items: s := NewStack(); s.Push(1); s.Push(2); assert s.Len() == 2`,
			wantOK:   true,
			wantKind: KindScenario,
			check: func(t *testing.T, d Directive) {
				if d.Scenario == nil || d.Scenario.Name != "add_items" || len(d.Scenario.Steps) != 4 || !d.Scenario.Steps[3].IsAssert {
					t.Fatalf("unexpected scenario: %+v", d.Scenario)
				}
			},
		},
		{
			name:     "method receiver case",
			line:     `//syubil:method Counter{N: 5}.Add(3) == 8`,
			wantOK:   true,
			wantKind: KindMethod,
			check: func(t *testing.T, d Directive) {
				if d.Case == nil || d.Case.LHS != "Counter{N: 5}.Add(3)" || d.Case.RHS != "8" {
					t.Fatalf("unexpected method case: %+v", d.Case)
				}
			},
		},
		{
			name:    "invalid empty case",
			line:    `//syubil:case   `,
			wantOK:  true,
			wantErr: true,
		},
		{
			name:    "invalid range reversed",
			line:    `//syubil:prop forall x in [10..1]: x > 0`,
			wantOK:  true,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, ok, err := ParseDirectiveLine(tc.line)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v want %v (err=%v)", ok, tc.wantOK, err)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !tc.wantOK || tc.wantErr {
				return
			}
			if d.Kind != tc.wantKind {
				t.Fatalf("kind=%q want %q", d.Kind, tc.wantKind)
			}
			if tc.check != nil {
				tc.check(t, d)
			}
		})
	}
}

func TestExtractDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := `package mathx

// Abs returns |x|.
//syubil:case Abs(-5) == 5
//syubil:table Abs | (-1)->1 | (0)->0 | (4)->4
//syubil:prop forall x in [-20..20]: Abs(x) >= 0
func Abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
`
	if err := os.WriteFile(filepath.Join(dir, "mathx.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	specs, err := ExtractDir(dir)
	if err != nil {
		t.Fatalf("ExtractDir: %v", err)
	}
	if specs.PkgName != "mathx" {
		t.Fatalf("PkgName=%q want mathx", specs.PkgName)
	}
	if specs.TotalDirectives() != 3 {
		t.Fatalf("TotalDirectives=%d want 3 (diags=%+v)", specs.TotalDirectives(), specs.Diagnostics)
	}
	if len(specs.Funcs) != 1 || specs.Funcs[0].FuncName != "Abs" {
		t.Fatalf("unexpected funcs: %+v", specs.Funcs)
	}
}
