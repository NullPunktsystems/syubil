package stdcontracts

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/domain"
)

func intervalContainsFloat(iv domain.FloatInterval, v float64) bool {
	switch {
	case math.IsNaN(v):
		return iv.MayNaN
	case math.IsInf(v, 1):
		return iv.MayPosInf
	case math.IsInf(v, -1):
		return iv.MayNegInf
	default:
		if iv.Empty {
			return false
		}
		if v == 0 && iv.ExclZero {
			return false
		}
		return v >= iv.Min && v <= iv.Max
	}
}

func TestRegistryMinimumCountAndRequiredFunctions(t *testing.T) {
	if got := Count(); got < 50 {
		t.Fatalf("expected >= 50 stdlib contracts, got %d", got)
	}
	all := All()
	if len(all) != Count() {
		t.Fatalf("All() len %d != Count() %d", len(all), Count())
	}

	required := [][2]string{
		{"math", "Abs"}, {"math", "Sqrt"}, {"math", "Sin"}, {"math", "Cos"},
		{"math", "Tan"}, {"math", "Asin"}, {"math", "Acos"}, {"math", "Atan"},
		{"math", "Atan2"}, {"math", "Exp"}, {"math", "Log"}, {"math", "Log10"},
		{"math", "Log2"}, {"math", "Pow"}, {"math", "Hypot"}, {"math", "Floor"},
		{"math", "Ceil"}, {"math", "Round"}, {"math", "Trunc"}, {"math", "Min"},
		{"math", "Max"}, {"math", "Mod"}, {"math", "IsNaN"}, {"math", "IsInf"},
		{"math", "Signbit"},
		{"strings", "Len"}, {"strings", "TrimSpace"}, {"strings", "Split"},
		{"strings", "HasPrefix"}, {"strings", "HasSuffix"},
		{"bytes", "Equal"}, {"bytes", "Compare"}, {"bytes", "Contains"},
		{"bytes", "Count"}, {"bytes", "Index"}, {"bytes", "Split"},
		{"bytes", "TrimSpace"}, {"bytes", "Clone"},
		{"slices", "Clone"}, {"slices", "Clip"}, {"slices", "Compact"},
		{"strconv", "Atoi"}, {"strconv", "ParseFloat"}, {"strconv", "ParseInt"},
		{"path/filepath", "Clean"}, {"path/filepath", "Base"}, {"path/filepath", "Dir"},
		{"path/filepath", "IsLocal"}, {"path/filepath", "Rel"},
		{"filepath", "Clean"}, {"filepath", "IsLocal"},
		{"errors", "New"}, {"fmt", "Errorf"}, {"io", "LimitReader"},
		{"crypto/subtle", "ConstantTimeCompare"}, {"subtle", "ConstantTimeCompare"},
	}

	for _, req := range required {
		s, ok := Lookup(req[0], req[1])
		if !ok {
			t.Errorf("missing required stdlib contract %s.%s", req[0], req[1])
			continue
		}
		if s.Signature == "" || s.Doc == "" {
			t.Errorf("contract %s.%s has empty signature or doc", req[0], req[1])
		}
	}
}

func TestMathUnarySoundness(t *testing.T) {
	unaryFns := map[string]func(float64) float64{
		"Abs":   math.Abs,
		"Sqrt":  math.Sqrt,
		"Sin":   math.Sin,
		"Cos":   math.Cos,
		"Tan":   math.Tan,
		"Asin":  math.Asin,
		"Acos":  math.Acos,
		"Atan":  math.Atan,
		"Exp":   math.Exp,
		"Exp2":  math.Exp2,
		"Expm1": math.Expm1,
		"Log":   math.Log,
		"Log10": math.Log10,
		"Log2":  math.Log2,
		"Log1p": math.Log1p,
		"Cbrt":  math.Cbrt,
		"Floor": math.Floor,
		"Ceil":  math.Ceil,
		"Round": math.Round,
		"Trunc": math.Trunc,
	}

	samplePoints := []float64{
		math.NaN(), math.Inf(-1), math.Inf(1),
		-1e308, -100, -math.Pi, -2, -1.5, -1, -0.5, -1e-300,
		math.Copysign(0, -1), 0,
		1e-300, 0.5, 1, 1.5, 2, math.Pi, 100, 1e308,
	}

	testIntervals := []domain.FloatInterval{
		domain.FloatTop(),
		domain.FloatFiniteTop(),
		domain.FloatNaN(),
		domain.FloatRange(-1, 1),
		domain.FloatRange(0, 1),
		domain.FloatRange(0.25, 4),
		domain.FloatRange(-10, -0.5),
		domain.FloatRange(-10, 10),
		domain.FloatRange(0, math.Inf(1)),
		domain.FloatRange(math.Inf(-1), 0),
	}
	for _, p := range samplePoints {
		testIntervals = append(testIntervals, domain.FloatConst(p))
	}

	for name, fn := range unaryFns {
		t.Run("math."+name, func(t *testing.T) {
			for _, iv := range testIntervals {
				out, ok := ApplyToInterval("math", name, iv)
				if !ok {
					t.Fatalf("ApplyToInterval(math, %s) returned ok=false", name)
				}
				for _, x := range samplePoints {
					if !intervalContainsFloat(iv, x) {
						continue
					}
					y := fn(x)
					if !intervalContainsFloat(out, y) {
						t.Fatalf("UNSOUND math.%s(%v) = %v not in %s (input interval %s)", name, x, y, out, iv)
					}
				}
			}
		})
	}
}

func TestMathBinarySoundness(t *testing.T) {
	binaryFns := map[string]func(float64, float64) float64{
		"Atan2":    math.Atan2,
		"Pow":      math.Pow,
		"Hypot":    math.Hypot,
		"Min":      math.Min,
		"Max":      math.Max,
		"Mod":      math.Mod,
		"Dim":      math.Dim,
		"Copysign": math.Copysign,
	}

	samplePoints := []float64{
		math.NaN(), math.Inf(-1), math.Inf(1),
		-10, -2, -1, -0.5, math.Copysign(0, -1), 0, 0.5, 1, 2, 10,
	}

	testIntervals := []domain.FloatInterval{
		domain.FloatTop(),
		domain.FloatFiniteTop(),
		domain.FloatNaN(),
		domain.FloatRange(0.5, 4),
		domain.FloatRange(0, 2),
		domain.FloatRange(-2, 2),
		domain.FloatRange(-4, -0.5),
		domain.FloatConst(0),
		domain.FloatConst(1),
		domain.FloatConst(math.Inf(1)),
		domain.FloatConst(math.Inf(-1)),
	}

	for name, fn := range binaryFns {
		t.Run("math."+name, func(t *testing.T) {
			for _, ivA := range testIntervals {
				for _, ivB := range testIntervals {
					out, ok := ApplyToInterval("math", name, ivA, ivB)
					if !ok {
						t.Fatalf("ApplyToInterval(math, %s) returned ok=false", name)
					}
					for _, x := range samplePoints {
						if !intervalContainsFloat(ivA, x) {
							continue
						}
						for _, y := range samplePoints {
							if !intervalContainsFloat(ivB, y) {
								continue
							}
							z := fn(x, y)
							if !intervalContainsFloat(out, z) {
								t.Fatalf("UNSOUND math.%s(%v, %v) = %v not in %s (inA=%s, inB=%s)", name, x, y, z, out, ivA, ivB)
							}
						}
					}
				}
			}
		})
	}
}

func TestStdlibNonMathSoundness(t *testing.T) {
	// errors.New & fmt.Errorf & io.LimitReader -> MustBeNonNil
	for _, fn := range [][2]string{{"errors", "New"}, {"fmt", "Errorf"}, {"io", "LimitReader"}, {"strings", "Split"}, {"bytes", "Split"}} {
		n, ok := ApplyToNullability(fn[0], fn[1])
		if !ok || !n.MustBeNonNil() {
			t.Errorf("%s.%s expected NullNonNil, got (%v, %v)", fn[0], fn[1], n, ok)
		}
	}
	if errors.New("x") == nil {
		t.Fatal("errors.New returned nil")
	}
	if fmt.Errorf("err %d", 1) == nil {
		t.Fatal("fmt.Errorf returned nil")
	}
	if io.LimitReader(strings.NewReader("abc"), 2) == nil {
		t.Fatal("io.LimitReader returned nil")
	}
	if strings.Split("", ",") == nil {
		t.Fatal("strings.Split returned nil")
	}
	if bytes.Split(nil, []byte(",")) == nil {
		t.Fatal("bytes.Split returned nil")
	}

	// slices.{Clone,Clip,Compact} preserve nilness
	for _, fn := range []string{"Clone", "Clip", "Compact"} {
		if n, ok := ApplyToNullability("slices", fn, domain.NullNonNil); !ok || n != domain.NullNonNil {
			t.Errorf("slices.%s(NonNil) = (%v, %v), want NonNil", fn, n, ok)
		}
		if n, ok := ApplyToNullability("slices", fn, domain.NullNil); !ok || n != domain.NullNil {
			t.Errorf("slices.%s(Nil) = (%v, %v), want Nil", fn, n, ok)
		}
	}
	if slices.Clone([]int(nil)) != nil || slices.Clip([]int(nil)) != nil || slices.Compact([]int(nil)) != nil {
		t.Fatal("slices nilness contract violated by stdlib")
	}

	// crypto/subtle.ConstantTimeCompare in [0, 1]
	iv, ok := ApplyToIntInterval("subtle", "ConstantTimeCompare")
	if !ok || iv.Min != 0 || iv.Max != 1 {
		t.Fatalf("subtle.ConstantTimeCompare range = (%v, %v), want [0, 1]", iv, ok)
	}
	for _, pair := range [][2][]byte{{[]byte("a"), []byte("a")}, {[]byte("a"), []byte("b")}, {nil, []byte("x")}} {
		got := int64(subtle.ConstantTimeCompare(pair[0], pair[1]))
		if !iv.Contains(got) {
			t.Fatalf("ConstantTimeCompare=%d outside %v", got, iv)
		}
	}

	// strings.Compare / bytes.Compare in [-1, 1]
	for _, pkg := range []string{"strings", "bytes"} {
		cmpIv, ok := ApplyToIntInterval(pkg, "Compare")
		if !ok || cmpIv.Min != -1 || cmpIv.Max != 1 {
			t.Fatalf("%s.Compare range = (%v, %v), want [-1, 1]", pkg, cmpIv, ok)
		}
	}
	for _, pair := range [][2]string{{"a", "b"}, {"a", "a"}, {"z", "a"}} {
		got := int64(strings.Compare(pair[0], pair[1]))
		if iv, _ := ApplyToIntInterval("strings", "Compare"); !iv.Contains(got) {
			t.Fatalf("strings.Compare=%d outside %v", got, iv)
		}
	}

	// strconv.ParseFloat warns MayReturnNaN/Inf (real stdlib parses "NaN" with nil error!)
	pf, ok := Lookup("strconv", "ParseFloat")
	if !ok || !pf.MayReturnNaN || !pf.MayReturnInf {
		t.Fatalf("strconv.ParseFloat must flag MayReturnNaN and MayReturnInf")
	}
	v, err := strconv.ParseFloat("NaN", 64)
	if err != nil || !math.IsNaN(v) {
		t.Fatalf("expected strconv.ParseFloat(\"NaN\", 64) to return (NaN, nil)")
	}

	// path/filepath.IsLocal anti-traversal check
	if _, ok := Lookup("filepath", "IsLocal"); !ok {
		t.Fatal("missing filepath.IsLocal")
	}
	if filepath.IsLocal("../etc/passwd") {
		t.Fatal("expected filepath.IsLocal to reject traversal")
	}
}

func TestCheckFloatArgsAndConcurrency(t *testing.T) {
	if viols := CheckFloatArgs("math", "Sqrt", domain.FloatRange(-1, 4)); len(viols) == 0 {
		t.Fatal("expected domain violation for math.Sqrt([-1, 4])")
	}
	if viols := CheckFloatArgs("math", "Sqrt", domain.FloatRange(0, 4)); len(viols) != 0 {
		t.Fatalf("unexpected violation for math.Sqrt([0, 4]): %v", viols)
	}
	if viols := CheckFloatArgs("math", "Acos", domain.FloatRange(-1, 1)); len(viols) != 0 {
		t.Fatalf("unexpected violation for math.Acos([-1, 1]): %v", viols)
	}
	if viols := CheckFloatArgs("math", "Acos", domain.FloatRange(-2, 1)); len(viols) == 0 {
		t.Fatal("expected domain violation for math.Acos([-2, 1])")
	}

	// Concurrent read safety under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				_, _ = Lookup("math", "Sqrt")
				_, _ = ApplyToInterval("math", "Atan2", domain.FloatRange(1, 2), domain.FloatRange(1, 2))
				_, _ = ApplyToIntInterval("crypto/subtle", "ConstantTimeCompare")
				_ = CheckFloatArgs("math", "Log", domain.FloatRange(0, 1))
				_ = All()
			}
		}()
	}
	wg.Wait()
}
