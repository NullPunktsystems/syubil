// Package v06audit runs adversarial soundness, false-positive, seeded-bug,
// malformed-input, and self-hosting stress audits across Syubil v0.6 packages.
package v06audit

import (
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"sync"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/apiwatch"
	"github.com/NullPunktsystems/syubil/pkg/archcheck"
	"github.com/NullPunktsystems/syubil/pkg/baseline"
	"github.com/NullPunktsystems/syubil/pkg/benchgate"
	"github.com/NullPunktsystems/syubil/pkg/complexity"
	"github.com/NullPunktsystems/syubil/pkg/covcheck"
	"github.com/NullPunktsystems/syubil/pkg/cryptocheck"
	"github.com/NullPunktsystems/syubil/pkg/deadcode"
	"github.com/NullPunktsystems/syubil/pkg/depcheck"
	"github.com/NullPunktsystems/syubil/pkg/domain"
	"github.com/NullPunktsystems/syubil/pkg/explain"
	"github.com/NullPunktsystems/syubil/pkg/fuzzgen"
	"github.com/NullPunktsystems/syubil/pkg/hygiene"
	"github.com/NullPunktsystems/syubil/pkg/netcheck"
	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/sqlcheck"
	"github.com/NullPunktsystems/syubil/pkg/stdcontracts"
)

func containsFloat(iv domain.FloatInterval, v float64) bool {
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

func randomBoundaryFloat(rng *rand.Rand) float64 {
	boundaries := []float64{
		math.NaN(),
		math.Inf(-1),
		math.Inf(1),
		-math.MaxFloat64,
		math.MaxFloat64,
		-math.SmallestNonzeroFloat64,
		math.SmallestNonzeroFloat64,
		math.Copysign(0, -1),
		0,
		-1e150, 1e150,
		-math.Pi, -math.Pi / 2, -2, -1.5, -1, -0.5, -1e-12,
		1e-12, 0.5, 1, 1.5, 2, math.Pi / 2, math.Pi,
	}
	if rng.Intn(3) == 0 {
		return boundaries[rng.Intn(len(boundaries))]
	}
	// Random finite across wide exponent range.
	exp := rng.Float64()*400 - 200
	sign := 1.0
	if rng.Intn(2) == 0 {
		sign = -1.0
	}
	return sign * math.Pow(2, exp)
}

func intervalCovering(vals ...float64) domain.FloatInterval {
	iv := domain.FloatBottom()
	for _, v := range vals {
		iv = iv.Join(domain.FloatConst(v))
	}
	return iv
}

func TestStdContracts10kRandomizedBoundarySoundness(t *testing.T) {
	unaryFns := map[string]func(float64) float64{
		"Abs": math.Abs, "Sqrt": math.Sqrt, "Sin": math.Sin, "Cos": math.Cos,
		"Tan": math.Tan, "Asin": math.Asin, "Acos": math.Acos, "Atan": math.Atan,
		"Exp": math.Exp, "Exp2": math.Exp2, "Expm1": math.Expm1,
		"Log": math.Log, "Log10": math.Log10, "Log2": math.Log2, "Log1p": math.Log1p,
		"Cbrt": math.Cbrt, "Floor": math.Floor, "Ceil": math.Ceil,
		"Round": math.Round, "Trunc": math.Trunc,
	}
	binaryFns := map[string]func(float64, float64) float64{
		"Atan2": math.Atan2, "Pow": math.Pow, "Hypot": math.Hypot,
		"Min": math.Min, "Max": math.Max, "Mod": math.Mod,
		"Dim": math.Dim, "Copysign": math.Copysign,
	}

	rng := rand.New(rand.NewSource(20261219))
	checks := 0

	// 1. 12,000+ unary evaluations across random + boundary intervals.
	for i := 0; i < 600; i++ {
		a := randomBoundaryFloat(rng)
		b := randomBoundaryFloat(rng)
		iv := intervalCovering(a, b)
		// Also probe midpoint when both finite.
		probes := []float64{a, b}
		if !math.IsNaN(a) && !math.IsNaN(b) && !math.IsInf(a, 0) && !math.IsInf(b, 0) {
			mid := a/2 + b/2
			if containsFloat(iv, mid) {
				probes = append(probes, mid)
			}
		}
		for name, fn := range unaryFns {
			out, ok := stdcontracts.ApplyToInterval("math", name, iv)
			if !ok {
				t.Fatalf("missing math.%s", name)
			}
			for _, x := range probes {
				y := fn(x)
				checks++
				if !containsFloat(out, y) {
					t.Fatalf("UNSOUND unary math.%s(%v) = %v not in %s (iv=%s)", name, x, y, out, iv)
				}
			}
		}
	}

	// 2. 6,400+ binary evaluations across random + boundary intervals.
	for i := 0; i < 400; i++ {
		x1, x2 := randomBoundaryFloat(rng), randomBoundaryFloat(rng)
		y1, y2 := randomBoundaryFloat(rng), randomBoundaryFloat(rng)
		ivX := intervalCovering(x1, x2)
		ivY := intervalCovering(y1, y2)
		for name, fn := range binaryFns {
			out, ok := stdcontracts.ApplyToInterval("math", name, ivX, ivY)
			if !ok {
				t.Fatalf("missing math.%s", name)
			}
			for _, pair := range [][2]float64{{x1, y1}, {x2, y2}} {
				z := fn(pair[0], pair[1])
				checks++
				if !containsFloat(out, z) {
					t.Fatalf("UNSOUND binary math.%s(%v, %v) = %v not in %s (ivX=%s, ivY=%s)",
						name, pair[0], pair[1], z, out, ivX, ivY)
				}
			}
		}
	}

	if checks < 10000 {
		t.Fatalf("expected >= 10,000 soundness checks, ran %d", checks)
	}
	t.Logf("Verified %d randomized + IEEE-754 boundary stdcontracts checks with 0 soundness violations", checks)
}

func TestAdversarialZeroFalsePositivesCleanIdioms(t *testing.T) {
	cleanSrc := `package clean

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var validID = regexp.MustCompile("^[a-z0-9_-]+$")

type Pair[K comparable, V any] struct {
	Key K
	Val V
}

//syubil:no_nan
func SafeTransform[T ~float64](v T) T {
	if v != v {
		return 0
	}
	return v
}

func CleanHandler(ctx context.Context, items []string, secret, expected []byte) (string, error) {
	if subtle.ConstantTimeCompare(secret, expected) != 1 {
		return "", errors.New("unauthorized")
	}
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("nonce: %w", err)
	}
	sum := sha256.Sum256(nonce)
	_ = sum

	var b strings.Builder
	for _, it := range items {
		if ctx.Err() != nil {
			return "", fmt.Errorf("canceled: %w", ctx.Err())
		}
		if validID.MatchString(it) {
			b.WriteString(it)
			b.WriteByte(',')
		}
	}
	// Type switch + closure
	checkAny := func(x any) string {
		switch v := x.(type) {
		case string:
			return v
		default:
			return ""
		}
	}
	return checkAny(b.String()), nil
}
`
	files := map[string]string{"clean.go": cleanSrc}

	if f, err := complexity.CheckSources("clean", files, complexity.Options{}); err != nil || len(f) != 0 {
		t.Errorf("complexity FP on clean idioms: err=%v findings=%+v", err, f)
	}
	if f, err := hygiene.CheckSources("clean", files, hygiene.Options{}); err != nil || len(f) != 0 {
		t.Errorf("hygiene FP on clean idioms: err=%v findings=%+v", err, f)
	}
	if f, err := cryptocheck.CheckSources("clean", files, cryptocheck.Options{}); err != nil || len(f) != 0 {
		t.Errorf("cryptocheck FP on clean idioms: err=%v findings=%+v", err, f)
	}

	// Additive-only API evolution -> 0 breaking changes.
	oldAPI := map[string]string{"api.go": `package api
type Config struct { Timeout int }
func Open(path string) error { return nil }
`}
	newAPI := map[string]string{"api.go": `package api
type Config struct { Timeout int; Retries int }
func Open(filename string) error { return nil }
func OpenWithRetry(path string, n int) error { return nil }
`}
	if f, err := apiwatch.DiffSources("api", oldAPI, newAPI, apiwatch.Options{}); err != nil || len(f) != 0 {
		t.Errorf("apiwatch FP on additive evolution: err=%v findings=%+v", err, f)
	}

	// Fuzzgen on clean code should succeed without panic.
	if _, err := fuzzgen.GenerateSource("clean.go", cleanSrc, fuzzgen.Options{}); err != nil {
		t.Errorf("fuzzgen failed on clean idioms: %v", err)
	}
}

func TestAdversarialSeededBugs100PercentDetection(t *testing.T) {
	// 1. Complexity seeded bug (quadratic concat + regexp in loop)
	compBug := map[string]string{"bad.go": `package bad
import "regexp"
func Slow(xs []string) string {
	s := ""
	for _, x := range xs {
		re := regexp.MustCompile("[a-z]+")
		if re.MatchString(x) {
			s += x
		}
	}
	return s
}
`}
	if f, err := complexity.CheckSources("bad", compBug, complexity.Options{}); err != nil || len(f) < 2 {
		t.Errorf("complexity missed seeded bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 2. Hygiene seeded bugs (%v error wrap + dropped context + defer in loop)
	hygBug := map[string]string{"bad.go": `package bad
import (
	"context"
	"fmt"
	"os"
)
func Bad(ctx context.Context, paths []string) error {
	_ = context.Background()
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("open: %v", err)
		}
		defer f.Close()
	}
	return nil
}
`}
	if f, err := hygiene.CheckSources("bad", hygBug, hygiene.Options{}); err != nil || len(f) < 3 {
		t.Errorf("hygiene missed seeded bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 3. Cryptocheck seeded bugs (md5 + InsecureSkipVerify + bytes.Equal on token)
	cryptoBug := map[string]string{"bad.go": `package bad
import (
	"bytes"
	"crypto/md5"
	"crypto/tls"
)
func Bad(token, want []byte) bool {
	_ = md5.Sum(token)
	_ = &tls.Config{InsecureSkipVerify: true}
	return bytes.Equal(token, want)
}
`}
	if f, err := cryptocheck.CheckSources("bad", cryptoBug, cryptocheck.Options{}); err != nil || len(f) < 3 {
		t.Errorf("cryptocheck missed seeded bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 4. APIwatch seeded breaking change (removed export + changed signature)
	oldAPI := map[string]string{"api.go": `package api
func Keep(a int) error { return nil }
func Removed() {}
`}
	newAPI := map[string]string{"api.go": `package api
func Keep(a string) error { return nil }
`}
	if f, err := apiwatch.DiffSources("api", oldAPI, newAPI, apiwatch.Options{}); err != nil || len(f) < 2 {
		t.Errorf("apiwatch missed seeded breaking changes: err=%v count=%d findings=%+v", err, len(f), f)
	}
}

func TestAdversarialMalformedInputsZeroPanics(t *testing.T) {
	malformedGo := map[string]string{"broken.go": "package broken\nfunc ((( { if ==="}

	_, _ = complexity.CheckSources("broken", malformedGo, complexity.Options{})
	_, _ = hygiene.CheckSources("broken", malformedGo, hygiene.Options{})
	_, _ = cryptocheck.CheckSources("broken", malformedGo, cryptocheck.Options{})
	_, _ = apiwatch.DiffSources("broken", malformedGo, malformedGo, apiwatch.Options{})
	_, _ = fuzzgen.GenerateSource("broken.go", malformedGo["broken.go"], fuzzgen.Options{})

	// Malformed benchgate inputs
	_, _ = benchgate.ParseString("BenchmarkBroken notanumber ns/op\n\x00\xff\n")
	_, _ = benchgate.ParseTOMLPolicy("[benchgate]\nmax_regression_pct = nope\n")

	// Malformed covcheck inputs
	_, _ = covcheck.ParseCoverProfileString("mode: set\ngarbage-line-without-colon 1 1\n")
	_ = covcheck.RenderBadgeSVG("<script>&\"'", math.NaN())

	// Malformed explain lookups
	if _, ok := explain.Lookup(""); ok {
		t.Error("empty explain lookup should return false")
	}
	if _, ok := explain.Lookup("SYUBIL-999999"); ok {
		t.Error("invalid explain lookup should return false")
	}
}

func TestSelfAuditSyubilOwnV06Packages(t *testing.T) {
	pkgDirs := []string{
		"../stdcontracts",
		"../lsp",
		"../explain",
		"../benchgate",
		"../covcheck",
		"../complexity",
		"../hygiene",
		"../cryptocheck",
		"../apiwatch",
		"../fuzzgen",
	}

	var wg sync.WaitGroup
	for _, rel := range pkgDirs {
		dir := filepath.Clean(rel)
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			if _, err := complexity.CheckDir(d, complexity.Options{}); err != nil {
				t.Errorf("complexity.CheckDir(%s): %v", d, err)
			}
			if _, err := hygiene.CheckDir(d, hygiene.Options{}); err != nil {
				t.Errorf("hygiene.CheckDir(%s): %v", d, err)
			}
			if _, err := cryptocheck.CheckDir(d, cryptocheck.Options{}); err != nil {
				t.Errorf("cryptocheck.CheckDir(%s): %v", d, err)
			}
			if _, err := apiwatch.ExtractDir(d); err != nil {
				t.Errorf("apiwatch.ExtractDir(%s): %v", d, err)
			}
		}(dir)
	}
	wg.Wait()

	if explain.Count() < 33 {
		t.Fatalf("explain.Count() = %d, want >= 33", explain.Count())
	}
	if stdcontracts.Count() < 50 {
		t.Fatalf("stdcontracts.Count() = %d, want >= 50", stdcontracts.Count())
	}
	t.Logf("Self-audited %d Syubil v0.6 packages concurrently under -race: 0 panics, 0 errors (%s)",
		len(pkgDirs), fmt.Sprintf("stdcontracts=%d, explain=%d", stdcontracts.Count(), explain.Count()))
}

func TestExtendedV06PackagesAuditZeroFPAnd100PctDetection(t *testing.T) {
	// 1. deadcode (SYUBIL023): clean branch -> 0 FP; contradictory bounds -> detected!
	cleanDead := map[string]string{"ok.go": `package ok
func Classify(x int) int {
	if x > 10 {
		return 1
	}
	return 0
}
`}
	if f, err := deadcode.CheckSources("ok", cleanDead, deadcode.Options{}); err != nil || len(f) != 0 {
		t.Errorf("deadcode FP on clean code: err=%v findings=%+v", err, f)
	}
	badDead := map[string]string{"bad.go": `package bad
func Impossible(x int) int {
	if x > 10 && x < 5 {
		return 1
	}
	return 0
}
`}
	if f, err := deadcode.CheckSources("bad", badDead, deadcode.Options{}); err != nil || len(f) == 0 {
		t.Errorf("deadcode missed contradictory bounds: err=%v findings=%+v", err, f)
	}

	// 2. archcheck (SYUBIL024): clean go.mod -> 0 FP; local replace -> detected!
	archOpts := archcheck.DefaultOptions()
	archOpts.Rules.ForbidReplace = true
	cleanMod := "module github.com/example/clean\n\ngo 1.24\n"
	if f, err := archcheck.CheckSources("github.com/example/clean", cleanDead, cleanMod, archOpts); err != nil || len(f) != 0 {
		t.Errorf("archcheck FP on clean module: err=%v findings=%+v", err, f)
	}
	badMod := "module github.com/example/bad\n\ngo 1.24\n\nreplace github.com/acme/core => ../local\n"
	if f, err := archcheck.CheckSources("github.com/example/bad", cleanDead, badMod, archOpts); err != nil || len(f) == 0 {
		t.Errorf("archcheck missed local replace directive: err=%v findings=%+v", err, f)
	}

	// 3. sqlcheck (SYUBIL029): parameterized + defer Close + rows.Err() -> 0 FP; concat + unclosed -> detected!
	cleanSQL := map[string]string{"db.go": `package db
import "database/sql"
func Load(conn *sql.DB, id int) error {
	rows, err := conn.Query("SELECT name FROM items WHERE id = $1", id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
	}
	return rows.Err()
}
`}
	if f, err := sqlcheck.CheckSources("db", cleanSQL, sqlcheck.Options{}); err != nil || len(f) != 0 {
		t.Errorf("sqlcheck FP on clean DB code: err=%v findings=%+v", err, f)
	}
	badSQL := map[string]string{"db.go": `package db
import (
	"database/sql"
	"fmt"
)
func LoadBad(conn *sql.DB, email string) error {
	rows, err := conn.Query(fmt.Sprintf("SELECT id FROM users WHERE email = '%s'", email))
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int
		_ = rows.Scan(&id)
	}
	return nil
}
`}
	if f, err := sqlcheck.CheckSources("db", badSQL, sqlcheck.Options{}); err != nil || len(f) < 2 {
		t.Errorf("sqlcheck missed seeded SQL bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 4. netcheck (SYUBIL030): client with timeout + LimitReader + Close -> 0 FP; http.Get + ReadAll -> detected!
	cleanNet := map[string]string{"net.go": `package netp
import (
	"io"
	"net/http"
	"time"
)
func Fetch(url string) ([]byte, error) {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}
`}
	if f, err := netcheck.CheckSources("netp", cleanNet, netcheck.Options{}); err != nil || len(f) != 0 {
		t.Errorf("netcheck FP on hardened HTTP code: err=%v findings=%+v", err, f)
	}
	badNet := map[string]string{"net.go": `package netp
import (
	"io"
	"net/http"
)
func FetchBad(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
}
`}
	if f, err := netcheck.CheckSources("netp", badNet, netcheck.Options{}); err != nil || len(f) < 2 {
		t.Errorf("netcheck missed seeded HTTP bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 5. depcheck (SYUBIL031): clean mod -> 0 FP; local replace + io/ioutil -> detected!
	if f, err := depcheck.CheckSources(cleanDead, cleanMod, "", depcheck.DefaultOptions()); err != nil || len(f) != 0 {
		t.Errorf("depcheck FP on clean module: err=%v findings=%+v", err, f)
	}
	badDepFiles := map[string]string{"old.go": "package old\nimport \"io/ioutil\"\nvar _ = ioutil.Discard\n"}
	if f, err := depcheck.CheckSources(badDepFiles, badMod, "", depcheck.DefaultOptions()); err != nil || len(f) < 2 {
		t.Errorf("depcheck missed seeded dep bugs: err=%v count=%d findings=%+v", err, len(f), f)
	}

	// 6. baseline: build, marshal, parse, filter, ratchet round-trip + malformed JSON zero panics.
	f1 := report.Finding{RuleID: "SYUBIL003", File: "a.go", Line: 10, Message: "nan clamp"}
	f2 := report.Finding{RuleID: "SYUBIL029", File: "b.go", Line: 20, Message: "sql concat"}
	base := baseline.Build(".", []report.Finding{f1})
	raw, err := baseline.Marshal(base)
	if err != nil {
		t.Fatalf("baseline.Marshal: %v", err)
	}
	parsed, err := baseline.Parse(raw)
	if err != nil {
		t.Fatalf("baseline.Parse: %v", err)
	}
	fr := baseline.Filter(".", []report.Finding{f1, f2}, parsed)
	if len(fr.NewFindings) != 1 || fr.NewFindings[0].RuleID != "SYUBIL029" || len(fr.Suppressed) != 1 {
		t.Fatalf("baseline.Filter unexpected result: new=%d suppressed=%d", len(fr.NewFindings), len(fr.Suppressed))
	}
	// Malformed inputs: 0 panics.
	_, _ = baseline.Parse([]byte("{not valid json"))
	_, _ = deadcode.CheckSources("broken", map[string]string{"x.go": "package x\nfunc ((("}, deadcode.Options{})
	_, _ = sqlcheck.CheckSources("broken", map[string]string{"x.go": "package x\nfunc ((("}, sqlcheck.Options{})
	_, _ = netcheck.CheckSources("broken", map[string]string{"x.go": "package x\nfunc ((("}, netcheck.Options{})
}
