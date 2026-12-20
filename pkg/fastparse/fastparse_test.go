package fastparse

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"testing"
)

func TestComputeFlagsAccuracyAndZeroAlloc(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantSet  ImportFlags
		wantZero ImportFlags
	}{
		{
			name: "plain_pure_go",
			src: `package plain
// just a comment with / slash and /* another / slash */
func Add(a, b int) int { return a + b }
`,
			wantSet:  0,
			wantZero: HasCGO | HasUnsafe | HasSQL | HasHTTP | HasCrypto | HasTLS | HasSync | HasDiv | HasSlice | HasContracts | HasSecretLiteral | HasGoroutine,
		},
		{
			name: "sql_http_crypto_tls",
			src: `package netdb
import (
	"crypto/tls"
	"database/sql"
	"net/http"
)
func Handle(w http.ResponseWriter, r *http.Request, db *sql.DB, cfg *tls.Config) {}
`,
			wantSet:  HasSQL | HasHTTP | HasCrypto | HasTLS,
			wantZero: HasCGO | HasUnsafe | HasSync | HasRegexp,
		},
		{
			name: "cgo_unsafe_sync_goroutine",
			src: `package lowlevel
import "C"
import (
	"sync"
	"unsafe"
)
func Run(mu *sync.Mutex, p unsafe.Pointer) {
	go func() { mu.Lock(); defer mu.Unlock() }()
}
`,
			wantSet:  HasCGO | HasUnsafe | HasSync | HasGoroutine,
			wantZero: HasSQL | HasHTTP | HasCrypto,
		},
		{
			name: "contracts_math_div_slice_secret",
			src: `package mathops
import (
	"fmt"
	"math"
	"os"
	"regexp"
)
//syubil:requires d != 0
func SafeDiv(xs []float64, d float64) float64 {
	const apiKey = "sk-live-secret-token"
	_ = fmt.Sprint(os.Args, regexp.MustCompile("a"), apiKey)
	return math.Abs(xs[0] / d)
}
`,
			wantSet:  HasContracts | HasMath | HasDiv | HasSlice | HasFmt | HasOS | HasRegexp | HasSecretLiteral,
			wantZero: HasCGO | HasSQL | HasHTTP,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, tc.name+".go", tc.src, parser.ParseComments)
			if err != nil {
				t.Fatalf("ParseFile: %v", err)
			}
			raw := []byte(tc.src)
			got := ComputeFlags(f, raw)
			if tc.wantSet != 0 && !got.HasAll(tc.wantSet) {
				t.Fatalf("ComputeFlags = %s, missing expected %s", got, tc.wantSet)
			}
			if tc.wantZero != 0 && got.Has(tc.wantZero) {
				t.Fatalf("ComputeFlags = %s, unexpectedly set bits from %s", got, tc.wantZero)
			}

			allocs := testing.AllocsPerRun(100, func() {
				_ = ComputeFlags(f, raw)
			})
			if allocs != 0 {
				t.Fatalf("ComputeFlags allocated %.1f times, want 0", allocs)
			}
		})
	}
}

func TestParseWorkspaceParityAndFiltering(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/testws\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	files := map[string]string{
		"pkg/alpha/a.go": `package alpha
import "database/sql"
func Query(db *sql.DB) {}
`,
		"pkg/alpha/b.go": `package alpha
func Helper(x int) int { return x + 1 }
`,
		"pkg/beta/net.go": `package beta
import "net/http"
func Serve(w http.ResponseWriter, r *http.Request) {}
`,
		"pkg/beta/ignored_windows.go": `//go:build windows && never_match_tag

package beta
func WinOnly() {}
`,
		"vendor/third/v.go": `package third
func VendorSkip() {}
`,
	}

	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Compare single-worker vs 8-worker parity under -race.
	pkgs1, err := ParseWorkspace(root, Options{Workers: 1})
	if err != nil {
		t.Fatalf("ParseWorkspace(1): %v", err)
	}
	pkgs8, err := ParseWorkspace(root, Options{Workers: 8})
	if err != nil {
		t.Fatalf("ParseWorkspace(8): %v", err)
	}

	if len(pkgs1) != 2 || len(pkgs8) != 2 {
		t.Fatalf("got %d and %d packages, want 2", len(pkgs1), len(pkgs8))
	}

	for i := range pkgs1 {
		p1, p8 := pkgs1[i], pkgs8[i]
		if p1.Dir != p8.Dir || p1.ImportPath != p8.ImportPath || p1.ImportSet != p8.ImportSet {
			t.Fatalf("worker parity mismatch at pkg %d: %+v vs %+v", i, p1, p8)
		}
		if len(p1.Files) != len(p8.Files) || len(p1.RawSources) != len(p1.Files) {
			t.Fatalf("file count mismatch at pkg %d", i)
		}
		for j := range p1.Files {
			if p1.FilePaths[j] != p8.FilePaths[j] || p1.FileFlags[j] != p8.FileFlags[j] {
				t.Fatalf("file parity mismatch at pkg %d file %d", i, j)
			}
		}
	}

	// Verify pre-filters on alpha & beta.
	alpha := pkgs8[0]
	beta := pkgs8[1]
	if alpha.ImportPath != "example.com/testws/pkg/alpha" {
		t.Fatalf("alpha import path = %q", alpha.ImportPath)
	}
	if !alpha.ImportSet.NeedsSQLCheck() || alpha.ImportSet.NeedsNetCheck() {
		t.Fatalf("alpha flags = %s, expected SQL and !HTTP", alpha.ImportSet)
	}
	sqlFiles, sqlPaths := alpha.FilterFiles(HasSQL)
	if len(sqlFiles) != 1 || filepath.Base(sqlPaths[0]) != "a.go" {
		t.Fatalf("alpha.FilterFiles(HasSQL) = %v, want [a.go]", sqlPaths)
	}
	if none, _ := alpha.FilterFiles(HasHTTP); none != nil {
		t.Fatalf("alpha.FilterFiles(HasHTTP) should return nil, got %d", len(none))
	}
	if !beta.ImportSet.NeedsNetCheck() || beta.ImportSet.NeedsSQLCheck() {
		t.Fatalf("beta flags = %s, expected HTTP and !SQL", beta.ImportSet)
	}
	if len(beta.Files) != 1 {
		t.Fatalf("beta should skip unmatched build-tag file, got %d files", len(beta.Files))
	}

	// Verify SkipPackage callback skips cached packages cleanly.
	skipped, err := ParseWorkspace(root, Options{
		Workers: 4,
		SkipPackage: func(pkgDir string, _ []string) bool {
			return filepath.Base(pkgDir) == "alpha"
		},
	})
	if err != nil {
		t.Fatalf("ParseWorkspace(SkipPackage): %v", err)
	}
	if len(skipped) != 1 || skipped[0].Name != "beta" {
		t.Fatalf("expected only beta after skipping alpha, got %d pkgs", len(skipped))
	}
}

func BenchmarkComputeFlags(b *testing.B) {
	src := []byte(`package bench
import (
	"crypto/tls"
	"database/sql"
	"net/http"
	"sync"
)
//syubil:requires n > 0
func Run(xs []int, n int, mu *sync.Mutex, db *sql.DB, _ *http.Request, _ *tls.Config) int {
	mu.Lock()
	defer mu.Unlock()
	return xs[0] / n
}
`)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "bench.go", src, parser.ParseComments)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fl := ComputeFlags(f, src); !fl.NeedsSQLCheck() {
			b.Fatal("expected SQL flag")
		}
	}
}

func BenchmarkFilterFilesSkip(b *testing.B) {
	pkg := &ParsedPackage{
		ImportSet: HasFmt | HasOS,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if files, _ := pkg.FilterFiles(HasSQL); files != nil {
			b.Fatal("expected nil")
		}
	}
}

func BenchmarkParseWorkspace(b *testing.B) {
	root := b.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/benchws\n\ngo 1.24\n"), 0o644); err != nil {
		b.Fatal(err)
	}
	const numPkgs = 25
	const filesPerPkg = 4
	for p := 0; p < numPkgs; p++ {
		dir := filepath.Join(root, fmt.Sprintf("pkg%02d", p))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			b.Fatal(err)
		}
		for f := 0; f < filesPerPkg; f++ {
			src := fmt.Sprintf(`package pkg%02d

import "fmt"

// Fn%d computes a bounded value.
func Fn%d(xs []int, d int) int {
	if d == 0 || len(xs) == 0 {
		return 0
	}
	_ = fmt.Sprintf("%%d", d)
	return xs[0] / d
}
`, p, f, f)
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.go", f)), []byte(src), 0o644); err != nil {
				b.Fatal(err)
			}
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkgs, err := ParseWorkspace(root, Options{})
		if err != nil {
			b.Fatal(err)
		}
		if len(pkgs) != numPkgs {
			b.Fatalf("got %d pkgs, want %d", len(pkgs), numPkgs)
		}
	}
}
