package security_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
	"github.com/NullPunktsystems/syubil/pkg/security"
)

func assertHasFinding(t *testing.T, findings []report.Finding, ruleID, kind string) {
	t.Helper()
	for _, f := range findings {
		if f.RuleID == ruleID && (kind == "" || f.Kind == kind) {
			return
		}
	}
	t.Fatalf("expected finding rule=%s kind=%s; got %+v", ruleID, kind, findings)
}

func assertNoFindings(t *testing.T, findings []report.Finding) {
	t.Helper()
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings (no false positives), got %d: %+v", len(findings), findings)
	}
}

func TestAllRuleIDs(t *testing.T) {
	got := security.AllRuleIDs()
	want := []string{"SYUBIL012", "SYUBIL013", "SYUBIL014", "SYUBIL015", "SYUBIL016"}
	if len(got) != len(want) {
		t.Fatalf("AllRuleIDs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("AllRuleIDs()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSYUBIL012_PathTraversalAndTOCTOU(t *testing.T) {
	t.Run("positive_traversal_param_to_readfile", func(t *testing.T) {
		src := `package p
import (
	"os"
	"path/filepath"
)
func Load(base, userFile string) ([]byte, error) {
	target := filepath.Join(base, userFile)
	return os.ReadFile(target)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RulePathTraversal, "path_traversal")
	})

	t.Run("positive_traversal_http_query_inline", func(t *testing.T) {
		src := `package p
import (
	"net/http"
	"os"
	"path/filepath"
)
func Serve(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	data, _ := os.ReadFile(filepath.Join("/srv/data", name))
	_, _ = w.Write(data)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RulePathTraversal, "path_traversal")
	})

	t.Run("positive_symlink_toctou", func(t *testing.T) {
		src := `package p
import "os"
func ReadSafe(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RulePathTraversal, "symlink_toctou")
	})

	t.Run("negative_containment_with_filepath_rel", func(t *testing.T) {
		src := `package p
import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)
func LoadSafe(base, userFile string) ([]byte, error) {
	target := filepath.Join(base, userFile)
	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, errors.New("escape")
	}
	return os.ReadFile(target)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})

	t.Run("negative_filepath_base_and_constant_join", func(t *testing.T) {
		src := `package p
import (
	"os"
	"path/filepath"
)
func LoadSafe(base, userFile string) ([]byte, error) {
	safe := filepath.Base(userFile)
	p1 := filepath.Join(base, safe)
	p2 := filepath.Join(base, "config.json")
	_, _ = os.ReadFile(p1)
	return os.ReadFile(p2)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})

	t.Run("negative_toctou_with_nofollow", func(t *testing.T) {
		src := `package p
import (
	"os"
	"syscall"
)
func OpenNoFollow(path string) (*os.File, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL013_Injections(t *testing.T) {
	t.Run("positive_command_injection_sh_c", func(t *testing.T) {
		src := `package p
import "os/exec"
func Run(cmd string) error {
	return exec.Command("sh", "-c", cmd).Run()
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleInjection, "command_injection")
	})

	t.Run("positive_sql_injection_sprintf", func(t *testing.T) {
		src := `package p
import (
	"database/sql"
	"fmt"
)
func FindUser(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name))
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleInjection, "sql_injection")
	})

	t.Run("positive_html_injection", func(t *testing.T) {
		src := `package p
import "html/template"
func Render(bio string) template.HTML {
	return template.HTML(bio)
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleInjection, "html_injection")
	})

	t.Run("negative_safe_exec_sql_html", func(t *testing.T) {
		src := `package p
import (
	"database/sql"
	"html/template"
	"os/exec"
)
func Safe(db *sql.DB, name string) (template.HTML, error) {
	_ = exec.Command("git", "status", "--short").Run()
	_ = exec.Command("sh", "-c", "echo constant_only").Run()
	rows, err := db.Query("SELECT id FROM users WHERE name = $1", name)
	if err == nil {
		rows.Close()
	}
	return template.HTML("<b>static</b>"), err
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL014_WeakCryptoAndTiming(t *testing.T) {
	t.Run("positive_math_rand_in_token_func", func(t *testing.T) {
		src := `package p
import "math/rand"
func GenerateSessionToken() int64 {
	return rand.Int63()
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleWeakCrypto, "weak_rand")
	})

	t.Run("positive_timing_leak_hmac_eq", func(t *testing.T) {
		src := `package p
func Verify(expectedMAC, actualMAC string) bool {
	return expectedMAC == actualMAC
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleWeakCrypto, "timing_leak")
	})

	t.Run("positive_tls_skip_verify_and_md5_sha1", func(t *testing.T) {
		src := `package p
import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
)
func BadCrypto(b []byte) *tls.Config {
	_ = md5.Sum(b)
	_ = sha1.Sum(b)
	return &tls.Config{InsecureSkipVerify: true}
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleWeakCrypto, "weak_hash_md5")
		assertHasFinding(t, findings, security.RuleWeakCrypto, "weak_hash_sha1")
		assertHasFinding(t, findings, security.RuleWeakCrypto, "tls_insecure_skip_verify")
	})

	t.Run("negative_safe_crypto_and_non_security_rand", func(t *testing.T) {
		src := `package p
import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"math/rand"
)
func RollDice() int {
	return rand.Intn(6) + 1
}
func VerifySafe(expectedMAC, actualMAC []byte) bool {
	if expectedMAC == nil {
		return false
	}
	_ = sha256.Sum256(actualMAC)
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
	return subtle.ConstantTimeCompare(expectedMAC, actualMAC) == 1
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL015_HTTPDoS(t *testing.T) {
	t.Run("positive_default_client_and_missing_timeouts", func(t *testing.T) {
		src := `package p
import "net/http"
func BadHTTP() {
	_, _ = http.DefaultClient.Get("https://example.com")
	_ = &http.Client{}
	_ = &http.Server{Addr: ":8080"}
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleHTTPDoS, "http_default_client")
		assertHasFinding(t, findings, security.RuleHTTPDoS, "http_client_no_timeout")
		assertHasFinding(t, findings, security.RuleHTTPDoS, "http_server_no_read_header_timeout")
	})

	t.Run("negative_configured_timeouts", func(t *testing.T) {
		src := `package p
import (
	"net/http"
	"time"
)
func GoodHTTP() (*http.Client, *http.Server) {
	c := &http.Client{Timeout: 15 * time.Second}
	s := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	c2 := &http.Client{}
	c2.Timeout = 10 * time.Second
	_ = c2
	return c, s
}`
		findings, err := security.CheckSources("p", map[string]string{"a.go": src}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL016_HardcodedSecrets(t *testing.T) {
	t.Run("positive_pem_and_api_key_and_high_entropy", func(t *testing.T) {
		src := `package p
const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
const awsKey = "AKIAIOSFODNN7EXAMPLE1"
const clientSecret = "x9K2mP7qR4vW8zB3nL6jF1dH5cT0yG9a"
`
		// Note: awsKey contains "EXAMPLE" which is filtered as placeholder; use non-placeholder AWS key:
		src2 := `package p
const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
const awsKey = "AKIA9876543210ABCDEF"
const clientSecret = "x9K2mP7qR4vW8zB3nL6jF1dH5cT0yG9a"
`
		_ = src
		findings, err := security.CheckSources("p", map[string]string{"a.go": src2}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, security.RuleHardcodedSecret, "hardcoded_private_key")
		assertHasFinding(t, findings, security.RuleHardcodedSecret, "hardcoded_api_key")
		assertHasFinding(t, findings, security.RuleHardcodedSecret, "hardcoded_secret")
	})

	t.Run("negative_placeholders_and_test_files", func(t *testing.T) {
		prodSrc := `package p
const apiKey = "your_placeholder_api_key_here"
const secretEnv = "${APP_SECRET_TOKEN}"
const endpoint = "https://api.example.com/v1/tokens/abcdefghijkl"
`
		testSrc := `package p
const testKey = "AKIA9876543210ABCDEF"
const testSecret = "x9K2mP7qR4vW8zB3nL6jF1dH5cT0yG9a"
`
		findings, err := security.CheckSources("p", map[string]string{
			"prod.go":      prodSrc,
			"prod_test.go": testSrc,
		}, security.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestOptionsFilteringAndCheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
import "net/http"
func Bad() { _ = &http.Client{} }
`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := security.CheckDir(dir, security.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertHasFinding(t, all, security.RuleHTTPDoS, "http_client_no_timeout")

	disabled, err := security.CheckDir(dir, security.Options{
		Disabled: map[string]bool{security.RuleHTTPDoS: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoFindings(t, disabled)
}

func TestDogfoodSyubilRepo(t *testing.T) {
	findings, err := security.CheckDir("../..", security.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoFindings(t, findings)
}

func BenchmarkSecurityCheckSources(b *testing.B) {
	src := `package bench
import (
	"crypto/sha256"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)
func Handler(base, name string) ([]byte, error) {
	target := filepath.Join(base, name)
	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return nil, os.ErrPermission
	}
	_ = sha256.Sum256([]byte(rel))
	_ = &http.Client{Timeout: 10 * time.Second}
	return os.ReadFile(target)
}`
	files := map[string]string{"bench.go": src}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := security.CheckSources("bench", files, security.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
