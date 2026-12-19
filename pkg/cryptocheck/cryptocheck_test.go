package cryptocheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleCryptoHygiene {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleCryptoHygiene)
	}
	if !(Options{}).RuleEnabled(RuleCryptoHygiene) {
		t.Fatal("default Options should enable SYUBIL027")
	}
	if (Options{Disabled: map[string]bool{RuleCryptoHygiene: true}}).RuleEnabled(RuleCryptoHygiene) {
		t.Fatal("Disabled should turn off SYUBIL027")
	}
}

func TestSYUBIL027_PositiveCases(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantKind string
	}{
		{
			name: "weak_md5",
			src: `package p
import "crypto/md5"
func h(b []byte) [16]byte { return md5.Sum(b) }`,
			wantKind: "weak_crypto_algo",
		},
		{
			name: "weak_sha1_rc4_des",
			src: `package p
import (
	"crypto/des"
	"crypto/rc4"
	"crypto/sha1"
)
func f(b []byte) {
	_ = sha1.Sum(b)
	_, _ = rc4.NewCipher(b)
	_, _ = des.NewCipher(b)
}`,
			wantKind: "weak_crypto_algo",
		},
		{
			name: "math_rand_for_token",
			src: `package p
import "math/rand"
func generateToken() int64 {
	token := rand.Int63()
	return token
}`,
			wantKind: "insecure_rand_secret",
		},
		{
			name: "non_constant_time_secret_eq",
			src: `package p
func verify(secret, got string) bool {
	return secret == got
}`,
			wantKind: "non_constant_time_compare",
		},
		{
			name: "non_constant_time_bytes_equal_mac",
			src: `package p
import "bytes"
func checkMAC(expectedMAC, got []byte) bool {
	return bytes.Equal(expectedMAC, got)
}`,
			wantKind: "non_constant_time_compare",
		},
		{
			name: "hardcoded_pem_and_aws_and_gh_and_jwt_and_bearer",
			src: `package p
const (
	pemKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	awsID  = "AKIAIOSFODNN7EXAMPLE"
	ghTok  = "ghp_1234567890abcdefghijklmnop"
	jwtTok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	auth   = "Bearer 0123456789abcdef0123456789abcdef"
)`,
			wantKind: "hardcoded_secret",
		},
		{
			name: "tls_insecure_skip_verify",
			src: `package p
import "crypto/tls"
func cfg() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}`,
			wantKind: "insecure_tls_config",
		},
		{
			name: "tls_min_version_too_low",
			src: `package p
import "crypto/tls"
func cfg() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS11}
}`,
			wantKind: "insecure_tls_config",
		},
		{
			name: "zero_gcm_nonce",
			src: `package p
import "crypto/cipher"
func encrypt(aead cipher.AEAD, pt []byte) []byte {
	nonce := make([]byte, aead.NonceSize())
	return aead.Seal(nil, nonce, pt, nil)
}`,
			wantKind: "constant_gcm_nonce",
		},
		{
			name: "constant_literal_gcm_nonce",
			src: `package p
import "crypto/cipher"
func encrypt(aead cipher.AEAD, pt []byte) []byte {
	return aead.Seal(nil, []byte("123456789012"), pt, nil)
}`,
			wantKind: "constant_gcm_nonce",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"a.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if countByKind(findings, tc.wantKind) == 0 {
				t.Fatalf("expected finding of kind %q, got %+v", tc.wantKind, findings)
			}
			for _, f := range findings {
				if f.RuleID != RuleCryptoHygiene {
					t.Errorf("unexpected RuleID %q", f.RuleID)
				}
			}
		})
	}
}

func TestSYUBIL027_NegativeZeroFP(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "strong_crypto_sha256_and_subtle_and_rand_nonce",
			src: `package p
import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
)
func secureAll(aead cipher.AEAD, pt, expectedMAC, gotMAC []byte) ([]byte, bool, *tls.Config) {
	_ = sha256.Sum256(pt)
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	ct := aead.Seal(nil, nonce, pt, nil)
	ok := subtle.ConstantTimeCompare(expectedMAC, gotMAC) == 1
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	return ct, ok, cfg
}`,
		},
		{
			name: "math_rand_in_non_security_simulation",
			src: `package p
import "math/rand"
func rollDice() int {
	return rand.Intn(6) + 1
}`,
		},
		{
			name: "empty_check_on_token_is_not_timing_leak",
			src: `package p
func hasToken(token string) bool {
	return token != "" && len(token) == 32
}`,
		},
		{
			name: "placeholder_bearer_not_flagged",
			src: `package p
const docHeader = "Bearer placeholder_example_token_value"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"clean.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 false positives, got %+v", findings)
			}
		})
	}
}

func TestSYUBIL027_CheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
import "crypto/md5"
func h(b []byte) [16]byte { return md5.Sum(b) }`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil || len(findings) != 1 {
		t.Fatalf("CheckDir got (%+v, %v), want 1 finding", findings, err)
	}
}

func countByKind(findings []report.Finding, kind string) int {
	n := 0
	for _, f := range findings {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func BenchmarkCheckSources(b *testing.B) {
	src := `package bench
import (
	"crypto/cipher"
	"crypto/md5"
	"crypto/tls"
	"math/rand"
)
func bad(aead cipher.AEAD, secret, got string, pt []byte) []byte {
	_ = md5.Sum(pt)
	_ = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
	token := rand.Int63()
	_ = token
	_ = secret == got
	nonce := make([]byte, 12)
	return aead.Seal(nil, nonce, pt, nil)
}`
	files := map[string]string{"bench.go": src}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := CheckSources("bench", files, Options{})
		if err != nil || len(findings) == 0 {
			b.Fatalf("unexpected bench result: err=%v findings=%d", err, len(findings))
		}
	}
}
