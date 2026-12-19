package netcheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleNetHardening {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleNetHardening)
	}
	if !(Options{}).RuleEnabled(RuleNetHardening) {
		t.Fatal("default Options should enable SYUBIL030")
	}
	if (Options{Disabled: map[string]bool{RuleNetHardening: true}}).RuleEnabled(RuleNetHardening) {
		t.Fatal("Disabled should turn off SYUBIL030")
	}
}

func TestSYUBIL030_PositiveCases(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantKind string
	}{
		{
			name: "http_get_no_timeout",
			src: `package p
import "net/http"
func fetch(u string) error {
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}`,
			wantKind: "http_no_timeout_client",
		},
		{
			name: "http_default_client_do",
			src: `package p
import "net/http"
func fetch(req *http.Request) (*http.Response, error) {
	return http.DefaultClient.Do(req)
}`,
			wantKind: "http_no_timeout_client",
		},
		{
			name: "http_server_missing_timeouts",
			src: `package p
import "net/http"
func newSrv(h http.Handler) *http.Server {
	return &http.Server{Addr: ":8080", Handler: h}
}`,
			wantKind: "http_server_no_timeout",
		},
		{
			name: "http_listen_and_serve",
			src: `package p
import "net/http"
func serve(h http.Handler) error {
	return http.ListenAndServe(":8080", h)
}`,
			wantKind: "http_server_no_timeout",
		},
		{
			name: "unbounded_read_all_req_body",
			src: `package p
import (
	"io"
	"net/http"
)
func handle(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
}`,
			wantKind: "unbounded_body_read",
		},
		{
			name: "unclosed_resp_body",
			src: `package p
import (
	"net/http"
	"time"
)
func fetch(req *http.Request) error {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.StatusCode
	return nil
}`,
			wantKind: "unclosed_resp_body",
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
				if f.RuleID != RuleNetHardening {
					t.Errorf("unexpected RuleID %q", f.RuleID)
				}
			}
		})
	}
}

func TestSYUBIL030_NegativeZeroFP(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "hardened_client_limit_reader_and_close",
			src: `package p
import (
	"io"
	"net/http"
	"time"
)
func fetch(req *http.Request) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}`,
		},
		{
			name: "hardened_server_and_max_bytes_reader",
			src: `package p
import (
	"io"
	"net/http"
	"time"
)
func newSrv(h http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":8080",
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
}
func handle(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	_, _ = io.ReadAll(r.Body)
}`,
		},
		{
			name: "resp_returned_to_caller",
			src: `package p
import (
	"net/http"
	"time"
)
func doReq(req *http.Request) (*http.Response, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	return resp, err
}`,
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

func TestSYUBIL030_CheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
import "net/http"
func s() error { return http.ListenAndServe(":80", nil) }`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil || len(findings) != 1 || findings[0].Kind != "http_server_no_timeout" {
		t.Fatalf("CheckDir got (%+v, %v), want 1 http_server_no_timeout", findings, err)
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
	"io"
	"net/http"
)
func bad(u string) ([]byte, error) {
	_ = &http.Server{Addr: ":8080"}
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body)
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
