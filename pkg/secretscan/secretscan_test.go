// SPDX-License-Identifier: Apache-2.0

package secretscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestBuiltinPatternsPolyglot(t *testing.T) {
	t.Parallel()
	sc, err := NewScanner(DefaultConfig())
	if err != nil {
		t.Fatalf("NewScanner error: %v", err)
	}

	// Construct synthetic fixtures dynamically so this test file itself stays clean.
	pemKey := "-----" + "BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
	awsKey := "aws_access_key_id = \"" + "AKIA" + "IOSFODNN7EXAMPLE\"\n"
	ghPat := "export TOKEN=" + "ghp_" + strings.Repeat("A1b2", 9) + "\n"
	ghFine := "token: " + "github_pat_" + strings.Repeat("a", 22) + "_" + strings.Repeat("b", 59) + "\n"
	bearer := "Authorization: " + "Bearer " + strings.Repeat("x9Y8z7", 5) + "\n"
	jwtTok := `{"jwt": "` + "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}\n"
	hexKey := "private_key := \"" + strings.Repeat("ab", 64) + "\"\n"

	cases := []struct {
		file     string
		content  string
		wantKind string
	}{
		{"deploy/id.pem", pemKey, "pem-private-key"},
		{"config.toml", awsKey, "aws-access-key"},
		{"scripts/env.sh", ghPat, "github-token"},
		{"ci.yaml", ghFine, "github-token"},
		{"req.txt", bearer, "bearer-token"},
		{"auth.json", jwtTok, "jwt-token"},
		{"main.go", hexKey, "hex-private-key-64b"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.wantKind, func(t *testing.T) {
			t.Parallel()
			findings := sc.ScanBytes(tc.file, []byte(tc.content))
			if len(findings) == 0 {
				t.Fatalf("expected finding for %s in %s, got none", tc.wantKind, tc.file)
			}
			found := false
			for _, f := range findings {
				if f.RuleID != RuleSecretLeak {
					t.Fatalf("unexpected RuleID %q", f.RuleID)
				}
				if f.Kind == tc.wantKind {
					found = true
					if !strings.Contains(f.Snippet, "<REDACTED>") {
						t.Fatalf("expected redacted snippet, got %q", f.Snippet)
					}
				}
			}
			if !found {
				t.Fatalf("expected kind %q, got %+v", tc.wantKind, findings)
			}
		})
	}
}

func TestBinaryAllowlistSizeAndIgnore(t *testing.T) {
	t.Parallel()
	cfg := DefaultConfig()
	cfg.AllowlistPaths = append(cfg.AllowlistPaths, "testdata/**")
	cfg.MaxFileSizeBytes = 128

	sc, err := NewScanner(cfg)
	if err != nil {
		t.Fatalf("NewScanner error: %v", err)
	}

	awsLine := "key=" + "AKIA" + "IOSFODNN7EXAMPLE\n"

	// Binary payload with NUL byte must be skipped cleanly.
	bin := append([]byte{0x7f, 'E', 'L', 'F', 0x00, 0x01}, []byte(awsLine)...)
	if !IsBinary(bin) {
		t.Fatal("expected IsBinary=true for ELF header with NUL")
	}
	if findings := sc.ScanBytes("bin/app", bin); len(findings) != 0 {
		t.Fatalf("expected 0 findings for binary file, got %d", len(findings))
	}

	// Allowlisted path must be skipped.
	if findings := sc.ScanBytes("testdata/fake.env", []byte(awsLine)); len(findings) != 0 {
		t.Fatalf("expected 0 findings for allowlisted file, got %d", len(findings))
	}

	// Oversized file must be skipped.
	big := strings.Repeat("a", 200) + "\n" + awsLine
	if findings := sc.ScanBytes("big.txt", []byte(big)); len(findings) != 0 {
		t.Fatalf("expected 0 findings for oversized file, got %d", len(findings))
	}

	// Inline ignore directive must suppress finding.
	ignored := "key=" + "AKIA" + "IOSFODNN7EXAMPLE # syubil:ignore-secret\n"
	if findings := sc.ScanBytes("ok.env", []byte(ignored)); len(findings) != 0 {
		t.Fatalf("expected 0 findings for ignored line, got %d", len(findings))
	}
}

func TestCustomRuleAndTOML(t *testing.T) {
	t.Parallel()
	tomlSrc := `
[secrets]
max_file_size_bytes = 524288
allowlist_paths = ["fixtures/**", "vendor/**"]
disabled_rules = ["bearer-token"]

[[secrets.rule]]
id = "acme-api-key"
description = "Custom ACME service token"
pattern = 'ACME_[0-9A-F]{16}'
severity = "warning"
`
	cfg, err := ParseTOML([]byte(tomlSrc))
	if err != nil {
		t.Fatalf("ParseTOML error: %v", err)
	}
	if cfg.MaxFileSizeBytes != 524288 {
		t.Fatalf("MaxFileSizeBytes = %d, want 524288", cfg.MaxFileSizeBytes)
	}
	if len(cfg.CustomRules) != 1 || cfg.CustomRules[0].ID != "acme-api-key" {
		t.Fatalf("unexpected CustomRules: %+v", cfg.CustomRules)
	}

	dir := t.TempDir()
	sample := "TOKEN=" + "ACME_" + "0123456789ABCDEF\n"
	if err := os.WriteFile(filepath.Join(dir, "app.env"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixtures", "ignored.env"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := Options{Config: cfg}
	findings, err := AnalyzeDir(dir, opts)
	if err != nil {
		t.Fatalf("AnalyzeDir error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "acme-api-key" || findings[0].Severity != report.SeverityWarning || findings[0].Status != report.StatusWarning {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}
