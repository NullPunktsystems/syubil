// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

package gitguard

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigValidate(t *testing.T) {
	cfg := DefaultConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() unexpected error: %v", err)
	}

	badBranch := DefaultConfig()
	badBranch.AllowedBranchPattern = "[unclosed"
	if err := badBranch.Validate(); err == nil {
		t.Fatal("expected error for invalid AllowedBranchPattern")
	}

	badPath := DefaultConfig()
	badPath.ProtectedPathPatterns = []string{"(invalid"}
	if err := badPath.Validate(); err == nil {
		t.Fatal("expected error for invalid ProtectedPathPatterns")
	}

	badNeg := DefaultConfig()
	badNeg.MinReasonLength = -1
	if err := badNeg.Validate(); err == nil {
		t.Fatal("expected error for negative MinReasonLength")
	}
}

func TestParsePushRefsAndCheckPushRefs(t *testing.T) {
	input := strings.Join([]string{
		"refs/heads/feat/my-change 1111111111111111111111111111111111111111 refs/heads/feat/my-change 0000000000000000000000000000000000000000",
		"refs/tags/v0.7.0 2222222222222222222222222222222222222222 refs/tags/v0.7.0 0000000000000000000000000000000000000000",
	}, "\n")

	refs, err := ParsePushRefs(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParsePushRefs failed: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d", len(refs))
	}

	cfg := DefaultConfig()
	cfg.AllowedBranchPattern = `^(feat|fix|chore)/[a-z0-9._-]+$`

	res, err := CheckPushRefs(refs, cfg)
	if err != nil {
		t.Fatalf("CheckPushRefs failed: %v", err)
	}
	if !res.Allowed || res.Err() != nil {
		t.Fatalf("expected push to be allowed, got: %v", res.Err())
	}

	// Direct push to protected branch main must be blocked.
	directMain := []PushRef{{
		LocalRef:  "refs/heads/main",
		LocalSHA:  "1111111111111111111111111111111111111111",
		RemoteRef: "refs/heads/main",
		RemoteSHA: "2222222222222222222222222222222222222222",
	}}
	res, err = CheckPushRefs(directMain, cfg)
	if err != nil {
		t.Fatalf("CheckPushRefs(main) error: %v", err)
	}
	if res.Allowed || len(res.Violations) != 1 || res.Violations[0].Code != ViolationProtectedBranch {
		t.Fatalf("expected PROTECTED_BRANCH violation, got %+v", res)
	}

	// Deleting protected branch master must also be blocked.
	delMaster := []PushRef{{
		LocalRef:  "(delete)",
		LocalSHA:  zeroSHA40,
		RemoteRef: "refs/heads/master",
		RemoteSHA: "2222222222222222222222222222222222222222",
	}}
	res, err = CheckPushRefs(delMaster, cfg)
	if err != nil {
		t.Fatalf("CheckPushRefs(delete master) error: %v", err)
	}
	if res.Allowed || len(res.Violations) != 1 || res.Violations[0].Code != ViolationProtectedBranch {
		t.Fatalf("expected PROTECTED_BRANCH violation for delete, got %+v", res)
	}

	// Non-matching branch name must be blocked by AllowedBranchPattern.
	badBranch := []PushRef{{
		LocalRef:  "refs/heads/random-branch",
		LocalSHA:  "1111111111111111111111111111111111111111",
		RemoteRef: "refs/heads/random-branch",
		RemoteSHA: zeroSHA40,
	}}
	res, err = CheckPushRefs(badBranch, cfg)
	if err != nil {
		t.Fatalf("CheckPushRefs(badBranch) error: %v", err)
	}
	if res.Allowed || len(res.Violations) != 1 || res.Violations[0].Code != ViolationInvalidBranchName {
		t.Fatalf("expected INVALID_BRANCH_NAME violation, got %+v", res)
	}

	// CheckBranchName helper.
	brRes, err := CheckBranchName("refs/heads/feat/ok-1", cfg)
	if err != nil || !brRes.Allowed {
		t.Fatalf("expected CheckBranchName to allow feat/ok-1, got %+v, err=%v", brRes, err)
	}
	brRes, err = CheckBranchName("main", cfg)
	if err != nil || brRes.Allowed {
		t.Fatalf("expected CheckBranchName to block main, got %+v, err=%v", brRes, err)
	}
}

func TestCheckProtectedPaths(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ProtectedPathPatterns = []string{
		`^\.github/workflows/.*\.ya?ml$`,
		`^security/.*`,
	}

	// Unrelated path is allowed without auth.
	res, err := CheckProtectedPaths([]string{"pkg/foo/bar.go"}, cfg, AuthOverride{})
	if err != nil || !res.Allowed {
		t.Fatalf("expected unrelated path allowed, got %+v, err=%v", res, err)
	}

	// Protected path without auth is blocked.
	res, err = CheckProtectedPaths([]string{"./.github/workflows/ci.yml"}, cfg, AuthOverride{})
	if err != nil {
		t.Fatalf("CheckProtectedPaths error: %v", err)
	}
	if res.Allowed || len(res.Violations) != 1 || res.Violations[0].Code != ViolationProtectedPath {
		t.Fatalf("expected PROTECTED_PATH violation, got %+v", res)
	}

	// Protected path with placeholder or short reason is blocked.
	for _, badReason := range []string{"", "short", "TODO", "placeholder", "aaaaaaaaaaaa", "............"} {
		res, err = CheckProtectedPaths([]string{"security/policy.toml"}, cfg, AuthOverride{
			Authorized: true,
			Reason:     badReason,
		})
		if err != nil {
			t.Fatalf("CheckProtectedPaths(%q) error: %v", badReason, err)
		}
		if res.Allowed || len(res.Violations) != 1 || res.Violations[0].Code != ViolationInvalidReason {
			t.Fatalf("expected INVALID_OVERRIDE_REASON for %q, got %+v", badReason, res)
		}
	}

	// Protected path with explicit auth and substantive reason is allowed.
	res, err = CheckProtectedPaths([]string{"security/policy.toml"}, cfg, AuthOverride{
		Authorized: true,
		Reason:     "Rotate CI signing workflow after security review #412",
	})
	if err != nil {
		t.Fatalf("CheckProtectedPaths valid override error: %v", err)
	}
	if !res.Allowed || res.Err() != nil {
		t.Fatalf("expected valid override allowed, got %v", res.Err())
	}
}

func TestStampLifecycleFailClosed(t *testing.T) {
	commonDir := t.TempDir()
	head := "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
	tree := "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5"
	up := "0123456789abcdef0123456789abcdef01234567"

	expected := Stamp{
		HeadSHA:     head,
		TreeSHA:     tree,
		UpstreamSHA: up,
	}

	// Fail-closed: missing stamp must fail.
	if _, err := CheckStamp(commonDir, expected, 0); err == nil {
		t.Fatal("expected error when stamp is missing")
	}

	// Path traversal in headSHA must fail.
	if _, err := StampPath(commonDir, "../escape"); err == nil {
		t.Fatal("expected error for path traversal headSHA")
	}

	// Write PASS stamp and verify exact match succeeds.
	stampPath, err := WriteStamp(commonDir, Stamp{
		HeadSHA:     head,
		TreeSHA:     tree,
		UpstreamSHA: up,
		Status:      StampStatusPass,
		Mode:        "verify",
		Steps:       []string{"check", "test"},
	})
	if err != nil {
		t.Fatalf("WriteStamp failed: %v", err)
	}
	if !strings.HasSuffix(stampPath, filepath.Join(StampsSubdir, head+".json")) {
		t.Fatalf("unexpected stamp path: %s", stampPath)
	}

	got, err := CheckStamp(commonDir, expected, time.Hour)
	if err != nil {
		t.Fatalf("CheckStamp failed for valid stamp: %v", err)
	}
	if got.Status != StampStatusPass || got.Mode != "verify" {
		t.Fatalf("unexpected stamp content: %+v", got)
	}

	// Mismatched tree_sha must fail.
	badTree := expected
	badTree.TreeSHA = "0000000000000000000000000000000000000001"
	if _, err := CheckStamp(commonDir, badTree, 0); err == nil {
		t.Fatal("expected error on tree_sha mismatch")
	}

	// Mismatched upstream_sha must fail.
	badUp := expected
	badUp.UpstreamSHA = "0000000000000000000000000000000000000002"
	if _, err := CheckStamp(commonDir, badUp, 0); err == nil {
		t.Fatal("expected error on upstream_sha mismatch")
	}

	// FAIL status stamp must fail CheckStamp.
	if _, err := WriteStamp(commonDir, Stamp{
		HeadSHA:     head,
		TreeSHA:     tree,
		UpstreamSHA: up,
		Status:      StampStatusFail,
	}); err != nil {
		t.Fatalf("WriteStamp(FAIL) failed: %v", err)
	}
	if _, err := CheckStamp(commonDir, expected, 0); err == nil {
		t.Fatal("expected error when stamp status is FAIL")
	}

	// Expired stamp must fail when maxAge > 0.
	if _, err := WriteStamp(commonDir, Stamp{
		HeadSHA:     head,
		TreeSHA:     tree,
		UpstreamSHA: up,
		Status:      StampStatusPass,
		Timestamp:   time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("WriteStamp(expired) failed: %v", err)
	}
	if _, err := CheckStamp(commonDir, expected, time.Hour); err == nil {
		t.Fatal("expected error for expired stamp")
	}

	// ClearStamp removes specific stamp.
	if err := ClearStamp(commonDir, head); err != nil {
		t.Fatalf("ClearStamp(head) failed: %v", err)
	}
	if _, err := CheckStamp(commonDir, expected, 0); err == nil {
		t.Fatal("expected error after ClearStamp")
	}

	// ClearStamp with empty head removes all stamps.
	if _, err := WriteStamp(commonDir, Stamp{
		HeadSHA: head,
		TreeSHA: tree,
		Status:  StampStatusPass,
	}); err != nil {
		t.Fatalf("WriteStamp failed: %v", err)
	}
	if err := ClearStamp(commonDir, ""); err != nil {
		t.Fatalf("ClearStamp(all) failed: %v", err)
	}
	if _, err := os.Stat(stampPath); !os.IsNotExist(err) {
		t.Fatalf("expected stamp file removed, stat err=%v", err)
	}
}

func TestRepoStampIntegration(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	repoDir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Syubil Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Syubil Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	mustGit("init")
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "hello.txt")
	mustGit("commit", "-m", "initial commit")

	if _, err := CheckRepoStamp(repoDir, 0); err == nil {
		t.Fatal("expected missing stamp error before WriteRepoStamp")
	}

	if _, err := WriteRepoStamp(repoDir, StampStatusPass, "verify", []string{"vet", "test"}); err != nil {
		t.Fatalf("WriteRepoStamp failed: %v", err)
	}
	got, err := CheckRepoStamp(repoDir, time.Hour)
	if err != nil {
		t.Fatalf("CheckRepoStamp failed: %v", err)
	}
	if got.Status != StampStatusPass {
		t.Fatalf("expected PASS status, got %q", got.Status)
	}

	// New commit invalidates previous stamp.
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", "hello.txt")
	mustGit("commit", "-m", "second commit")

	if _, err := CheckRepoStamp(repoDir, time.Hour); err == nil {
		t.Fatal("expected CheckRepoStamp to fail after new commit")
	}
}

func TestRedactAndArchiveWriter(t *testing.T) {
	sample := strings.Join([]string{
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc123.sig==",
		"Contact: alice.smith@example.org",
		"Linux path: /home/alice/work/repo/main.go",
		"macOS path: /Users/bob.jones/Projects/app/main.go",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAnFakeKeyMaterialLine1",
		"MIIEowIBAAKCAQEAnFakeKeyMaterialLine2",
		"-----END RSA PRIVATE KEY-----",
		"Custom secret: TOK_9876543210",
	}, "\n")

	out, err := Redact(sample, []string{`TOK_[0-9]+`})
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}

	for _, leaked := range []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"alice.smith@example.org",
		"/home/alice/",
		"/Users/bob.jones/",
		"FakeKeyMaterialLine1",
		"TOK_9876543210",
	} {
		if strings.Contains(out, leaked) {
			t.Errorf("redacted output still contains %q:\n%s", leaked, out)
		}
	}

	for _, marker := range []string{
		"Bearer [REDACTED:BEARER_TOKEN]",
		"[REDACTED:EMAIL]",
		"/home/[REDACTED]/work/repo/main.go",
		"/Users/[REDACTED]/Projects/app/main.go",
		"[REDACTED:PEM_KEY]",
		"[REDACTED:CUSTOM]",
	} {
		if !strings.Contains(out, marker) {
			t.Errorf("redacted output missing marker %q:\n%s", marker, out)
		}
	}

	// Invalid custom pattern returns error.
	if _, err := Redact("hello", []string{"[unclosed"}); err == nil {
		t.Fatal("expected error for invalid custom redact regex")
	}

	// Archive writer writes redacted log and blocks traversal filenames.
	archDir := t.TempDir()
	archiver := LogArchiver{
		ArchiveDir:     archDir,
		CustomPatterns: []string{`TOK_[0-9]+`},
	}
	if _, err := archiver.Write("../escape.log", sample); err == nil {
		t.Fatal("expected error for path traversal filename")
	}
	dest, err := archiver.Write("verify-run.log", sample)
	if err != nil {
		t.Fatalf("LogArchiver.Write failed: %v", err)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read archived log failed: %v", err)
	}
	if strings.Contains(string(raw), "alice.smith@example.org") || strings.Contains(string(raw), "TOK_9876543210") {
		t.Fatalf("archived log was not redacted:\n%s", string(raw))
	}
}
