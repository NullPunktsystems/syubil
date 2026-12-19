// Copyright 2026 Nullpunkt Systems.
// Licensed under the Apache License, Version 2.0.

package gitguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// StampStatusPass indicates a passing verification stamp.
	StampStatusPass = "PASS"
	// StampStatusFail indicates a failing verification stamp.
	StampStatusFail = "FAIL"
	// StampsSubdir is the directory under <git-common-dir> storing stamps.
	StampsSubdir = "syubil-stamps"
)

// Stamp records the fail-closed verification state for a specific commit and tree.
type Stamp struct {
	HeadSHA     string   `json:"head_sha"`
	TreeSHA     string   `json:"tree_sha"`
	UpstreamSHA string   `json:"upstream_sha"`
	Status      string   `json:"status"`
	Mode        string   `json:"mode,omitempty"`
	Timestamp   string   `json:"timestamp"`
	Steps       []string `json:"steps,omitempty"`
}

// RepoState captures the current Git repository identity needed for stamp checks.
type RepoState struct {
	CommonDir   string `json:"common_dir"`
	HeadSHA     string `json:"head_sha"`
	TreeSHA     string `json:"tree_sha"`
	UpstreamSHA string `json:"upstream_sha"`
	Dirty       bool   `json:"dirty"`
}

// StampPath returns the canonical stamp path <git-common-dir>/syubil-stamps/<HEAD>.json.
// It rejects non-hex or path-traversal values in headSHA.
func StampPath(gitCommonDir, headSHA string) (string, error) {
	if strings.TrimSpace(gitCommonDir) == "" {
		return "", fmt.Errorf("gitguard: git common dir is empty")
	}
	sha, err := normalizeHexSHA(headSHA)
	if err != nil {
		return "", fmt.Errorf("gitguard: invalid head_sha: %w", err)
	}
	base := filepath.Clean(gitCommonDir)
	return filepath.Join(base, StampsSubdir, sha+".json"), nil
}

// WriteStamp atomically writes a verification stamp to <git-common-dir>/syubil-stamps/<HEAD>.json.
func WriteStamp(gitCommonDir string, stamp Stamp) (string, error) {
	headSHA, err := normalizeHexSHA(stamp.HeadSHA)
	if err != nil {
		return "", fmt.Errorf("gitguard: write stamp: invalid head_sha: %w", err)
	}
	treeSHA, err := normalizeHexSHA(stamp.TreeSHA)
	if err != nil {
		return "", fmt.Errorf("gitguard: write stamp: invalid tree_sha: %w", err)
	}
	upstreamSHA := strings.TrimSpace(stamp.UpstreamSHA)
	if upstreamSHA != "" {
		upstreamSHA, err = normalizeHexSHA(upstreamSHA)
		if err != nil {
			return "", fmt.Errorf("gitguard: write stamp: invalid upstream_sha: %w", err)
		}
	}
	status := strings.ToUpper(strings.TrimSpace(stamp.Status))
	if status != StampStatusPass && status != StampStatusFail {
		return "", fmt.Errorf("gitguard: write stamp: status must be %q or %q, got %q", StampStatusPass, StampStatusFail, stamp.Status)
	}

	stamp.HeadSHA = headSHA
	stamp.TreeSHA = treeSHA
	stamp.UpstreamSHA = upstreamSHA
	stamp.Status = status
	if strings.TrimSpace(stamp.Timestamp) == "" {
		stamp.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	targetPath, err := StampPath(gitCommonDir, headSHA)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("gitguard: create stamp dir %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(stamp, "", "  ")
	if err != nil {
		return "", fmt.Errorf("gitguard: marshal stamp: %w", err)
	}
	data = append(data, '\n')

	tmpFile, err := os.CreateTemp(dir, ".stamp-*.tmp")
	if err != nil {
		return "", fmt.Errorf("gitguard: create temp stamp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("gitguard: chmod temp stamp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("gitguard: write temp stamp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return "", fmt.Errorf("gitguard: sync temp stamp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("gitguard: close temp stamp file: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return "", fmt.Errorf("gitguard: rename stamp file: %w", err)
	}
	cleanupTmp = false
	return targetPath, nil
}

// CheckStamp performs fail-closed validation of <git-common-dir>/syubil-stamps/<HEAD>.json.
// It verifies head_sha, tree_sha, upstream_sha, status == "PASS", and optional maxAge.
func CheckStamp(gitCommonDir string, expected Stamp, maxAge time.Duration) (*Stamp, error) {
	expHead, err := normalizeHexSHA(expected.HeadSHA)
	if err != nil {
		return nil, fmt.Errorf("gitguard: check stamp: invalid expected head_sha: %w", err)
	}
	expTree, err := normalizeHexSHA(expected.TreeSHA)
	if err != nil {
		return nil, fmt.Errorf("gitguard: check stamp: invalid expected tree_sha: %w", err)
	}
	expUpstream := strings.TrimSpace(expected.UpstreamSHA)
	if expUpstream != "" {
		expUpstream, err = normalizeHexSHA(expUpstream)
		if err != nil {
			return nil, fmt.Errorf("gitguard: check stamp: invalid expected upstream_sha: %w", err)
		}
	}

	path, err := StampPath(gitCommonDir, expHead)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("gitguard: missing verification stamp for %s: %w", expHead, err)
		}
		return nil, fmt.Errorf("gitguard: read verification stamp %s: %w", path, err)
	}

	var got Stamp
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, fmt.Errorf("gitguard: corrupt verification stamp %s: %w", path, err)
	}

	if got.Status != StampStatusPass {
		return nil, fmt.Errorf("gitguard: stamp status is %q (expected %q)", got.Status, StampStatusPass)
	}
	if strings.ToLower(strings.TrimSpace(got.HeadSHA)) != expHead {
		return nil, fmt.Errorf("gitguard: stamp head_sha mismatch: got %q, want %q", got.HeadSHA, expHead)
	}
	if strings.ToLower(strings.TrimSpace(got.TreeSHA)) != expTree {
		return nil, fmt.Errorf("gitguard: stamp tree_sha mismatch: got %q, want %q", got.TreeSHA, expTree)
	}
	if strings.ToLower(strings.TrimSpace(got.UpstreamSHA)) != expUpstream {
		return nil, fmt.Errorf("gitguard: stamp upstream_sha mismatch: got %q, want %q", got.UpstreamSHA, expUpstream)
	}

	if maxAge > 0 {
		if strings.TrimSpace(got.Timestamp) == "" {
			return nil, fmt.Errorf("gitguard: stamp missing timestamp for max_age check")
		}
		ts, err := time.Parse(time.RFC3339, got.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("gitguard: stamp invalid timestamp %q: %w", got.Timestamp, err)
		}
		if age := time.Since(ts); age > maxAge {
			return nil, fmt.Errorf("gitguard: stamp expired (age %s > max %s)", age.Round(time.Second), maxAge)
		}
	}

	return &got, nil
}

// ClearStamp removes the stamp for headSHA, or all *.json stamps when headSHA is empty.
func ClearStamp(gitCommonDir, headSHA string) error {
	if strings.TrimSpace(gitCommonDir) == "" {
		return fmt.Errorf("gitguard: git common dir is empty")
	}
	if strings.TrimSpace(headSHA) != "" {
		path, err := StampPath(gitCommonDir, headSHA)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("gitguard: remove stamp %s: %w", path, err)
		}
		return nil
	}

	dir := filepath.Join(filepath.Clean(gitCommonDir), StampsSubdir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("gitguard: read stamp dir %s: %w", dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		if err := removeStampFile(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func removeStampFile(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("gitguard: remove stamp %s: %w", p, err)
	}
	return nil
}

// GitCommonDir resolves the absolute <git-common-dir> for repoDir (worktree-aware).
func GitCommonDir(repoDir string) (string, error) {
	out, err := runGit(repoDir, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", fmt.Errorf("gitguard: resolve git common dir: %w", err)
	}
	if filepath.IsAbs(out) {
		return filepath.Clean(out), nil
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("gitguard: resolve repo dir %s: %w", repoDir, err)
	}
	return filepath.Clean(filepath.Join(absRepo, out)), nil
}

// ReadRepoState collects git common dir, HEAD SHA, HEAD tree SHA, upstream SHA,
// and working-tree dirtiness for repoDir.
func ReadRepoState(repoDir string) (RepoState, error) {
	commonDir, err := GitCommonDir(repoDir)
	if err != nil {
		return RepoState{}, err
	}
	headSHA, err := runGit(repoDir, "rev-parse", "HEAD")
	if err != nil {
		return RepoState{}, fmt.Errorf("gitguard: resolve HEAD: %w", err)
	}
	treeSHA, err := runGit(repoDir, "rev-parse", "HEAD^{tree}")
	if err != nil {
		return RepoState{}, fmt.Errorf("gitguard: resolve HEAD tree: %w", err)
	}
	upstreamSHA, _ := runGit(repoDir, "rev-parse", "@{u}")
	porcelain, err := runGit(repoDir, "status", "--porcelain")
	if err != nil {
		return RepoState{}, fmt.Errorf("gitguard: check git status: %w", err)
	}
	return RepoState{
		CommonDir:   commonDir,
		HeadSHA:     headSHA,
		TreeSHA:     treeSHA,
		UpstreamSHA: upstreamSHA,
		Dirty:       porcelain != "",
	}, nil
}

// WriteRepoStamp inspects repoDir and writes a verification stamp for its current HEAD.
func WriteRepoStamp(repoDir, status, mode string, steps []string) (string, error) {
	st, err := ReadRepoState(repoDir)
	if err != nil {
		return "", err
	}
	return WriteStamp(st.CommonDir, Stamp{
		HeadSHA:     st.HeadSHA,
		TreeSHA:     st.TreeSHA,
		UpstreamSHA: st.UpstreamSHA,
		Status:      status,
		Mode:        mode,
		Steps:       steps,
	})
}

// CheckRepoStamp inspects repoDir and verifies its current HEAD stamp fail-closed.
func CheckRepoStamp(repoDir string, maxAge time.Duration) (*Stamp, error) {
	st, err := ReadRepoState(repoDir)
	if err != nil {
		return nil, err
	}
	return CheckStamp(st.CommonDir, Stamp{
		HeadSHA:     st.HeadSHA,
		TreeSHA:     st.TreeSHA,
		UpstreamSHA: st.UpstreamSHA,
	}, maxAge)
}

func runGit(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

func normalizeHexSHA(sha string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(sha))
	if len(s) < 7 || len(s) > 64 {
		return "", fmt.Errorf("expected 7..64 hex characters, got %d", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", errNonHexChar(c)
		}
	}
	return s, nil
}

func errNonHexChar(c byte) error {
	return fmt.Errorf("non-hex character %q in SHA", c)
}
