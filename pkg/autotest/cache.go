// SPDX-License-Identifier: Apache-2.0

package autotest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const autotestCacheVersion = "syubil-autotest-v2"

type cacheEntry struct {
	Version    string `json:"version"`
	PkgName    string `json:"pkg_name"`
	TotalCases int    `json:"total_cases"`
	Passed     bool   `json:"passed"`
}

func computePackageHash(pkgDir string, race bool, maxCases int) (string, error) {
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	h := sha256.New()
	fmt.Fprintf(h, "%s|race=%v|max=%d|", autotestCacheVersion, race, maxCases)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(pkgDir, name))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "\x00%s\x00%d\x00", name, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))[:32], nil
}

func loadCacheEntry(cacheDir, hash string) (cacheEntry, bool) {
	if cacheDir == "" || hash == "" {
		return cacheEntry{}, false
	}
	safeHash := filepath.Base(hash)
	data, err := os.ReadFile(filepath.Join(cacheDir, safeHash+".json"))
	if err != nil {
		return cacheEntry{}, false
	}
	var ce cacheEntry
	if err := json.Unmarshal(data, &ce); err != nil {
		return cacheEntry{}, false
	}
	if ce.Version != autotestCacheVersion || !ce.Passed {
		return cacheEntry{}, false
	}
	return ce, true
}

func saveCacheEntry(cacheDir, hash string, ce cacheEntry) {
	if cacheDir == "" || hash == "" || !ce.Passed {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return
	}
	ce.Version = autotestCacheVersion
	data, err := json.Marshal(ce)
	if err != nil {
		return
	}
	safeHash := filepath.Base(hash)
	tmp := filepath.Join(cacheDir, safeHash+".tmp")
	dst := filepath.Join(cacheDir, safeHash+".json")
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, dst)
	}
}
