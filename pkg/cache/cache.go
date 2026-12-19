// Package cache implements a thread-safe, content-addressed incremental disk
// cache for Syubil verification results using SHA-256 keys and atomic
// temp-file + rename writes.
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// CacheVersion is mixed into every cache key so schema upgrades invalidate
// older entries automatically.
const CacheVersion = "syubil-cache-v1"

// Stats reports cache hit, miss, and write counters.
type Stats struct {
	Hits   int64 `json:"hits"`
	Misses int64 `json:"misses"`
	Writes int64 `json:"writes"`
}

// Store is a thread-safe content-addressed incremental proof cache.
// When dir is empty, the store operates as a no-op disabled cache.
type Store struct {
	dir    string
	mu     sync.RWMutex
	mem    map[string][]byte
	hits   atomic.Int64
	misses atomic.Int64
	writes atomic.Int64
}

// Open initializes a cache store rooted at dir. Passing "" returns a disabled
// no-op store.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return &Store{}, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir %s: %w", dir, err)
	}
	return &Store{
		dir: dir,
		mem: make(map[string][]byte),
	}, nil
}

// Enabled reports whether caching is active.
func (s *Store) Enabled() bool {
	return s != nil && s.dir != ""
}

// KeyForFile computes a deterministic SHA-256 cache key from raw file bytes,
// imported contract summary digest, and effective config hash.
func KeyForFile(fileBytes []byte, summariesHash, configHash string) string {
	h := sha256.New()
	h.Write([]byte(CacheVersion))
	h.Write([]byte{0})
	h.Write([]byte(configHash))
	h.Write([]byte{0})
	h.Write([]byte(summariesHash))
	h.Write([]byte{0})
	h.Write(fileBytes)
	return hex.EncodeToString(h.Sum(nil))
}

// KeyForPackage computes a deterministic SHA-256 cache key across all files
// in a package plus the effective config hash.
func KeyForPackage(fileContents map[string][]byte, configHash string) string {
	names := make([]string, 0, len(fileContents))
	for name := range fileContents {
		names = append(names, name)
	}
	sort.Strings(names)

	h := sha256.New()
	h.Write([]byte(CacheVersion))
	h.Write([]byte{0})
	h.Write([]byte(configHash))
	for _, name := range names {
		h.Write([]byte{0})
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(fileContents[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HashStrings computes a deterministic SHA-256 hex digest of a sorted set of
// strings (for example, serialized imported contract summaries).
func HashStrings(items []string) string {
	if len(items) == 0 {
		return ""
	}
	cp := append([]string(nil), items...)
	sort.Strings(cp)
	h := sha256.New()
	for _, s := range cp {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Store) entryPath(key string) string {
	prefix := "00"
	if len(key) >= 2 {
		prefix = key[:2]
	}
	return filepath.Join(s.dir, prefix, key+".json")
}

// Get loads a cached entry into dst. It returns true on a valid cache hit and
// false on miss or corrupt data.
func (s *Store) Get(key string, dst any) bool {
	if !s.Enabled() || key == "" {
		return false
	}

	s.mu.RLock()
	raw, ok := s.mem[key]
	s.mu.RUnlock()

	if !ok {
		data, err := os.ReadFile(s.entryPath(key))
		if err != nil {
			s.misses.Add(1)
			return false
		}
		raw = data
		s.mu.Lock()
		s.mem[key] = raw
		s.mu.Unlock()
	}

	if err := json.Unmarshal(raw, dst); err != nil {
		s.misses.Add(1)
		return false
	}
	s.hits.Add(1)
	return true
}

// Put serializes val as JSON and writes it atomically to disk (temp file +
// rename) so concurrent readers never observe partial files.
func (s *Store) Put(key string, val any) error {
	if !s.Enabled() || key == "" {
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("marshal cache entry %s: %w", key, err)
	}

	path := s.entryPath(key)
	shardDir := filepath.Dir(path)
	if err := os.MkdirAll(shardDir, 0o755); err != nil {
		return fmt.Errorf("mkdir cache shard %s: %w", shardDir, err)
	}

	tmp, err := os.CreateTemp(shardDir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create cache temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write cache temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close cache temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename cache entry: %w", err)
	}

	s.mu.Lock()
	s.mem[key] = raw
	s.mu.Unlock()
	s.writes.Add(1)
	return nil
}

// Stats returns current cache hit, miss, and write counters.
func (s *Store) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return Stats{
		Hits:   s.hits.Load(),
		Misses: s.misses.Load(),
		Writes: s.writes.Load(),
	}
}

// Clear removes all cached entries from memory and disk.
func (s *Store) Clear() error {
	if !s.Enabled() {
		return nil
	}
	s.mu.Lock()
	s.mem = make(map[string][]byte)
	s.mu.Unlock()
	if err := os.RemoveAll(s.dir); err != nil {
		return err
	}
	return os.MkdirAll(s.dir, 0o755)
}

// Prune removes cached entries on disk older than maxAge and returns how many
// files were deleted.
func (s *Store) Prune(maxAge time.Duration) (int, error) {
	if !s.Enabled() {
		return 0, nil
	}
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	err := filepath.WalkDir(s.dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.ModTime().Before(cutoff) {
			if os.Remove(path) == nil {
				removed++
			}
		}
		return nil
	})
	return removed, err
}
