// Package cache implements a thread-safe, ultra-fast incremental disk cache
// for Syubil verification results backed by a single compact binary index
// (.syubil-cache/index.bin) with a parallel (mtime_nsec, size) stat fast-path
// and sound SHA-256 fallback.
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
	Hits     int64 `json:"hits"`
	Misses   int64 `json:"misses"`
	Writes   int64 `json:"writes"`
	StatHits int64 `json:"stat_hits,omitempty"`
	HashHits int64 `json:"hash_hits,omitempty"`
}

// Store is a thread-safe incremental proof cache backed by a single binary
// index file (index.bin). When dir is empty, the store operates as a no-op
// disabled cache.
type Store struct {
	dir      string
	mu       sync.RWMutex
	flushMu  sync.Mutex
	pkgs     map[string]*PackageResult
	kv       map[string]kvEntry
	dirty    bool
	hits     atomic.Int64
	misses   atomic.Int64
	writes   atomic.Int64
	statHits atomic.Int64
	hashHits atomic.Int64
}

// Open initializes a cache store rooted at dir and loads index.bin if present.
// Corrupt or truncated index files are ignored gracefully so verification
// never fails due to cache corruption. Passing "" returns a disabled no-op
// store.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return &Store{}, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create cache dir %s: %w", dir, err)
	}
	st := &Store{
		dir:  dir,
		pkgs: make(map[string]*PackageResult),
		kv:   make(map[string]kvEntry),
	}
	if data, err := os.ReadFile(st.IndexPath()); err == nil && len(data) > 0 {
		if pkgs, kv, decErr := decodeIndex(data); decErr == nil {
			st.pkgs = pkgs
			st.kv = kv
		}
	}
	return st, nil
}

// IndexPath returns the path to the single binary index file.
func (s *Store) IndexPath() string {
	if s == nil || s.dir == "" {
		return ""
	}
	return filepath.Join(s.dir, indexFileName)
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

// GetBytes returns raw bytes stored under key in the binary index.
func (s *Store) GetBytes(key string) ([]byte, bool) {
	if !s.Enabled() || key == "" {
		return nil, false
	}
	s.mu.RLock()
	e, ok := s.kv[key]
	s.mu.RUnlock()
	if !ok {
		s.misses.Add(1)
		return nil, false
	}
	out := make([]byte, len(e.value))
	copy(out, e.value)
	s.hits.Add(1)
	return out, true
}

// PutBytes stores raw bytes under key in memory. Call Flush() to persist.
func (s *Store) PutBytes(key string, raw []byte) {
	if !s.Enabled() || key == "" {
		return
	}
	cp := make([]byte, len(raw))
	copy(cp, raw)
	s.mu.Lock()
	s.kv[key] = kvEntry{
		updatedUnixNano: time.Now().UnixNano(),
		value:           cp,
	}
	s.dirty = true
	s.mu.Unlock()
	s.writes.Add(1)
}

// Get loads a cached entry into dst. It returns true on a valid cache hit and
// false on miss or corrupt data.
func (s *Store) Get(key string, dst any) bool {
	if !s.Enabled() || key == "" {
		return false
	}
	s.mu.RLock()
	e, ok := s.kv[key]
	var raw []byte
	if ok {
		raw = e.value
	}
	s.mu.RUnlock()
	if !ok {
		s.misses.Add(1)
		return false
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		s.misses.Add(1)
		return false
	}
	s.hits.Add(1)
	return true
}

// Put serializes val and persists it atomically in the binary index.
func (s *Store) Put(key string, val any) error {
	if !s.Enabled() || key == "" {
		return nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("marshal cache entry %s: %w", key, err)
	}
	s.PutBytes(key, raw)
	return s.Flush()
}

// Flush atomically writes the single compact binary index (index.bin) to disk
// if any entries were added or updated.
func (s *Store) Flush() error {
	if !s.Enabled() {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	encoded, dirty := s.snapshotForFlush()
	if !dirty {
		return nil
	}

	if err := writeFileAtomic(s.dir, indexFileName, encoded); err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Store) snapshotForFlush() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil, false
	}
	encoded := encodeIndex(s.pkgs, s.kv)
	s.dirty = false
	return encoded, true
}

// Close flushes any pending updates to index.bin.
func (s *Store) Close() error {
	return s.Flush()
}

// Stats returns current cache hit, miss, and write counters.
func (s *Store) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return Stats{
		Hits:     s.hits.Load(),
		Misses:   s.misses.Load(),
		Writes:   s.writes.Load(),
		StatHits: s.statHits.Load(),
		HashHits: s.hashHits.Load(),
	}
}

// Clear removes all cached entries from memory and disk.
func (s *Store) Clear() error {
	if !s.Enabled() {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	s.pkgs = make(map[string]*PackageResult)
	s.kv = make(map[string]kvEntry)
	s.dirty = false
	s.mu.Unlock()
	if err := os.RemoveAll(s.dir); err != nil {
		return err
	}
	return os.MkdirAll(s.dir, 0o755)
}

// Prune removes cached entries older than maxAge from the binary index (and
// any legacy shard files on disk) and returns how many entries were deleted.
func (s *Store) Prune(maxAge time.Duration) (int, error) {
	if !s.Enabled() {
		return 0, nil
	}
	cutoffNano := time.Now().Add(-maxAge).UnixNano()
	removed := 0

	s.mu.Lock()
	for k, pkg := range s.pkgs {
		if pkg.UpdatedUnixNano > 0 && pkg.UpdatedUnixNano < cutoffNano {
			delete(s.pkgs, k)
			removed++
			s.dirty = true
		}
	}
	for k, e := range s.kv {
		if e.updatedUnixNano > 0 && e.updatedUnixNano < cutoffNano {
			delete(s.kv, k)
			removed++
			s.dirty = true
		}
	}
	s.mu.Unlock()

	if removed > 0 {
		if err := s.Flush(); err != nil {
			return removed, err
		}
	}

	// Clean up any legacy pre-v0.8 shard files if present.
	cutoff := time.Now().Add(-maxAge)
	indexPath := s.IndexPath()
	err := filepath.WalkDir(s.dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || path == indexPath {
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
