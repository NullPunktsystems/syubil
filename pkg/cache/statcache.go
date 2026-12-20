package cache

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// FileStamp stores fast stat metadata alongside the cryptographic SHA-256
// digest of a source file for sound incremental validation.
type FileStamp struct {
	RelPath       string
	MtimeUnixNano int64
	SizeBytes     int64
	SHA256        [32]byte
}

// CachedFinding is a compact, reflection-free binary representation of a
// verification finding stored directly in index.bin.
type CachedFinding struct {
	RuleID   string
	Kind     string
	Status   string
	Severity string
	Package  string
	Function string
	File     string
	Line     int32
	Col      int32
	Message  string
	Witness  string
}

// PackageResult holds the cached verification outcome and file stamps for a
// single Go package.
type PackageResult struct {
	PkgKey          string
	ConfigHash      string
	UpdatedUnixNano int64
	Functions       int32
	Findings        []CachedFinding
	Payload         []byte
	Files           []FileStamp
}

// PackageProbe describes a package to validate against the binary index.
type PackageProbe struct {
	PkgKey   string
	Dir      string
	RelFiles []string
}

// LookupHit reports the outcome of a package cache probe.
type LookupHit struct {
	Hit         bool
	FastStatHit bool
	HashHit     bool
	Result      *PackageResult
}

// ComputeFileStamps builds sorted FileStamps for a package's files.
// When rawSources is non-nil and matches len(relFiles), SHA-256 is computed
// directly from rawSources without re-reading files from disk.
func ComputeFileStamps(dir string, relFiles []string, rawSources [][]byte) ([]FileStamp, error) {
	type item struct {
		rel string
		src []byte
	}
	items := make([]item, len(relFiles))
	useRaw := len(rawSources) == len(relFiles)
	for i, rel := range relFiles {
		items[i].rel = filepath.ToSlash(rel)
		if useRaw {
			items[i].src = rawSources[i]
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].rel < items[j].rel
	})

	stamps := make([]FileStamp, len(items))
	for i, it := range items {
		full := it.rel
		if !filepath.IsAbs(full) && dir != "" {
			full = filepath.Join(dir, filepath.FromSlash(it.rel))
		}
		info, err := os.Stat(full)
		if err != nil {
			return nil, err
		}
		data := it.src
		if data == nil {
			data, err = os.ReadFile(full)
			if err != nil {
				return nil, err
			}
		}
		stamps[i] = FileStamp{
			RelPath:       it.rel,
			MtimeUnixNano: info.ModTime().UnixNano(),
			SizeBytes:     info.Size(),
			SHA256:        sha256.Sum256(data),
		}
	}
	return stamps, nil
}

// LookupPackage validates a single package against the binary index using the
// two-tier fast path:
//  1. Stat fast-path: if all files match (RelPath, MtimeUnixNano, SizeBytes)
//     and ConfigHash matches, return immediately without reading file bytes,
//     computing SHA-256, or parsing ASTs.
//  2. Sound SHA-256 fallback: if any file's mtime changed while its size
//     remained identical, read only the changed-mtime file(s) and compare
//     SHA-256. On hash match, refresh the cached mtime and return a hit.
func (s *Store) LookupPackage(pkgKey, dir string, relFiles []string, configHash string) LookupHit {
	if !s.Enabled() || pkgKey == "" {
		return LookupHit{}
	}

	s.mu.RLock()
	entry, ok := s.pkgs[pkgKey]
	if !ok || entry == nil || entry.ConfigHash != configHash || len(entry.Files) != len(relFiles) {
		s.mu.RUnlock()
		s.misses.Add(1)
		return LookupHit{}
	}
	// Copy file stamps slice header and metadata snapshot under RLock so we
	// never hold locks during filesystem syscalls.
	cachedFiles := make([]FileStamp, len(entry.Files))
	copy(cachedFiles, entry.Files)
	s.mu.RUnlock()

	sortedRel := make([]string, len(relFiles))
	for i, rf := range relFiles {
		sortedRel[i] = filepath.ToSlash(rf)
	}
	sort.Strings(sortedRel)

	// Quick filename list check before touching the filesystem.
	for i, rel := range sortedRel {
		if cachedFiles[i].RelPath != rel {
			s.misses.Add(1)
			return LookupHit{}
		}
	}

	// Tier 1: Stat fast-path.
	var mtimeChanged []int
	newMtimes := make([]int64, len(sortedRel))
	for i, rel := range sortedRel {
		full := rel
		if !filepath.IsAbs(full) && dir != "" {
			full = filepath.Join(dir, filepath.FromSlash(rel))
		}
		info, err := os.Stat(full)
		if err != nil {
			s.misses.Add(1)
			return LookupHit{}
		}
		sz := info.Size()
		if sz != cachedFiles[i].SizeBytes {
			// Size changed => content definitely changed; skip hashing.
			s.misses.Add(1)
			return LookupHit{}
		}
		mt := info.ModTime().UnixNano()
		newMtimes[i] = mt
		if mt != cachedFiles[i].MtimeUnixNano {
			mtimeChanged = append(mtimeChanged, i)
		}
	}

	if len(mtimeChanged) == 0 {
		s.mu.RLock()
		res := clonePackageResult(s.pkgs[pkgKey])
		s.mu.RUnlock()
		if res == nil {
			s.misses.Add(1)
			return LookupHit{}
		}
		s.hits.Add(1)
		s.statHits.Add(1)
		return LookupHit{Hit: true, FastStatHit: true, Result: res}
	}

	// Tier 2: Sound SHA-256 fallback only for files whose mtime changed.
	for _, idx := range mtimeChanged {
		rel := sortedRel[idx]
		full := rel
		if !filepath.IsAbs(full) && dir != "" {
			full = filepath.Join(dir, filepath.FromSlash(rel))
		}
		data, err := os.ReadFile(full)
		if err != nil {
			s.misses.Add(1)
			return LookupHit{}
		}
		if sha256.Sum256(data) != cachedFiles[idx].SHA256 {
			s.misses.Add(1)
			return LookupHit{}
		}
	}

	// All changed-mtime files had identical SHA-256: refresh mtimes so the next
	// warm run takes the Tier 1 stat fast-path.
	s.mu.Lock()
	cur := s.pkgs[pkgKey]
	if cur != nil && cur.ConfigHash == configHash && len(cur.Files) == len(sortedRel) {
		for _, idx := range mtimeChanged {
			cur.Files[idx].MtimeUnixNano = newMtimes[idx]
		}
		cur.UpdatedUnixNano = time.Now().UnixNano()
		s.dirty = true
	}
	res := clonePackageResult(cur)
	s.mu.Unlock()

	if res == nil {
		s.misses.Add(1)
		return LookupHit{}
	}
	s.hits.Add(1)
	s.hashHits.Add(1)
	return LookupHit{Hit: true, HashHit: true, Result: res}
}

// LookupPackagesParallel validates multiple packages concurrently across
// workers (defaulting to runtime.NumCPU()).
func (s *Store) LookupPackagesParallel(probes []PackageProbe, configHash string, workers int) []LookupHit {
	hits := make([]LookupHit, len(probes))
	if len(probes) == 0 || !s.Enabled() {
		return hits
	}
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 1 {
			workers = 1
		}
	}
	if workers > len(probes) {
		workers = len(probes)
	}
	if workers == 1 {
		for i, p := range probes {
			hits[i] = s.LookupPackage(p.PkgKey, p.Dir, p.RelFiles, configHash)
		}
		return hits
	}

	jobs := make(chan int, len(probes))
	for i := range probes {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				p := probes[idx]
				hits[idx] = s.LookupPackage(p.PkgKey, p.Dir, p.RelFiles, configHash)
			}
		}()
	}
	wg.Wait()
	return hits
}

// PutPackage records a package's cached result and file stamps in memory.
// Call Flush() to persist the single compact binary index atomically to disk.
func (s *Store) PutPackage(res *PackageResult) {
	if !s.Enabled() || res == nil || res.PkgKey == "" {
		return
	}
	cp := clonePackageResult(res)
	cp.UpdatedUnixNano = time.Now().UnixNano()
	sort.Slice(cp.Files, func(i, j int) bool {
		return cp.Files[i].RelPath < cp.Files[j].RelPath
	})

	s.mu.Lock()
	s.pkgs[cp.PkgKey] = cp
	s.dirty = true
	s.mu.Unlock()
	s.writes.Add(1)
}

func clonePackageResult(src *PackageResult) *PackageResult {
	if src == nil {
		return nil
	}
	cp := &PackageResult{
		PkgKey:          src.PkgKey,
		ConfigHash:      src.ConfigHash,
		UpdatedUnixNano: src.UpdatedUnixNano,
		Functions:       src.Functions,
	}
	if len(src.Files) > 0 {
		cp.Files = make([]FileStamp, len(src.Files))
		copy(cp.Files, src.Files)
	}
	if len(src.Findings) > 0 {
		cp.Findings = make([]CachedFinding, len(src.Findings))
		copy(cp.Findings, src.Findings)
	}
	if len(src.Payload) > 0 {
		cp.Payload = make([]byte, len(src.Payload))
		copy(cp.Payload, src.Payload)
	}
	return cp
}
