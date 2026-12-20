package cache

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
)

const (
	indexFileName   = "index.bin"
	indexMagic      = "SYUBILX1"
	indexVersion    = uint32(1)
	indexHeaderSize = 20 // 8 magic + 4 version + 4 flags + 4 bodyLen
	indexTrailerLen = 4  // 4 crc32 IEEE
)

var (
	errCorruptIndex = errors.New("corrupt syubil cache index")
)

type kvEntry struct {
	updatedUnixNano int64
	value           []byte
}

// binWriter appends compact little-endian binary records into a single buffer
// without reflection or encoding/json overhead.
type binWriter struct {
	buf []byte
}

func (w *binWriter) putUint32(v uint32) {
	w.buf = binary.LittleEndian.AppendUint32(w.buf, v)
}

func (w *binWriter) putInt32(v int32) {
	w.buf = binary.LittleEndian.AppendUint32(w.buf, uint32(v))
}

func (w *binWriter) putInt64(v int64) {
	w.buf = binary.LittleEndian.AppendUint64(w.buf, uint64(v))
}

func (w *binWriter) putString(s string) {
	w.putUint32(uint32(len(s)))
	w.buf = append(w.buf, s...)
}

func (w *binWriter) putBytes(b []byte) {
	w.putUint32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}

type binReader struct {
	data []byte
	pos  int
}

func (r *binReader) rem() int {
	return len(r.data) - r.pos
}

func (r *binReader) readUint32() (uint32, error) {
	if r.rem() < 4 {
		return 0, errCorruptIndex
	}
	v := binary.LittleEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *binReader) readInt32() (int32, error) {
	v, err := r.readUint32()
	return int32(v), err
}

func (r *binReader) readInt64() (int64, error) {
	if r.rem() < 8 {
		return 0, errCorruptIndex
	}
	v := binary.LittleEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return int64(v), nil
}

func (r *binReader) readString() (string, error) {
	n, err := r.readUint32()
	if err != nil {
		return "", err
	}
	if int(n) < 0 || r.rem() < int(n) {
		return "", errCorruptIndex
	}
	s := string(r.data[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *binReader) readBytes() ([]byte, error) {
	n, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if int(n) < 0 || r.rem() < int(n) {
		return nil, errCorruptIndex
	}
	if n == 0 {
		return nil, nil
	}
	b := make([]byte, n)
	copy(b, r.data[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return b, nil
}

func (r *binReader) readHash32() ([32]byte, error) {
	var h [32]byte
	if r.rem() < 32 {
		return h, errCorruptIndex
	}
	copy(h[:], r.data[r.pos:r.pos+32])
	r.pos += 32
	return h, nil
}

func encodeIndex(pkgs map[string]*PackageResult, kv map[string]kvEntry) []byte {
	// Estimate capacity to minimize reallocations.
	est := indexHeaderSize + indexTrailerLen + 8 + len(pkgs)*256 + len(kv)*128
	w := binWriter{buf: make([]byte, indexHeaderSize, est)}

	// Package table.
	w.putUint32(uint32(len(pkgs)))
	for _, pkg := range pkgs {
		w.putString(pkg.PkgKey)
		w.putString(pkg.ConfigHash)
		w.putInt64(pkg.UpdatedUnixNano)
		w.putInt32(pkg.Functions)

		w.putUint32(uint32(len(pkg.Files)))
		for _, f := range pkg.Files {
			w.putString(f.RelPath)
			w.putInt64(f.MtimeUnixNano)
			w.putInt64(f.SizeBytes)
			w.buf = append(w.buf, f.SHA256[:]...)
		}

		w.putUint32(uint32(len(pkg.Findings)))
		for _, fd := range pkg.Findings {
			w.putString(fd.RuleID)
			w.putString(fd.Kind)
			w.putString(fd.Status)
			w.putString(fd.Severity)
			w.putString(fd.Package)
			w.putString(fd.Function)
			w.putString(fd.File)
			w.putInt32(fd.Line)
			w.putInt32(fd.Col)
			w.putString(fd.Message)
			w.putString(fd.Witness)
		}

		w.putBytes(pkg.Payload)
	}

	// Generic KV table.
	w.putUint32(uint32(len(kv)))
	for k, e := range kv {
		w.putString(k)
		w.putInt64(e.updatedUnixNano)
		w.putBytes(e.value)
	}

	bodyLen := uint32(len(w.buf) - indexHeaderSize)
	copy(w.buf[0:8], indexMagic)
	binary.LittleEndian.PutUint32(w.buf[8:12], indexVersion)
	binary.LittleEndian.PutUint32(w.buf[12:16], 0)
	binary.LittleEndian.PutUint32(w.buf[16:20], bodyLen)

	crc := crc32.ChecksumIEEE(w.buf)
	w.buf = binary.LittleEndian.AppendUint32(w.buf, crc)
	return w.buf
}

func decodeIndex(data []byte) (map[string]*PackageResult, map[string]kvEntry, error) {
	if len(data) < indexHeaderSize+indexTrailerLen {
		return nil, nil, errCorruptIndex
	}
	if string(data[0:8]) != indexMagic {
		return nil, nil, errCorruptIndex
	}
	ver := binary.LittleEndian.Uint32(data[8:12])
	if ver != indexVersion {
		return nil, nil, errCorruptIndex
	}
	bodyLen := binary.LittleEndian.Uint32(data[16:20])
	if int(bodyLen) != len(data)-indexHeaderSize-indexTrailerLen {
		return nil, nil, errCorruptIndex
	}
	wantCRC := binary.LittleEndian.Uint32(data[len(data)-indexTrailerLen:])
	gotCRC := crc32.ChecksumIEEE(data[:len(data)-indexTrailerLen])
	if wantCRC != gotCRC {
		return nil, nil, errCorruptIndex
	}

	r := binReader{data: data[indexHeaderSize : len(data)-indexTrailerLen]}

	numPkgs, err := r.readUint32()
	if err != nil {
		return nil, nil, err
	}
	pkgs := make(map[string]*PackageResult, minInt(int(numPkgs), 1024))
	for i := uint32(0); i < numPkgs; i++ {
		pkg := &PackageResult{}
		if pkg.PkgKey, err = r.readString(); err != nil {
			return nil, nil, err
		}
		if pkg.ConfigHash, err = r.readString(); err != nil {
			return nil, nil, err
		}
		if pkg.UpdatedUnixNano, err = r.readInt64(); err != nil {
			return nil, nil, err
		}
		if pkg.Functions, err = r.readInt32(); err != nil {
			return nil, nil, err
		}

		numFiles, err := r.readUint32()
		if err != nil {
			return nil, nil, err
		}
		if numFiles > 0 {
			if r.rem() < int(numFiles)*48 {
				return nil, nil, errCorruptIndex
			}
			pkg.Files = make([]FileStamp, numFiles)
			for j := uint32(0); j < numFiles; j++ {
				if pkg.Files[j].RelPath, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if pkg.Files[j].MtimeUnixNano, err = r.readInt64(); err != nil {
					return nil, nil, err
				}
				if pkg.Files[j].SizeBytes, err = r.readInt64(); err != nil {
					return nil, nil, err
				}
				if pkg.Files[j].SHA256, err = r.readHash32(); err != nil {
					return nil, nil, err
				}
			}
		}

		numFindings, err := r.readUint32()
		if err != nil {
			return nil, nil, err
		}
		if numFindings > 0 {
			if r.rem() < int(numFindings)*44 {
				return nil, nil, errCorruptIndex
			}
			pkg.Findings = make([]CachedFinding, numFindings)
			for j := uint32(0); j < numFindings; j++ {
				f := &pkg.Findings[j]
				if f.RuleID, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Kind, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Status, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Severity, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Package, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Function, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.File, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Line, err = r.readInt32(); err != nil {
					return nil, nil, err
				}
				if f.Col, err = r.readInt32(); err != nil {
					return nil, nil, err
				}
				if f.Message, err = r.readString(); err != nil {
					return nil, nil, err
				}
				if f.Witness, err = r.readString(); err != nil {
					return nil, nil, err
				}
			}
		}

		if pkg.Payload, err = r.readBytes(); err != nil {
			return nil, nil, err
		}
		pkgs[pkg.PkgKey] = pkg
	}

	numKV, err := r.readUint32()
	if err != nil {
		return nil, nil, err
	}
	kv := make(map[string]kvEntry, minInt(int(numKV), 1024))
	for i := uint32(0); i < numKV; i++ {
		k, err := r.readString()
		if err != nil {
			return nil, nil, err
		}
		ts, err := r.readInt64()
		if err != nil {
			return nil, nil, err
		}
		v, err := r.readBytes()
		if err != nil {
			return nil, nil, err
		}
		kv[k] = kvEntry{updatedUnixNano: ts, value: v}
	}

	if r.rem() != 0 {
		return nil, nil, errCorruptIndex
	}
	return pkgs, kv, nil
}

func writeFileAtomic(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir cache dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".index-*.tmp")
	if err != nil {
		return fmt.Errorf("create cache temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write cache temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close cache temp file: %w", err)
	}
	dst := filepath.Join(dir, name)
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename cache index: %w", err)
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
