// Package benchgate implements a zero-dependency deterministic Go benchmark
// regression and allocation-budget gate for `syubil bench`.
package benchgate

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// Sample represents a single parsed `go test -bench -benchmem` result line.
type Sample struct {
	Name        string  `json:"name"`
	Iterations  int64   `json:"iterations"`
	NsPerOp     float64 `json:"ns_per_op"`
	BytesPerOp  float64 `json:"bytes_per_op,omitempty"`
	AllocsPerOp float64 `json:"allocs_per_op,omitempty"`
	HasMem      bool    `json:"has_mem"`
}

// Series aggregates all samples recorded for a benchmark name.
type Series struct {
	Name         string    `json:"name"`
	Samples      []Sample  `json:"samples"`
	NsValues     []float64 `json:"ns_values"`
	BytesValues  []float64 `json:"bytes_values,omitempty"`
	AllocsValues []float64 `json:"allocs_values,omitempty"`
}

// BaseName strips the trailing `-<GOMAXPROCS>` suffix (e.g. `-2`, `-16`) from
// a Go benchmark name so runs on different core counts can be compared cleanly.
func BaseName(name string) string {
	idx := strings.LastIndexByte(name, '-')
	if idx <= 0 || idx == len(name)-1 {
		return name
	}
	suffix := name[idx+1:]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return name
		}
	}
	return name[:idx]
}

// ParseString parses standard `go test -bench -benchmem` text output into a
// map keyed by benchmark name (preserving raw names).
func ParseString(input string) (map[string]*Series, error) {
	return Parse(strings.NewReader(input))
}

// Parse parses standard `go test -bench -benchmem` lines from r.
func Parse(r io.Reader) (map[string]*Series, error) {
	out := make(map[string]*Series)
	scanner := bufio.NewScanner(r)
	// Support long lines gracefully.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "Benchmark") {
			continue
		}
		sample, ok := parseBenchLine(line)
		if !ok {
			continue
		}
		ser := out[sample.Name]
		if ser == nil {
			ser = &Series{Name: sample.Name}
			out[sample.Name] = ser
		}
		ser.Samples = append(ser.Samples, sample)
		ser.NsValues = append(ser.NsValues, sample.NsPerOp)
		if sample.HasMem {
			ser.BytesValues = append(ser.BytesValues, sample.BytesPerOp)
			ser.AllocsValues = append(ser.AllocsValues, sample.AllocsPerOp)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseBenchLine(line string) (Sample, bool) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return Sample{}, false
	}
	iters, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || iters <= 0 {
		return Sample{}, false
	}
	s := Sample{
		Name:       fields[0],
		Iterations: iters,
	}
	hasNs := false
	for i := 2; i+1 < len(fields); i += 2 {
		val, err := strconv.ParseFloat(fields[i], 64)
		if err != nil {
			continue
		}
		unit := fields[i+1]
		switch unit {
		case "ns/op":
			s.NsPerOp = val
			hasNs = true
		case "us/op", "µs/op":
			s.NsPerOp = val * 1e3
			hasNs = true
		case "ms/op":
			s.NsPerOp = val * 1e6
			hasNs = true
		case "s/op":
			s.NsPerOp = val * 1e9
			hasNs = true
		case "B/op":
			s.BytesPerOp = val
			s.HasMem = true
		case "allocs/op":
			s.AllocsPerOp = val
			s.HasMem = true
		}
	}
	if !hasNs {
		return Sample{}, false
	}
	return s, true
}
