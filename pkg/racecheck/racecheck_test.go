// SPDX-License-Identifier: Apache-2.0

package racecheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoopGoroutineCaptureRaces(t *testing.T) {
	src := `package sample

import "sync"

func badCounter(n int) int {
	var wg sync.WaitGroup
	count := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			count++
		}()
	}
	wg.Wait()
	return count
}

func badMap(keys []string) map[string]int {
	var wg sync.WaitGroup
	m := make(map[string]int)
	for i, k := range keys {
		wg.Add(1)
		go func(idx int, key string) {
			defer wg.Done()
			m[key] = idx
		}(i, k)
	}
	wg.Wait()
	return m
}

func badSliceAppend(n int) []int {
	var wg sync.WaitGroup
	var out []int
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			out = append(out, v)
		}(i)
	}
	wg.Wait()
	return out
}
`
	findings, err := CheckSources("sample", map[string]string{"race.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != RuleDataRaceProver {
			t.Errorf("unexpected rule ID %q", f.RuleID)
		}
		if f.Kind != "goroutine_capture_race" {
			t.Errorf("unexpected kind %q: %s", f.Kind, f.Message)
		}
	}
}

func TestSafeSynchronizedPatterns(t *testing.T) {
	src := `package sample

import (
	"sync"
	"sync/atomic"
)

func safeMutex(n int) int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	count := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu.Lock()
			defer mu.Unlock()
			count++
		}()
	}
	wg.Wait()
	return count
}

func safeAtomic(n int) int64 {
	var wg sync.WaitGroup
	var count int64
	var modern atomic.Int64
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			atomic.AddInt64(&count, 1)
			modern.Add(1)
		}()
	}
	wg.Wait()
	return count + modern.Load()
}

func safeDisjointSliceAndChan(n int) []int {
	var wg sync.WaitGroup
	out := make([]int, n)
	ch := make(chan int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			out[idx] = idx * 2
			ch <- idx
		}(i)
	}
	wg.Wait()
	return out
}

func safeParentAfterWait() int {
	var wg sync.WaitGroup
	res := 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		res = 42
	}()
	wg.Wait()
	return res
}
`
	findings, err := CheckSources("sample", map[string]string{"safe.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for safe patterns, got %d: %+v", len(findings), findings)
	}
}

func TestParentChildAndMultiGoroutineRaces(t *testing.T) {
	src := `package sample

func parentChildRace() int {
	res := 0
	go func() {
		res = 99
	}()
	return res
}

func twoGoroutinesRace() {
	x := 0
	go func() {
		x = 1
	}()
	go func() {
		_ = x
	}()
}
`
	findings, err := CheckSources("sample", map[string]string{"pc.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
}

func TestWaitGroupAddInsideGoroutine(t *testing.T) {
	src := `package sample

import "sync"

func badWG() {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	wg.Wait()
}

func safeLocalWG() {
	go func() {
		var inner sync.WaitGroup
		inner.Add(1)
		go func() {
			defer inner.Done()
		}()
		inner.Wait()
	}()
}
`
	findings, err := CheckSources("sample", map[string]string{"wg.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 waitgroup_add_in_goroutine finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Kind != "waitgroup_add_in_goroutine" {
		t.Errorf("expected kind waitgroup_add_in_goroutine, got %q", findings[0].Kind)
	}
	if findings[0].Function != "badWG" {
		t.Errorf("expected function badWG, got %q", findings[0].Function)
	}
}

func TestStructFieldMutexAndGoroutineRaces(t *testing.T) {
	src := `package sample

import "sync"

type Cache struct {
	mu    sync.Mutex
	items map[string]int
}

func (c *Cache) Set(k string, v int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items[k] = v
}

func (c *Cache) GetUnsafe(k string) int {
	return c.items[k]
}

func (c *Cache) getLocked(k string) int {
	return c.items[k]
}

type UnsafeCounter struct {
	n int
}

func (u *UnsafeCounter) Inc() {
	u.n++
}

func spawnCounter(u *UnsafeCounter) {
	go u.Inc()
	go u.Inc()
}
`
	findings, err := CheckSources("sample", map[string]string{"struct.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 struct_field_race findings, got %d: %+v", len(findings), findings)
	}
	var funcs []string
	for _, f := range findings {
		if f.Kind != "struct_field_race" {
			t.Errorf("expected kind struct_field_race, got %q", f.Kind)
		}
		funcs = append(funcs, f.Function)
	}
	joined := strings.Join(funcs, ",")
	if !strings.Contains(joined, "(Cache).GetUnsafe") || !strings.Contains(joined, "(UnsafeCounter).Inc") {
		t.Errorf("unexpected functions flagged: %v", funcs)
	}
}

func TestOptionsAndCheckDir(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "main.go")
	code := `package main
import "sync"
func main() {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	wg.Wait()
}
`
	if err := os.WriteFile(fp, []byte(code), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Disabled rule -> 0 findings.
	disabled, err := CheckDir(dir, Options{Disabled: map[string]bool{RuleDataRaceProver: true}})
	if err != nil {
		t.Fatalf("CheckDir disabled: %v", err)
	}
	if len(disabled) != 0 {
		t.Fatalf("expected 0 findings when disabled, got %d", len(disabled))
	}

	// Enabled -> 1 finding.
	got, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 finding from CheckDir, got %d: %+v", len(got), got)
	}
	if len(AllRuleIDs()) != 1 || AllRuleIDs()[0] != RuleDataRaceProver {
		t.Errorf("unexpected AllRuleIDs: %v", AllRuleIDs())
	}
}
