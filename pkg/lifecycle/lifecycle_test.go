// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"strings"
	"testing"
)

func TestLifecycle_DoubleCloseChannel(t *testing.T) {
	src := `package lc

import (
	"sync"
	"sync/atomic"
)

type BadWorker struct {
	stopCh chan struct{}
}

func (w *BadWorker) Close() error {
	close(w.stopCh)
	return nil
}

type OnceWorker struct {
	once   sync.Once
	stopCh chan struct{}
}

func (w *OnceWorker) Close() error {
	w.once.Do(func() {
		close(w.stopCh)
	})
	return nil
}

type AtomicWorker struct {
	closed atomic.Bool
	stopCh chan struct{}
}

func (w *AtomicWorker) Stop() {
	if w.closed.Swap(true) {
		return
	}
	close(w.stopCh)
}

type MutexWorker struct {
	mu     sync.Mutex
	closed bool
	stopCh chan struct{}
}

func (w *MutexWorker) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	close(w.stopCh)
}
`
	findings, err := CheckSources("lc", map[string]string{"worker.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleID != RuleLifecycle || f.Kind != kindDoubleCloseChannel || f.Function != "(BadWorker).Close" {
		t.Fatalf("unexpected finding: %+v", f)
	}
}

func TestLifecycle_PostCloseUseAfterClose(t *testing.T) {
	src := `package lc

type BadWriter struct {
	closed bool
	buf    []byte
	ch     chan []byte
}

func (w *BadWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return nil
}

func (w *BadWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func (w *BadWriter) Send(p []byte) {
	w.ch <- p
}

func (w *BadWriter) Read() int {
	if w.closed {
		return 0
	}
	w.buf = w.buf[:0]
	return 0
}
`
	findings, err := CheckSources("lc", map[string]string{"writer.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		if f.RuleID != RuleLifecycle || f.Kind != kindUseAfterClose {
			t.Errorf("unexpected finding: %+v", f)
		}
		seen[f.Function] = true
	}
	if !seen["(BadWriter).Write"] || !seen["(BadWriter).Send"] {
		t.Fatalf("expected findings for Write and Send, got %+v", findings)
	}
	if seen["(BadWriter).Read"] {
		t.Fatalf("unexpected false positive for guarded Read()")
	}
}

func TestLifecycle_IncompleteResetDrift(t *testing.T) {
	src := `package lc

import (
	"log/slog"
	"sync"
)

type DriftState struct {
	mu       sync.Mutex
	logger   *slog.Logger
	maxItems int
	count    int
	total    float64
	cursor   int
	dirty    bool
}

func (s *DriftState) Reset() {
	s.count = 0
	s.total = 0
	s.cursor = 0
	// Forgot s.dirty!
}

type CleanState struct {
	mu     sync.Mutex
	cfg    string
	count  int
	total  float64
	cursor int
}

func (s *CleanState) Reset() {
	s.count = 0
	s.total = 0
	s.cursor = 0
}

type ZeroAssignState struct {
	count  int
	total  float64
	cursor int
	dirty  bool
}

func (s *ZeroAssignState) Reset() {
	*s = ZeroAssignState{}
}
`
	findings, err := CheckSources("lc", map[string]string{"reset.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleID != RuleLifecycle || f.Kind != kindIncompleteReset || f.Function != "(DriftState).Reset" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Message, "dirty") {
		t.Fatalf("expected message to mention missed field 'dirty', got %q", f.Message)
	}
}

func TestLifecycle_UninitializedStructMap(t *testing.T) {
	src := `package lc

type BadCache struct {
	name  string
	items map[string]int
}

func NewBadCache(name string) *BadCache {
	return &BadCache{
		name: name,
	}
}

func (c *BadCache) Set(k string, v int) {
	c.items[k] = v
}

type GoodCache struct {
	name  string
	items map[string]int
}

func NewGoodCache(name string) *GoodCache {
	return &GoodCache{
		name:  name,
		items: make(map[string]int),
	}
}

func (c *GoodCache) Set(k string, v int) {
	c.items[k] = v
}

type LazyCache struct {
	items map[string]int
}

func NewLazyCache() *LazyCache {
	return &LazyCache{}
}

func (c *LazyCache) Set(k string, v int) {
	if c.items == nil {
		c.items = make(map[string]int)
	}
	c.items[k] = v
}
`
	findings, err := CheckSources("lc", map[string]string{"cache.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.RuleID != RuleLifecycle || f.Kind != kindUninitStructMap || f.Function != "(BadCache).Set" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Message, "NewBadCache") {
		t.Fatalf("expected message to mention constructor NewBadCache, got %q", f.Message)
	}
}
