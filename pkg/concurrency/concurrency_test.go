package concurrency_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/concurrency"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func assertHasFinding(t *testing.T, findings []report.Finding, ruleID, kind string) {
	t.Helper()
	for _, f := range findings {
		if f.RuleID == ruleID && (kind == "" || f.Kind == kind) {
			return
		}
	}
	t.Fatalf("expected finding rule=%s kind=%s; got %+v", ruleID, kind, findings)
}

func assertNoFindings(t *testing.T, findings []report.Finding) {
	t.Helper()
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings (no false positives), got %d: %+v", len(findings), findings)
	}
}

func TestAllRuleIDs(t *testing.T) {
	got := concurrency.AllRuleIDs()
	want := []string{"SYUBIL017", "SYUBIL018", "SYUBIL019", "SYUBIL020"}
	if len(got) != len(want) {
		t.Fatalf("AllRuleIDs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("AllRuleIDs()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSYUBIL017_DataRaces(t *testing.T) {
	t.Run("positive_goroutine_loop_race", func(t *testing.T) {
		src := `package p
func Count(n int) int {
	total := 0
	for i := 0; i < n; i++ {
		go func() {
			total++
		}()
	}
	return total
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleDataRace, "goroutine_loop_race")
	})

	t.Run("positive_goroutine_map_write_race", func(t *testing.T) {
		src := `package p
func Populate(keys []string) map[string]int {
	m := make(map[string]int)
	for i, k := range keys {
		go func(idx int, key string) {
			m[key] = idx
		}(i, k)
	}
	return m
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleDataRace, "goroutine_loop_race")
	})

	t.Run("positive_inconsistent_struct_lock_and_write_under_rlock", func(t *testing.T) {
		src := `package p
import "sync"
type Counter struct {
	mu sync.RWMutex
	n  int
}
func (c *Counter) Inc() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}
func (c *Counter) UnsafeRead() int {
	return c.n
}
func (c *Counter) BadWriteUnderRLock() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.n = 42
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleDataRace, "inconsistent_lock_field")
		assertHasFinding(t, findings, concurrency.RuleDataRace, "write_under_rlock")
	})

	t.Run("negative_synchronized_mutex_atomic_and_disjoint_slice", func(t *testing.T) {
		src := `package p
import (
	"sync"
	"sync/atomic"
)
type SafeCounter struct {
	mu sync.RWMutex
	n  int
	id string
}
func (c *SafeCounter) Inc() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}
func (c *SafeCounter) Get() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.n
}
func (c *SafeCounter) getLocked() int {
	return c.n
}
func (c *SafeCounter) ID() string {
	return c.id
}
func SafeParallel(n int) []int {
	var total atomic.Int64
	out := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			total.Add(1)
			out[idx] = idx * 2
		}(i)
	}
	wg.Wait()
	_ = total.Load()
	return out
}
func SafeSingleGoroutineWait() int {
	var res int
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		res = 42
	}()
	wg.Wait()
	return res
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL018_WaitGroupAndChannels(t *testing.T) {
	t.Run("positive_wg_add_in_goroutine", func(t *testing.T) {
		src := `package p
import "sync"
func BadWG() {
	var wg sync.WaitGroup
	go func() {
		wg.Add(1)
		defer wg.Done()
	}()
	wg.Wait()
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleSyncChannel, "wg_add_in_goroutine")
	})

	t.Run("positive_unbuffered_deadlock", func(t *testing.T) {
		src := `package p
func Deadlock() int {
	ch := make(chan int)
	ch <- 1
	return <-ch
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleSyncChannel, "unbuffered_chan_deadlock")
	})

	t.Run("positive_double_close", func(t *testing.T) {
		src := `package p
func DoubleClose(ch chan int) {
	close(ch)
	close(ch)
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleSyncChannel, "double_close_channel")
	})

	t.Run("negative_buffered_and_goroutine_channels", func(t *testing.T) {
		src := `package p
import "sync"
func SafeChannels() int {
	buf := make(chan int, 1)
	buf <- 10
	v := <-buf
	close(buf)

	unbuf := make(chan int)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		unbuf <- v
	}()
	res := <-unbuf
	wg.Wait()
	return res
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL019_LockMisuse(t *testing.T) {
	t.Run("positive_lock_copy_receiver_param_assign", func(t *testing.T) {
		src := `package p
import "sync"
type Store struct {
	mu sync.Mutex
	v  int
}
func (s Store) BadValueRecv() int {
	return s.v
}
func BadParam(s Store) int {
	return s.v
}
func BadAssign() {
	var mu sync.Mutex
	mu2 := mu
	_ = mu2
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleLockMisuse, "lock_copy_value_receiver")
		assertHasFinding(t, findings, concurrency.RuleLockMisuse, "lock_copy_param")
		assertHasFinding(t, findings, concurrency.RuleLockMisuse, "lock_copy_assign")
	})

	t.Run("positive_defer_unlock_in_loop", func(t *testing.T) {
		src := `package p
import "sync"
func BadLoop(mu *sync.Mutex, items []int) {
	for _, it := range items {
		mu.Lock()
		defer mu.Unlock()
		_ = it
	}
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleLockMisuse, "defer_unlock_in_loop")
	})

	t.Run("negative_pointer_receiver_and_closure_defer_in_loop", func(t *testing.T) {
		src := `package p
import "sync"
type SafeStore struct {
	mu sync.Mutex
	v  int
}
func (s *SafeStore) Get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}
func GoodLoop(mu *sync.Mutex, items []int) {
	for _, it := range items {
		func(x int) {
			mu.Lock()
			defer mu.Unlock()
			_ = x
		}(it)
	}
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestSYUBIL020_TimerAndResourceLeaks(t *testing.T) {
	t.Run("positive_time_after_in_select_loop", func(t *testing.T) {
		src := `package p
import "time"
func Poll(ch <-chan int) int {
	for {
		select {
		case v := <-ch:
			return v
		case <-time.After(time.Second):
		}
	}
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleResourceTimer, "time_after_in_select_loop")
	})

	t.Run("positive_unclosed_file_http_sql", func(t *testing.T) {
		src := `package p
import (
	"database/sql"
	"io"
	"net/http"
	"os"
)
func Leaks(db *sql.DB, client *http.Client, req *http.Request) error {
	f, err := os.Open("a.txt")
	if err != nil {
		return err
	}
	_ = f
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.ReadAll(resp.Body)
	rows, err := db.Query("SELECT 1")
	if err != nil {
		return err
	}
	_ = rows
	return nil
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertHasFinding(t, findings, concurrency.RuleResourceTimer, "unclosed_os_file")
		assertHasFinding(t, findings, concurrency.RuleResourceTimer, "unclosed_http_body")
		assertHasFinding(t, findings, concurrency.RuleResourceTimer, "unclosed_sql_rows")
	})

	t.Run("negative_properly_closed_and_returned_resources", func(t *testing.T) {
		src := `package p
import (
	"database/sql"
	"net/http"
	"os"
	"time"
)
func Clean(db *sql.DB, client *http.Client, req *http.Request, ch <-chan int) (*os.File, error) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ch:
			goto done
		case <-timer.C:
			timer.Reset(time.Second)
		}
	}
done:
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	rows, err := db.Query("SELECT 1")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	// Returned file escapes to caller (must not be flagged).
	return os.Open("a.txt")
}`
		findings, err := concurrency.CheckSources("p", map[string]string{"a.go": src}, concurrency.Options{})
		if err != nil {
			t.Fatal(err)
		}
		assertNoFindings(t, findings)
	})
}

func TestOptionsFilteringAndCheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
func Bad() {
	ch := make(chan int)
	ch <- 1
	<-ch
}
`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := concurrency.CheckDir(dir, concurrency.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertHasFinding(t, all, concurrency.RuleSyncChannel, "unbuffered_chan_deadlock")

	disabled, err := concurrency.CheckDir(dir, concurrency.Options{
		Disabled: map[string]bool{concurrency.RuleSyncChannel: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertNoFindings(t, disabled)
}

func TestDogfoodSyubilRepo(t *testing.T) {
	findings, err := concurrency.CheckDir("../..", concurrency.Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertNoFindings(t, findings)
}

func BenchmarkConcurrencyCheckSources(b *testing.B) {
	src := `package bench
import (
	"sync"
	"sync/atomic"
)
type Pool struct {
	mu    sync.RWMutex
	items []int
	count atomic.Int64
}
func (p *Pool) Add(v int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.items = append(p.items, v)
	p.count.Add(1)
}
func (p *Pool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.items)
}`
	files := map[string]string{"bench.go": src}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := concurrency.CheckSources("bench", files, concurrency.Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
