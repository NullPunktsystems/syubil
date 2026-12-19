package lockcheck

import "testing"

func TestLockcheckSoundnessIdioms(t *testing.T) {
	t.Run("conditional_defer_unlock_reports_leak", func(t *testing.T) {
		src := `package p
import "sync"
var mu sync.Mutex
func Bad(cond bool) {
	mu.Lock()
	if cond {
		defer mu.Unlock()
	}
}
`
		rep, err := CheckSources("p", map[string]string{"a.go": src})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(rep.Findings) == 0 || rep.Findings[0].Kind != KindLeakedLock {
			t.Fatalf("expected KindLeakedLock for conditional defer, got %+v", rep.Findings)
		}
	})

	t.Run("sync_once_reentrant_lock_caught", func(t *testing.T) {
		src := `package p
import "sync"
var mu sync.Mutex
var once sync.Once
func Bad() {
	mu.Lock()
	defer mu.Unlock()
	once.Do(func() {
		mu.Lock()
		mu.Unlock()
	})
}
`
		rep, err := CheckSources("p", map[string]string{"a.go": src})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		found := false
		for _, f := range rep.Findings {
			if f.Kind == KindReentrantLock {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected KindReentrantLock inside sync.Once.Do, got %+v", rep.Findings)
		}
	})

	t.Run("rwmutex_upgrade_rlock_to_lock_caught", func(t *testing.T) {
		src := `package p
import "sync"
var rw sync.RWMutex
func Upgrade() {
	rw.RLock()
	defer rw.RUnlock()
	rw.Lock()
	rw.Unlock()
}
`
		rep, err := CheckSources("p", map[string]string{"a.go": src})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		found := false
		for _, f := range rep.Findings {
			if f.Kind == KindReentrantLock {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected KindReentrantLock for RLock -> Lock upgrade, got %+v", rep.Findings)
		}
	})

	t.Run("defer_closure_with_nested_goroutine_unlock_does_not_mask_leak", func(t *testing.T) {
		src := `package p
import "sync"
var mu sync.Mutex
func Bad() {
	mu.Lock()
	defer func() {
		go func() { mu.Unlock() }()
	}()
}
`
		rep, err := CheckSources("p", map[string]string{"a.go": src})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(rep.Findings) == 0 || rep.Findings[0].Kind != KindLeakedLock {
			t.Fatalf("expected KindLeakedLock when unlock is inside nested goroutine in defer, got %+v", rep.Findings)
		}
	})
}
