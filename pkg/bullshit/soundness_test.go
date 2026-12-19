package bullshit

import "testing"

func TestBullshitSoundnessIdioms(t *testing.T) {
	t.Run("named_return_cancel_not_false_positive", func(t *testing.T) {
		src := `package p
import "context"
func Make(parent context.Context) (ctx context.Context, cancel context.CancelFunc) {
	ctx, cancel = context.WithCancel(parent)
	return
}
`
		findings, err := CheckSources("p", map[string]string{"a.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for named-return cancel, got %+v", findings)
		}
	})

	t.Run("shadowed_cancel_leak_caught", func(t *testing.T) {
		src := `package p
import (
	"context"
	"time"
)
func Shadow(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	{
		ctx2, cancel := context.WithTimeout(ctx, time.Second)
		_ = ctx2
		_ = cancel // never called!
	}
}
`
		findings, err := CheckSources("p", map[string]string{"a.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) == 0 || findings[0].Kind != "context_cancel_leak" {
			t.Fatalf("expected context_cancel_leak for shadowed cancel, got %+v", findings)
		}
	})

	t.Run("test_helper_wall_clock_caught", func(t *testing.T) {
		src := `package p
import (
	"testing"
	"time"
)
func assertFast(t *testing.T) {
	t.Helper()
	start := time.Now()
	if time.Since(start) > 20*time.Millisecond {
		t.Fatal("too slow")
	}
}
`
		findings, err := CheckSources("p", map[string]string{"helper_test.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) == 0 || findings[0].RuleID != RuleFlakyClockTest {
			t.Fatalf("expected SYUBIL008 on test helper, got %+v", findings)
		}
	})

	t.Run("var_comma_ok_type_assert_not_false_positive", func(t *testing.T) {
		src := `package p
func Check(v any) int {
	var x, ok = v.(int)
	if !ok {
		return 0
	}
	return x
}
`
		findings, err := CheckSources("p", map[string]string{"a.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for var x, ok = v.(int), got %+v", findings)
		}
	})

	t.Run("aliased_http_body_readall_caught_and_limitreader_allowed", func(t *testing.T) {
		src := `package p
import (
	"io"
	"net/http"
)
func Bad(resp *http.Response) ([]byte, error) {
	b := resp.Body
	return io.ReadAll(b)
}
func Good(resp *http.Response) ([]byte, error) {
	b := resp.Body
	b = io.LimitReader(b, 1024)
	return io.ReadAll(b)
}
`
		findings, err := CheckSources("p", map[string]string{"a.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) != 1 || findings[0].Function != "Bad" || findings[0].Kind != "unbounded_read_all" {
			t.Fatalf("expected exactly 1 unbounded_read_all finding in Bad, got %+v", findings)
		}
	})

	t.Run("post_alloc_if_does_not_guard_make", func(t *testing.T) {
		src := `package p
func Bad(w, h int) []byte {
	buf := make([]byte, w*h)
	if w > 100 || h > 100 {
		return nil
	}
	return buf
}
`
		findings, err := CheckSources("p", map[string]string{"a.go": src}, Options{})
		if err != nil {
			t.Fatalf("CheckSources: %v", err)
		}
		if len(findings) != 1 || findings[0].Kind != "unchecked_mul_alloc" {
			t.Fatalf("expected unchecked_mul_alloc when guard is after make, got %+v", findings)
		}
	})
}
