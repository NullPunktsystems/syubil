package hygiene

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleProductionHygiene {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleProductionHygiene)
	}
	if !(Options{}).RuleEnabled(RuleProductionHygiene) {
		t.Fatal("default Options should enable SYUBIL022")
	}
	if (Options{Disabled: map[string]bool{RuleProductionHygiene: true}}).RuleEnabled(RuleProductionHygiene) {
		t.Fatal("Disabled should disable SYUBIL022")
	}
	if (Options{Enabled: map[string]bool{RuleProductionHygiene: false}}).RuleEnabled(RuleProductionHygiene) {
		t.Fatal("Enabled=false should disable SYUBIL022")
	}
}

func TestSYUBIL022_PositiveCases(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantKind string
		wantMin  int
	}{
		{
			name: "broken_error_wrap_percent_v",
			src: `package p
import (
	"fmt"
	"os"
)
func load(path string) error {
	_, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("load %s: %v", path, err)
	}
	return nil
}`,
			wantKind: "broken_error_wrap",
			wantMin:  1,
		},
		{
			name: "broken_error_wrap_percent_s_on_err_param",
			src: `package p
import "fmt"
func annotate(cause error) error {
	return fmt.Errorf("failed: %s", cause)
}`,
			wantKind: "broken_error_wrap",
			wantMin:  1,
		},
		{
			name: "broken_error_wrap_explicit_index",
			src: `package p
import "fmt"
func annotateIdx(cause error, name string) error {
	return fmt.Errorf("op %[2]s failed: %+[1]v", cause, name)
}`,
			wantKind: "broken_error_wrap",
			wantMin:  1,
		},
		{
			name: "dropped_context_background",
			src: `package p
import "context"
func doWork(ctx context.Context) error {
	_ = ctx
	sub, cancel := context.WithCancel(context.Background())
	defer cancel()
	return sub.Err()
}`,
			wantKind: "dropped_context",
			wantMin:  1,
		},
		{
			name: "dropped_context_todo_aliased_import",
			src: `package p
import myctx "context"
func doWork(c myctx.Context) error {
	_ = c
	return myctx.TODO().Err()
}`,
			wantKind: "dropped_context",
			wantMin:  1,
		},
		{
			name: "defer_in_range_loop",
			src: `package p
import "os"
func readAll(paths []string) error {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
	}
	return nil
}`,
			wantKind: "defer_in_loop",
			wantMin:  1,
		},
		{
			name: "defer_in_for_loop",
			src: `package p
import "os"
func openN(paths []string) {
	for i := 0; i < len(paths); i++ {
		f, err := os.Open(paths[i])
		if err != nil {
			continue
		}
		defer f.Close()
	}
}`,
			wantKind: "defer_in_loop",
			wantMin:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"a.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			got := countByKind(findings, tc.wantKind)
			if got < tc.wantMin {
				t.Fatalf("got %d findings of kind %q, want >= %d; all=%+v", got, tc.wantKind, tc.wantMin, findings)
			}
			for _, f := range findings {
				if f.RuleID != RuleProductionHygiene {
					t.Errorf("unexpected RuleID %q", f.RuleID)
				}
				if f.Suggestion == "" {
					t.Errorf("empty Suggestion for %+v", f)
				}
			}
		})
	}
}

func TestSYUBIL022_NegativeZeroFP(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "proper_percent_w_wrapping",
			src: `package p
import (
	"fmt"
	"os"
)
func load(path string) error {
	_, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("load %s: %w", path, err)
	}
	return nil
}`,
		},
		{
			name: "non_error_arg_named_err_int",
			src: `package p
import "fmt"
func reportCode(err int) error {
	return fmt.Errorf("exit code: %v", err)
}`,
		},
		{
			name: "errorf_without_error_args",
			src: `package p
import "fmt"
func badInput(name string, n int) error {
	return fmt.Errorf("invalid %s: %v", name, n)
}`,
		},
		{
			name: "context_background_when_no_ctx_param",
			src: `package p
import "context"
func mainEntry() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return ctx.Err()
}`,
		},
		{
			name: "context_without_cancel_propagates_ctx",
			src: `package p
import "context"
func handle(ctx context.Context) error {
	detached := context.WithoutCancel(ctx)
	return detached.Err()
}`,
		},
		{
			name: "detached_goroutine_uses_background",
			src: `package p
import "context"
func spawn(ctx context.Context) {
	_ = ctx
	go func() {
		_ = context.Background()
	}()
}`,
		},
		{
			name: "defer_inside_iife_in_loop_is_clean",
			src: `package p
import "os"
func readAllSafe(paths []string) error {
	for _, p := range paths {
		if err := func() error {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			return nil
		}(); err != nil {
			return err
		}
	}
	return nil
}`,
		},
		{
			name: "defer_immediately_before_return_in_loop",
			src: `package p
import "os"
func openFirst(paths []string) error {
	for _, p := range paths {
		f, err := os.Open(p)
		if err == nil {
			defer f.Close()
			return nil
		}
	}
	return nil
}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"clean.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 false positives, got %d: %+v", len(findings), findings)
			}
		})
	}
}

func TestSYUBIL022_SkipsTestFilesAndDisabled(t *testing.T) {
	src := `package p
import "context"
func f(ctx context.Context) {
	_ = ctx
	_ = context.Background()
}`
	findings, err := CheckSources("p", map[string]string{"a_test.go": src}, Options{})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected _test.go to be skipped, got %+v", findings)
	}

	findings, err = CheckSources("p", map[string]string{"a.go": src}, Options{
		Disabled: map[string]bool{RuleProductionHygiene: true},
	})
	if err != nil {
		t.Fatalf("CheckSources error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected disabled rule to return 0 findings, got %+v", findings)
	}
}

func TestSYUBIL022_CheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
import "fmt"
func wrap(err error) error {
	return fmt.Errorf("bad: %v", err)
}`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil {
		t.Fatalf("CheckDir error: %v", err)
	}
	if len(findings) != 1 || findings[0].Kind != "broken_error_wrap" {
		t.Fatalf("unexpected CheckDir findings: %+v", findings)
	}
}

func countByKind(findings []report.Finding, kind string) int {
	n := 0
	for _, f := range findings {
		if f.Kind == kind {
			n++
		}
	}
	return n
}

func BenchmarkCheckSources(b *testing.B) {
	src := `package bench
import (
	"context"
	"fmt"
	"os"
)
func run(ctx context.Context, paths []string) error {
	_ = ctx
	_ = context.Background()
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("open %s: %v", p, err)
		}
		defer f.Close()
	}
	return nil
}`
	files := map[string]string{"bench.go": src}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := CheckSources("bench", files, Options{})
		if err != nil || len(findings) != 3 {
			b.Fatalf("unexpected bench result: err=%v findings=%d", err, len(findings))
		}
	}
}
