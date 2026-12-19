package fixer

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/bullshit"
	"github.com/NullPunktsystems/syubil/pkg/infer"
	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestPlanAndApplyFixes(t *testing.T) {
	t.Run("SYUBIL003_NaNClamp", func(t *testing.T) {
		src := `package mathx

func Clamp(x, lo, hi float64) float64 {
	if x < lo {
		return lo
	}
	if x > hi {
		return hi
	}
	return x
}
`
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "clamp.go", src, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		_, hazards := infer.AnalyzeParsedFile(fset, f, "clamp.go")
		var findings []report.Finding
		for _, h := range hazards {
			findings = append(findings, report.Finding{
				RuleID: h.RuleID,
				Kind:   string(h.Kind),
				File:   h.File,
				Line:   h.Line,
			})
		}

		patch, err := PlanFile("clamp.go", "clamp.go", []byte(src), findings, Options{})
		if err != nil {
			t.Fatalf("PlanFile: %v", err)
		}
		if patch == nil {
			t.Fatalf("expected patch for SYUBIL003, got nil (findings=%+v)", findings)
		}
		updated := string(patch.Updated)
		if !strings.Contains(updated, `"math"`) {
			t.Fatalf("expected math import to be added:\n%s", updated)
		}
		if !strings.Contains(updated, "if math.IsNaN(x)") || !strings.Contains(updated, "return lo") {
			t.Fatalf("expected NaN guard in updated source:\n%s", updated)
		}
		if !strings.Contains(patch.Diff, "--- a/clamp.go") || !strings.Contains(patch.Diff, "+	if math.IsNaN(x)") {
			t.Fatalf("unexpected unified diff:\n%s", patch.Diff)
		}

		// Re-verify: SYUBIL003 hazard should now be eliminated!
		fset2 := token.NewFileSet()
		f2, err := parser.ParseFile(fset2, "clamp.go", patch.Updated, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse updated: %v", err)
		}
		_, hazardsAfter := infer.AnalyzeParsedFile(fset2, f2, "clamp.go")
		for _, h := range hazardsAfter {
			if h.RuleID == "SYUBIL003" {
				t.Fatalf("SYUBIL003 still present after fix: %+v", h)
			}
		}
	})

	t.Run("SYUBIL006_ContextAndTicker", func(t *testing.T) {
		src := `package leaks

import (
	"context"
	"time"
)

func DoWork(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	_ = ctx
	t := time.NewTicker(time.Second)
	_ = t.C
}
`
		findings, err := bullshit.CheckSources("leaks", map[string]string{"leaks.go": src}, bullshit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		patch, err := PlanFile("leaks.go", "leaks.go", []byte(src), findings, Options{})
		if err != nil {
			t.Fatalf("PlanFile: %v", err)
		}
		if patch == nil {
			t.Fatalf("expected patch for SYUBIL006, got nil (findings=%+v)", findings)
		}
		updated := string(patch.Updated)
		if !strings.Contains(updated, "defer cancel()") {
			t.Fatalf("expected defer cancel() in updated source:\n%s", updated)
		}
		if !strings.Contains(updated, "defer t.Stop()") {
			t.Fatalf("expected defer t.Stop() in updated source:\n%s", updated)
		}

		after, err := bullshit.CheckSources("leaks", map[string]string{"leaks.go": updated}, bullshit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range after {
			if f.RuleID == "SYUBIL006" {
				t.Fatalf("SYUBIL006 still present after fix: %+v", f)
			}
		}
	})

	t.Run("SYUBIL009_ReadAllLimitReader", func(t *testing.T) {
		src := `package netx

import (
	"io"
	"net/http"
)

func ReadBody(resp *http.Response) ([]byte, error) {
	return io.ReadAll(resp.Body)
}
`
		findings, err := bullshit.CheckSources("netx", map[string]string{"netx.go": src}, bullshit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		patch, err := PlanFile("netx.go", "netx.go", []byte(src), findings, Options{})
		if err != nil {
			t.Fatalf("PlanFile: %v", err)
		}
		if patch == nil {
			t.Fatalf("expected patch for SYUBIL009, got nil (findings=%+v)", findings)
		}
		updated := string(patch.Updated)
		if !strings.Contains(updated, "io.ReadAll(io.LimitReader(resp.Body, 10<<20))") {
			t.Fatalf("expected io.LimitReader wrap in updated source:\n%s", updated)
		}

		after, err := bullshit.CheckSources("netx", map[string]string{"netx.go": updated}, bullshit.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range after {
			if f.RuleID == "SYUBIL009" {
				t.Fatalf("SYUBIL009 still present after fix: %+v", f)
			}
		}

		// Verify atomic ApplyPatches on disk.
		dir := t.TempDir()
		fp := filepath.Join(dir, "netx.go")
		if err := os.WriteFile(fp, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		patch.File = fp
		if err := ApplyPatches([]*FilePatch{patch}); err != nil {
			t.Fatalf("ApplyPatches: %v", err)
		}
		onDisk, err := os.ReadFile(fp)
		if err != nil {
			t.Fatal(err)
		}
		if string(onDisk) != updated {
			t.Fatalf("disk content mismatch")
		}
	})
}
