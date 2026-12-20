package scaffold

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/config"
	"github.com/NullPunktsystems/syubil/pkg/policy"
)

func TestInitWithCIWorkflow(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module demo\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Init(Options{Dir: dir, IncludeCI: true, Profile: "security"})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(res.Written) != 2 {
		t.Fatalf("expected 2 written files, got %+v", res)
	}

	wfBytes, err := os.ReadFile(filepath.Join(dir, ".github", "workflows", "syubil.yml"))
	if err != nil {
		t.Fatalf("read workflow: %v", err)
	}
	wf := string(wfBytes)
	if !strings.Contains(wf, `go-version: "1.25"`) {
		t.Errorf("expected detected go-version 1.25 in workflow:\n%s", wf)
	}
	if !strings.Contains(wf, "syubil check --profile security --sarif") {
		t.Errorf("expected security SARIF command in workflow:\n%s", wf)
	}
	if !strings.Contains(wf, "upload-sarif@v3") {
		t.Errorf("expected upload-sarif action in workflow:\n%s", wf)
	}

	// Second call without Force skips existing files.
	res2, err := Init(Options{Dir: dir, IncludeCI: true})
	if err != nil {
		t.Fatalf("second Init: %v", err)
	}
	if len(res2.Written) != 0 || len(res2.Skipped) != 2 {
		t.Fatalf("expected 0 written / 2 skipped, got %+v", res2)
	}
}

func TestInitV2ZeroTestAndRulesV3Presets(t *testing.T) {
	dir := t.TempDir()
	res, err := Init(Options{
		Dir:      dir,
		RulesV3:  true,
		Presets:  []string{"nullpunkt", "web-api"},
		ZeroTest: true,
	})
	if err != nil {
		t.Fatalf("Init zero-test + rules-v3: %v", err)
	}
	if len(res.Written) != 2 {
		t.Fatalf("expected 2 written files (syubil.toml + syubil.rules.json), got %+v", res)
	}

	cfg, err := config.LoadFile(filepath.Join(dir, "syubil.toml"))
	if err != nil {
		t.Fatalf("LoadFile generated syubil.toml: %v", err)
	}
	if cfg.Profile != "zero-test" || !cfg.Verify.RunAutoTest || !cfg.Autotest.BatchOverlay {
		t.Fatalf("unexpected zero-test config: profile=%q run_auto_test=%v", cfg.Profile, cfg.Verify.RunAutoTest)
	}
	if issues := cfg.ValidateStrict(); len(issues) > 0 {
		t.Fatalf("generated syubil.toml failed ValidateStrict: %v", issues)
	}

	pol, err := policy.LoadFile(filepath.Join(dir, "syubil.rules.json"))
	if err != nil {
		t.Fatalf("LoadFile generated syubil.rules.json: %v", err)
	}
	if pol.Version != policy.SupportedVersionV3 {
		t.Fatalf("policy version = %q, want %q", pol.Version, policy.SupportedVersionV3)
	}
	if len(pol.Extends) != 3 {
		t.Fatalf("expected 3 presets (nullpunkt, web-api, zero-boilerplate), got %v", pol.Extends)
	}
}
