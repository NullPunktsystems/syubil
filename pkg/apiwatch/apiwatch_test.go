package apiwatch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleAPIBreakingChange {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleAPIBreakingChange)
	}
	if !(Options{}).RuleEnabled(RuleAPIBreakingChange) {
		t.Fatal("default Options should enable SYUBIL028")
	}
	if (Options{Disabled: map[string]bool{RuleAPIBreakingChange: true}}).RuleEnabled(RuleAPIBreakingChange) {
		t.Fatal("Disabled should turn off SYUBIL028")
	}
}

func TestSYUBIL028_BreakingChanges(t *testing.T) {
	oldSrc := `package pub
const Version string = "1.0"
const MaxSize = 100
var DefaultTimeout int = 30

type Config struct {
	Host string
	Port int
	debug bool
}

type Runner interface {
	Run(x int) error
}

func Open(path string) (*Config, error) { return nil, nil }
func (c *Config) Validate() error { return nil }
func helper() {}
`
	newSrc := `package pub
const Version int = 2
var DefaultTimeout int64 = 30

type Config struct {
	Host string
	Port string
	TLS  bool
}

type Runner interface {
	Run(x int) error
	Stop() error
}

func Open(path string, readonly bool) (*Config, error) { return nil, nil }
`
	findings, err := DiffSources("pub", map[string]string{"pub.go": oldSrc}, map[string]string{"pub.go": newSrc}, Options{})
	if err != nil {
		t.Fatalf("DiffSources error: %v", err)
	}

	wantKinds := []string{
		KindRemovedExport,      // MaxSize, (*Config).Validate
		KindSignatureChanged,   // Open
		KindStructFieldRemoved, // Config.Port type changed
		KindInterfaceChanged,   // Runner.Stop added
		KindConstTypeChanged,   // Version, DefaultTimeout
	}
	for _, k := range wantKinds {
		if countByKind(findings, k) == 0 {
			t.Errorf("missing expected breaking change kind %q; all=%+v", k, findings)
		}
	}
	for _, f := range findings {
		if f.RuleID != RuleAPIBreakingChange {
			t.Errorf("unexpected RuleID %q", f.RuleID)
		}
		if f.Severity != report.SeverityError {
			t.Errorf("expected SeverityError, got %q", f.Severity)
		}
	}
}

func TestSYUBIL028_AdditiveAndNonBreakingZeroFP(t *testing.T) {
	oldSrc := `package pub
const Version = "1.0"
type Config struct {
	Host string
	internal int
}
type Runner interface {
	Run(a int) error
}
func Open(name string) (*Config, error) { return nil, nil }
func privateHelper(x int) int { return x }
`
	// Additive: new field, new func, new const, new method on concrete type,
	// renamed parameter, changed unexported field/helper. All 100% backwards-compatible!
	newSrc := `package pub
const Version = "1.1"
const Extra = 42
type Config struct {
	Host string
	Port int
	internal string
}
type Runner interface {
	Run(renamedParam int) error
}
func Open(renamedPath string) (*Config, error) { return nil, nil }
func Close(c *Config) error { return nil }
func (c *Config) Reload() error { return nil }
func privateHelper(x, y string) {}
`
	findings, err := DiffSources("pub", map[string]string{"pub.go": oldSrc}, map[string]string{"pub.go": newSrc}, Options{})
	if err != nil {
		t.Fatalf("DiffSources error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 breaking changes for additive diff, got %+v", findings)
	}
}

func TestSYUBIL028_DiffDirsAndDisabled(t *testing.T) {
	oldDir := t.TempDir()
	newDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(oldDir, "a.go"), []byte("package a\nfunc Foo() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newDir, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := DiffDirs(oldDir, newDir, Options{})
	if err != nil || len(findings) != 1 || findings[0].Kind != KindRemovedExport {
		t.Fatalf("DiffDirs got (%+v, %v), want 1 REMOVED_EXPORT", findings, err)
	}
	disabled, err := DiffDirs(oldDir, newDir, Options{Disabled: map[string]bool{RuleAPIBreakingChange: true}})
	if err != nil || len(disabled) != 0 {
		t.Fatalf("disabled DiffDirs got (%+v, %v), want 0", disabled, err)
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

func BenchmarkDiffSources(b *testing.B) {
	oldSrc := map[string]string{"a.go": `package pub
const V = "1"
type S struct { A int; B string }
type I interface { M(int) error }
func F(a int) error { return nil }`}
	newSrc := map[string]string{"a.go": `package pub
const V = "1"
type S struct { A int; B string; C bool }
type I interface { M(int) error }
func F(a int) error { return nil }
func G() {}`}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := DiffSources("pub", oldSrc, newSrc, Options{})
		if err != nil || len(findings) != 0 {
			b.Fatalf("unexpected bench result: err=%v findings=%d", err, len(findings))
		}
	}
}
