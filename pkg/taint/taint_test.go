package taint

import (
	"strings"
	"testing"
)

func TestInterProceduralPathTraversal(t *testing.T) {
	src := `package app

import (
	"net/http"
	"os"
	"path/filepath"
)

func HandleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	data, _ := readReport("/var/reports", name)
	_, _ = w.Write(data)
}

func readReport(base, name string) ([]byte, error) {
	full := filepath.Join(base, name)
	return openAndRead(full)
}

func openAndRead(p string) ([]byte, error) {
	return os.ReadFile(p)
}
`
	res, err := AnalyzeSources("app", map[string]string{"handler.go": src})
	if err != nil {
		t.Fatalf("AnalyzeSources: %v", err)
	}
	if len(res.Flows) == 0 {
		t.Fatalf("expected inter-procedural path traversal flow, got 0")
	}
	got := res.Flows[0]
	if got.RuleID != "SYUBIL012" || got.SubKind != "path_traversal" {
		t.Fatalf("unexpected flow: %+v", got)
	}
	if !got.FromHTTP {
		t.Fatalf("expected FromHTTP=true, got %+v", got)
	}
	if len(got.Chain) < 3 {
		t.Fatalf("expected multi-hop call chain >= 3, got %v", got.Chain)
	}
}

func TestInterProceduralPathTraversalSanitized(t *testing.T) {
	src := `package app

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func validateSubpath(base, target string) error {
	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return errors.New("escape")
	}
	return nil
}

func HandleSafeRel(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	full := filepath.Join("/var/reports", name)
	if err := validateSubpath("/var/reports", full); err != nil {
		return
	}
	data, _ := readRaw(full)
	_, _ = w.Write(data)
}

func HandleSafeNumeric(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		return
	}
	_ = id
	clean := filepath.Base(r.URL.Query().Get("name"))
	data, _ := readRaw(filepath.Join("/var/reports", clean))
	_, _ = w.Write(data)
}

func readRaw(p string) ([]byte, error) {
	return os.ReadFile(p)
}
`
	res, err := AnalyzeSources("app", map[string]string{"safe.go": src})
	if err != nil {
		t.Fatalf("AnalyzeSources: %v", err)
	}
	if len(res.Flows) != 0 {
		t.Fatalf("expected 0 flows for sanitized paths, got %d: %+v", len(res.Flows), res.Flows)
	}
}

func TestInterProceduralCommandSQLHTML(t *testing.T) {
	src := `package app

import (
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"os/exec"
)

func HandleExec(w http.ResponseWriter, r *http.Request) {
	cmd := r.FormValue("cmd")
	_ = runShell(cmd)
}

func runShell(c string) error {
	return exec.Command("sh", "-c", c).Run()
}

func HandleQuery(db *sql.DB, r *http.Request) {
	user := r.URL.Query().Get("user")
	_, _ = queryUser(db, user)
}

func queryUser(db *sql.DB, u string) (*sql.Rows, error) {
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", u)
	return db.Query(q)
}

func HandleBioUnsafe(r *http.Request) template.HTML {
	bio := r.PostFormValue("bio")
	return renderUnsafe(bio)
}

func HandleBioSafe(r *http.Request) template.HTML {
	bio := html.EscapeString(r.PostFormValue("bio"))
	return renderUnsafe(bio)
}

func renderUnsafe(s string) template.HTML {
	return template.HTML(s)
}
`
	res, err := AnalyzeSources("app", map[string]string{"inject.go": src})
	if err != nil {
		t.Fatalf("AnalyzeSources: %v", err)
	}

	kinds := make(map[string]int)
	for _, f := range res.Flows {
		kinds[f.SubKind]++
		if f.SourceFunc == "HandleBioSafe" {
			t.Fatalf("false positive on html.EscapeString sanitized flow: %+v", f)
		}
		if f.RuleID != "SYUBIL013" {
			t.Fatalf("expected SYUBIL013, got %s (%+v)", f.RuleID, f)
		}
		if !strings.Contains(f.Message, "->") {
			t.Fatalf("expected call chain in message, got %q", f.Message)
		}
	}

	for _, want := range []string{"command_injection", "sql_injection", "html_injection"} {
		if kinds[want] != 1 {
			t.Fatalf("expected exactly 1 %s flow, got %d (all=%+v)", want, kinds[want], res.Flows)
		}
	}
}

func TestSourceReturningHelper(t *testing.T) {
	src := `package app

import (
	"net/http"
	"os/exec"
)

func extractCmd(r *http.Request) string {
	return r.Header.Get("X-Cmd")
}

func runIt(s string) error {
	return exec.Command("bash", "-c", s).Run()
}

func Handler(w http.ResponseWriter, r *http.Request) {
	c := extractCmd(r)
	_ = runIt(c)
}
`
	res, err := AnalyzeSources("app", map[string]string{"helper.go": src})
	if err != nil {
		t.Fatalf("AnalyzeSources: %v", err)
	}
	if len(res.Flows) != 1 {
		t.Fatalf("expected 1 flow via source-returning helper, got %d: %+v", len(res.Flows), res.Flows)
	}
	if res.Flows[0].SubKind != "command_injection" {
		t.Fatalf("unexpected flow kind: %+v", res.Flows[0])
	}
}

func BenchmarkTaintAnalyze(b *testing.B) {
	src := `package app
import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)
func Handle(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("f")
	_, _ = readHelper("/srv", name)
	_, _ = queryHelper(db, name)
}
func readHelper(base, n string) ([]byte, error) { return os.ReadFile(filepath.Join(base, n)) }
func queryHelper(db *sql.DB, n string) (*sql.Rows, error) { return db.Query(fmt.Sprintf("SELECT %s", n)) }
`
	files := map[string]string{"bench.go": src}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := AnalyzeSources("app", files)
		if err != nil {
			b.Fatal(err)
		}
	}
}
