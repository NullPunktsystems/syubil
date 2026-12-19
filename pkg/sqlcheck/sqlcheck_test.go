package sqlcheck

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/NullPunktsystems/syubil/pkg/report"
)

func TestAllRuleIDsAndOptions(t *testing.T) {
	ids := AllRuleIDs()
	if len(ids) != 1 || ids[0] != RuleSQLSafety {
		t.Fatalf("AllRuleIDs() = %v, want [%s]", ids, RuleSQLSafety)
	}
	if !(Options{}).RuleEnabled(RuleSQLSafety) {
		t.Fatal("default Options should enable SYUBIL029")
	}
	if (Options{Disabled: map[string]bool{RuleSQLSafety: true}}).RuleEnabled(RuleSQLSafety) {
		t.Fatal("Disabled should turn off SYUBIL029")
	}
}

func TestSYUBIL029_PositiveCases(t *testing.T) {
	tests := []struct {
		name     string
		src      string
		wantKind string
	}{
		{
			name: "sql_injection_concat",
			src: `package p
import "database/sql"
func getUser(db *sql.DB, name string) *sql.Row {
	return db.QueryRow("SELECT id FROM users WHERE name = '" + name + "'")
}`,
			wantKind: "sql_injection",
		},
		{
			name: "sql_injection_sprintf_exec_context",
			src: `package p
import (
	"context"
	"database/sql"
	"fmt"
)
func delUser(ctx context.Context, db *sql.DB, id string) error {
	q := fmt.Sprintf("DELETE FROM users WHERE id = %s", id)
	_, err := db.ExecContext(ctx, q)
	return err
}`,
			wantKind: "sql_injection",
		},
		{
			name: "unclosed_sql_rows",
			src: `package p
import "database/sql"
func list(db *sql.DB) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	return rows.Err()
}`,
			wantKind: "unclosed_sql_rows",
		},
		{
			name: "missing_rows_err",
			src: `package p
import "database/sql"
func list(db *sql.DB) error {
	rows, err := db.Query("SELECT id FROM users")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return nil
}`,
			wantKind: "missing_rows_err",
		},
		{
			name: "unfinalized_sql_tx",
			src: `package p
import "database/sql"
func update(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE t SET v = 1"); err != nil {
		return err
	}
	return tx.Commit()
}`,
			wantKind: "unfinalized_sql_tx",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckSources("p", map[string]string{"a.go": tc.src}, Options{})
			if err != nil {
				t.Fatalf("CheckSources error: %v", err)
			}
			if countByKind(findings, tc.wantKind) == 0 {
				t.Fatalf("expected finding of kind %q, got %+v", tc.wantKind, findings)
			}
			for _, f := range findings {
				if f.RuleID != RuleSQLSafety {
					t.Errorf("unexpected RuleID %q", f.RuleID)
				}
			}
		})
	}
}

func TestSYUBIL029_NegativeZeroFP(t *testing.T) {
	tests := []struct {
		name string
		src  string
	}{
		{
			name: "parameterized_query_with_close_and_err",
			src: `package p
import (
	"context"
	"database/sql"
)
func list(ctx context.Context, db *sql.DB, org string) error {
	rows, err := db.QueryContext(ctx, "SELECT id FROM users "+
		"WHERE org = $1", org)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}`,
		},
		{
			name: "tx_with_defer_rollback_and_commit",
			src: `package p
import (
	"context"
	"database/sql"
)
func update(ctx context.Context, db *sql.DB, v int) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE t SET v = $1", v); err != nil {
		return err
	}
	return tx.Commit()
}`,
		},
		{
			name: "rows_returned_to_caller",
			src: `package p
import "database/sql"
func openRows(db *sql.DB) (*sql.Rows, error) {
	rows, err := db.Query("SELECT 1")
	return rows, err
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
				t.Fatalf("expected 0 false positives, got %+v", findings)
			}
		})
	}
}

func TestSYUBIL029_CheckDir(t *testing.T) {
	dir := t.TempDir()
	src := `package demo
import "database/sql"
func q(db *sql.DB, x string) { _, _ = db.Exec("DELETE FROM t WHERE id=" + x) }`
	if err := os.WriteFile(filepath.Join(dir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := CheckDir(dir, Options{})
	if err != nil || len(findings) != 1 || findings[0].Kind != "sql_injection" {
		t.Fatalf("CheckDir got (%+v, %v), want 1 sql_injection", findings, err)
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
	"database/sql"
	"fmt"
)
func run(db *sql.DB, id string) error {
	tx, _ := db.Begin()
	rows, _ := tx.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))
	for rows.Next() {
	}
	return tx.Commit()
}`
	files := map[string]string{"bench.go": src}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, err := CheckSources("bench", files, Options{})
		if err != nil || len(findings) == 0 {
			b.Fatalf("unexpected bench result: err=%v findings=%d", err, len(findings))
		}
	}
}
