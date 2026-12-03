package db

import (
	"testing"

	"github.com/Autumn-27/artex/internal/pgtest"
)

func TestLLMRecordsMigrateRestoresConversationDeletionGroup(t *testing.T) {
	dsn, _ := pgtest.IsolatedSchema(t, testDSN(t))
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO llm_records (session_id, task_id, worker, raw_request) VALUES
		('exp0-btw-old', NULL, 'btw', 'legacy body'),
		('exp0-btw-new', '0', 'btw', 'new body'),
		('exp0-btw-owned', '42', 'btw', 'owned body'),
		('exp7-btw-other', NULL, 'btw', 'other side question'),
		('conv-42', NULL, NULL, 'ordinary conversation')`); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := d.EnsureLLMRecordsTable(); err != nil {
			t.Fatal(err)
		}
	}
	rows, total, err := d.ListLLMRecords("", "", "0", 0, 10)
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("group 0 has %d records (listed %d), want 2; err=%v", total, len(rows), err)
	}
	if n, err := d.DeleteLLMRecords("0"); err != nil || n != 2 {
		t.Fatalf("deleted %d records, want 2; err=%v", n, err)
	}
	var kept, unassigned, owned int
	err = d.QueryRow(`SELECT count(*), count(*) FILTER (WHERE task_id IS NULL),
		count(*) FILTER (WHERE session_id='exp0-btw-owned' AND task_id='42') FROM llm_records`).
		Scan(&kept, &unassigned, &owned)
	if err != nil || kept != 3 || unassigned != 2 || owned != 1 {
		t.Fatalf("remaining=%d unassigned=%d owned=%d, want 3/2/1; err=%v", kept, unassigned, owned, err)
	}
}

// The raw-body columns were added after release, so existing installs only get
// them through llmRecordsMigrate. This runs the real migration against the dev
// PG on a table stripped back to its pre-upgrade shape, inside a transaction
// that is always rolled back — PG does transactional DDL, so nothing persists.
func TestLLMRecordsMigrateAddsRawColumnsToOldTable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure: %v", err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // the test never commits

	// Roll the table back to how a pre-upgrade install looks.
	if _, err := tx.Exec(`ALTER TABLE llm_records DROP COLUMN IF EXISTS raw_request, DROP COLUMN IF EXISTS raw_response`); err != nil {
		t.Fatalf("simulate old table: %v", err)
	}
	if _, err := tx.Exec(llmRecordsMigrate); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	for _, col := range []string{"raw_request", "raw_response"} {
		var n int
		if err := tx.QueryRow(
			`SELECT count(*) FROM information_schema.columns
			 WHERE table_name='llm_records' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatalf("inspect %s: %v", col, err)
		}
		if n != 1 {
			t.Errorf("column %s missing after migrate", col)
		}
	}

	// Re-running must stay a no-op (the migration runs on every startup).
	if _, err := tx.Exec(llmRecordsMigrate); err != nil {
		t.Fatalf("migrate is not idempotent: %v", err)
	}

	// An insert carrying raw bodies must round-trip through the migrated table.
	var got string
	if err := tx.QueryRow(
		`INSERT INTO llm_records(model, raw_request, raw_response) VALUES ('m','{"a":1}','data: x')
		 RETURNING raw_response`).Scan(&got); err != nil {
		t.Fatalf("insert into migrated table: %v", err)
	}
	if got != "data: x" {
		t.Errorf("raw_response=%q want %q", got, "data: x")
	}
}
