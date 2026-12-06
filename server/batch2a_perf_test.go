package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type spySQLQuery struct {
	sql  string
	args []driver.NamedValue
}

type spySQLDriver struct{}
type spySQLConn struct {
	mu      *sync.Mutex
	queries *[]spySQLQuery
	handler func(q string, args []driver.NamedValue) (driver.Rows, error)
}

var (
	spySQLOnce    sync.Once
	spySQLMu      sync.Mutex
	spySQLQueries []spySQLQuery
	spySQLHandler func(q string, args []driver.NamedValue) (driver.Rows, error)
)

func (spySQLDriver) Open(string) (driver.Conn, error) {
	return &spySQLConn{mu: &spySQLMu, queries: &spySQLQueries, handler: spySQLHandler}, nil
}
func (c *spySQLConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *spySQLConn) Close() error                        { return nil }
func (c *spySQLConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *spySQLConn) CheckNamedValue(*driver.NamedValue) error {
	return nil
}
func (c *spySQLConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.mu.Lock()
	cp := append([]driver.NamedValue(nil), args...)
	*c.queries = append(*c.queries, spySQLQuery{sql: q, args: cp})
	h := c.handler
	c.mu.Unlock()
	return h(q, cp)
}

type spyRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *spyRows) Columns() []string { return r.cols }
func (r *spyRows) Close() error      { return nil }
func (r *spyRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func openSpyPG(t *testing.T, handler func(q string, args []driver.NamedValue) (driver.Rows, error)) (*db.DB, func() []spySQLQuery) {
	t.Helper()
	spySQLOnce.Do(func() {
		sql.Register("artex_test_server_spy", spySQLDriver{})
	})
	spySQLMu.Lock()
	spySQLQueries = nil
	spySQLHandler = handler
	spySQLMu.Unlock()

	raw, err := sql.Open("artex_test_server_spy", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return &db.DB{DB: raw}, func() []spySQLQuery {
		spySQLMu.Lock()
		defer spySQLMu.Unlock()
		return append([]spySQLQuery(nil), spySQLQueries...)
	}
}

func TestGetTaskUsesSingleTaskArchiveBlocker(t *testing.T) {
	pg, recorded := openSpyPG(t, func(q string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(q, "task_relations") {
			return &spyRows{cols: []string{"min"}, data: [][]driver.Value{{int64(88)}}}, nil
		}
		return &spyRows{cols: []string{"v"}}, nil
	})
	task := &Task{ID: "12", ExpID: 120, Description: "demo", Goal: "goal", Status: "running"}
	m := &Manager{
		pg:    pg,
		tasks: map[string]*Task{"12": task},
	}
	s := &Server{m: m, engine: &Engine{}}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/12", nil)
	req.SetPathValue("id", "12")
	rec := httptest.NewRecorder()
	s.getTask(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.ArchiveBlockedBy != "88" {
		t.Fatalf("ArchiveBlockedBy = %q, want \"88\"", dto.ArchiveBlockedBy)
	}
	qs := recorded()
	if len(qs) != 1 || !strings.Contains(qs[0].sql, "relation.source_task_id=$1") || strings.Contains(qs[0].sql, "GROUP BY") {
		t.Fatalf("expected single-task blocker query, got %+v", qs)
	}
}

func TestGetReportUsesPerTaskAssetCount(t *testing.T) {
	pg, recorded := openSpyPG(t, func(q string, args []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM exploration_nodes"):
			return &spyRows{cols: []string{"id", "kind", "state", "priority", "payload", "created_at"}}, nil
		case strings.Contains(q, "SELECT type, COUNT(*) FROM assets WHERE $1 = ANY(task_ids) GROUP BY type"):
			return &spyRows{
				cols: []string{"type", "count"},
				data: [][]driver.Value{{"subdomain", int64(3)}},
			}, nil
		default:
			return nil, errors.New("unexpected query (must not QueryByType globally): " + q)
		}
	})
	task := &Task{
		ID:          "42",
		ExpID:       420,
		Description: "scope task",
		Goal:        "audit",
		Store:       pg.Exploration(420),
	}
	m := &Manager{
		pg:     pg,
		assets: pg.Assets(),
		tasks:  map[string]*Task{"42": task},
		active: "42",
	}
	s := &Server{m: m, engine: &Engine{}}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task=42", nil)
	rec := httptest.NewRecorder()
	s.getReport(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "subdomain") || !strings.Contains(rec.Body.String(), "3") {
		t.Fatalf("report body missing per-task asset count:\n%s", rec.Body.String())
	}
	countQueries := 0
	for _, q := range recorded() {
		if strings.Contains(q.sql, "FROM assets") {
			countQueries++
			if len(q.args) != 1 || q.args[0].Value != int64(42) {
				t.Fatalf("expected taskID=42 arg, got %+v", q.args)
			}
		}
	}
	if countQueries != 1 {
		t.Fatalf("expected exactly 1 grouped COUNT query on assets, got %d", countQueries)
	}
}

func TestSweepStaleDrafts_SinglePassReferenceScan(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()
	staleTime := now.Add(-100 * time.Hour)
	ids := []string{"ref_posix", "ref_win", "ref_win_json", "Ref_Upper", "draft_1", "draft_10", "orphan_1"}
	for _, id := range ids {
		d := filepath.Join(dataDir, "drafts", id, "uploads")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(d, "a.bin")
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{f, d, filepath.Join(dataDir, "drafts", id)} {
			if err := os.Chtimes(p, staleTime, staleTime); err != nil {
				t.Fatal(err)
			}
		}
	}

	pg, recorded := openSpyPG(t, func(q string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(q, "UNION ALL") {
			return &spyRows{
				cols: []string{"txt"},
				data: [][]driver.Value{
					{"see /data/drafts/ref_posix/uploads/a.bin"},
					{`path C:\artex\drafts\ref_win\uploads\a.bin`},
					{`{"abs":"C:\\artex\\drafts\\ref_win_json\\uploads\\a.bin"}`},
					{`mixed DRAFTS/ref_upper/uploads/a.bin and overlapping drafts/drafts/draft_10/a.bin`},
				},
			}, nil
		}
		// Legacy N-query EXISTS path (used during TDD red phase).
		return &spyRows{cols: []string{"exists"}, data: [][]driver.Value{{true}}}, nil
	})

	removed, err := sweepStaleDrafts(context.Background(), dataDir, pg, now, 72*time.Hour)
	if err != nil {
		t.Fatalf("sweepStaleDrafts: %v", err)
	}
	qs := recorded()
	if len(qs) != 1 {
		t.Fatalf("expected 1 single-pass SQL query for %d stale drafts, got %d", len(ids), len(qs))
	}
	if removed != 2 { // draft_1 (not matched by draft_10) + orphan_1
		t.Fatalf("removed = %d, want 2 (draft_1 and orphan_1)", removed)
	}
	for _, keep := range []string{"ref_posix", "ref_win", "ref_win_json", "Ref_Upper", "draft_10"} {
		if _, err := os.Stat(filepath.Join(dataDir, "drafts", keep)); err != nil {
			t.Fatalf("referenced draft %q should be kept, stat err: %v", keep, err)
		}
	}
	for _, gone := range []string{"draft_1", "orphan_1"} {
		if _, err := os.Stat(filepath.Join(dataDir, "drafts", gone)); !os.IsNotExist(err) {
			t.Fatalf("unreferenced draft %q should be removed, stat err: %v", gone, err)
		}
	}
}

func TestSweepStaleDrafts_AbortsAllDeletionsOnDBError(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()
	staleTime := now.Add(-100 * time.Hour)
	dir := filepath.Join(dataDir, "drafts", "orphan_safe")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	pg, _ := openSpyPG(t, func(string, []driver.NamedValue) (driver.Rows, error) {
		return nil, errors.New("db unavailable")
	})
	removed, err := sweepStaleDrafts(context.Background(), dataDir, pg, now, 72*time.Hour)
	if err == nil {
		t.Fatal("expected error on DB failure, got nil")
	}
	if removed != 0 {
		t.Fatalf("removed = %d, want 0", removed)
	}
	if _, statErr := os.Stat(dir); statErr != nil {
		t.Fatalf("draft must not be deleted on DB error: %v", statErr)
	}
}

func TestCollectDraftRefs_EdgeCases(t *testing.T) {
	want := map[string]struct{}{
		"a_1":      {},
		"a_10":     {},
		"mismatch": {},
		"overlap":  {},
		"drafts":   {},
		"win_json": {},
		"win_raw":  {},
		"unclosed": {},
	}
	found := map[string]struct{}{}
	collectDraftRefs(
		`drafts/a_10/file drafts\\mismatch\file drafts/drafts/overlap/x DRAFTS\\WIN_JSON\\f drafts\win_raw\f drafts/unclosed drafts//empty drafts/a_1.bak/`,
		want, found,
	)
	for _, hit := range []string{"a_10", "drafts", "overlap", "win_json", "win_raw"} {
		if _, ok := found[hit]; !ok {
			t.Fatalf("expected %q to be matched, got %v", hit, found)
		}
	}
	for _, miss := range []string{"a_1", "mismatch", "unclosed"} {
		if _, ok := found[miss]; ok {
			t.Fatalf("expected %q NOT to be matched, got %v", miss, found)
		}
	}
}
