package server

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	_ "modernc.org/sqlite"
)

func TestManualLLMPoolResetConfirmsDeletion(t *testing.T) {
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.SetMaxOpenConns(1)
	exec := func(query string) {
		t.Helper()
		if _, err := pool.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE llm_profile_health (profile_id INTEGER PRIMARY KEY)")
	exec("INSERT INTO llm_profile_health VALUES (1), (2), (3)")
	reg := llmpool.NewRegistry(nil, func(int64) { t.Fatal("manual recovery scheduled a second deletion") })
	st := llmpool.State{Trips: 1, OpenUntil: time.Now().Add(time.Hour)}
	reg.Restore(1, st)
	reg.Restore(2, st)
	s := &Server{m: &Manager{pg: &db.DB{DB: pool}}, llmHealth: reg}
	reset := func(body string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.pgLLMPoolReset(rec, httptest.NewRequest(http.MethodPost, "/api/llm/pool/reset", strings.NewReader(body)))
		if rec.Code != want {
			t.Fatalf("reset %s: HTTP %d, want %d; %s", body, rec.Code, want, rec.Body.String())
		}
	}
	count := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow("SELECT count(*) FROM llm_profile_health").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// A rejected DELETE leaves the prior state in both stores.
	exec("CREATE TRIGGER fail BEFORE DELETE ON llm_profile_health BEGIN SELECT RAISE(ABORT, 'delete failed'); END")
	reset(`{"id":1}`, http.StatusInternalServerError)
	reset(`{}`, http.StatusInternalServerError)
	if count() != 3 || reg.Get(1) != st || reg.Get(2) != st {
		t.Fatal("failed deletion changed health state")
	}
	exec("DROP TRIGGER fail")
	reset(`{"id":1}`, http.StatusOK)
	var remaining int
	if err := pool.QueryRow("SELECT count(*) FROM llm_profile_health WHERE profile_id IN (2, 3)").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if count() != 2 || remaining != 2 || reg.IsOpen(1) || !reg.IsOpen(2) {
		t.Fatal("single-profile recovery did not clear exactly the selected profile")
	}
	reset(`{}`, http.StatusOK)
	if count() != 0 || len(reg.Snapshot()) != 0 {
		t.Fatal("reset all left persisted or in-memory rows")
	}
}
