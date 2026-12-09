package db

import (
	"database/sql"
	"fmt"
	"math"
	"testing"

	_ "modernc.org/sqlite"
)

func TestTokenStatsBySessionUsesCompleteIntentHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("token sessions", "aggregate complete session history")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	intentID, err := store.AddIntent(map[string]any{"summary": "worker session"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(KindFact, map[string]any{"summary": "not a worker"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	otherExpID, err := d.CreateExploration("other token sessions", "foreign intent must not match")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, otherExpID)
	foreignIntentID, err := d.Exploration(otherExpID).AddIntent(map[string]any{"summary": "foreign worker"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	appendResult := func(nodeID *int64, worker string, input, output, read, write int) {
		t.Helper()
		if _, appendErr := store.AppendActivity(Activity{
			NodeID:           nodeID,
			Worker:           worker,
			Kind:             "result",
			InputTokens:      &input,
			OutputTokens:     &output,
			CacheReadTokens:  &read,
			CacheWriteTokens: &write,
		}); appendErr != nil {
			t.Fatal(appendErr)
		}
	}

	appendResult(nil, "mainagent", 11, 12, 13, 14)
	appendResult(nil, "planner", 21, 22, 23, 24)
	// More than ActivityPage's default limit proves this aggregate reads the
	// persisted history directly instead of summing the currently loaded page.
	const completedRuns = 205
	for i := 0; i < completedRuns; i++ {
		appendResult(&intentID, fmt.Sprintf("work#%d", i%3+1), 1, 2, 3, 4)
	}

	// All three rows remain part of the legacy worker/whole-task totals, but none
	// represents a local Worker session and therefore none may create intent:*.
	appendResult(&factID, "work#fact", 31, 32, 33, 34)
	appendResult(nil, "work#missing-node", 41, 42, 43, 44)
	appendResult(&foreignIntentID, "work#foreign", 51, 52, 53, 54)
	ignoredInput := 1000
	if _, err := store.AppendActivity(Activity{
		NodeID:      &intentID,
		Worker:      "work#1",
		Kind:        "usage",
		InputTokens: &ignoredInput,
	}); err != nil {
		t.Fatal(err)
	}

	sessions, err := store.TokenStatsBySession()
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]SessionTokenUsage, len(sessions))
	for _, usage := range sessions {
		got[usage.Session] = usage
	}
	if len(got) != 3 {
		t.Fatalf("sessions = %+v, want only main, plan, and the local intent", sessions)
	}
	assertSessionTokens(t, got["main:0"], "main:0", 11, 12, 13, 14)
	assertSessionTokens(t, got["plan"], "plan", 21, 22, 23, 24)
	assertSessionTokens(t, got[fmt.Sprintf("intent:%d", intentID)], fmt.Sprintf("intent:%d", intentID),
		completedRuns, completedRuns*2, completedRuns*3, completedRuns*4)

	workers, err := store.TokenStatsByWorker()
	if err != nil {
		t.Fatal(err)
	}
	if len(workers) != 8 { // main, planner, 3 executors, and the 3 deliberately invalid session rows
		t.Fatalf("legacy workers changed: got %d entries: %+v", len(workers), workers)
	}
	total, err := store.TokenTotal()
	if err != nil {
		t.Fatal(err)
	}
	assertTokenUsage(t, total,
		11+21+completedRuns+31+41+51,
		12+22+completedRuns*2+32+42+52,
		13+23+completedRuns*3+33+43+53,
		14+24+completedRuns*4+34+44+54)
}

func assertSessionTokens(t *testing.T, got SessionTokenUsage, session string, input, output, read, write int) {
	t.Helper()
	if got.Session != session || got.InputTokens != input || got.OutputTokens != output ||
		got.CacheReadTokens != read || got.CacheWriteTokens != write {
		t.Fatalf("session %q = %+v, want input=%d output=%d cache-read=%d cache-write=%d",
			session, got, input, output, read, write)
	}
}

func assertTokenUsage(t *testing.T, got TokenUsage, input, output, read, write int) {
	t.Helper()
	if got.InputTokens != input || got.OutputTokens != output ||
		got.CacheReadTokens != read || got.CacheWriteTokens != write {
		t.Fatalf("token total = %+v, want input=%d output=%d cache-read=%d cache-write=%d",
			got, input, output, read, write)
	}
}

func TestTokenBreakdownByTaskAndIdentity(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE llm_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    task_id TEXT,
    exploration_id INTEGER,
    worker TEXT,
    call_reason TEXT,
    model TEXT,
    profile_name TEXT,
    latency_ms INTEGER,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read INTEGER NOT NULL DEFAULT 0,
    cache_write INTEGER NOT NULL DEFAULT 0,
    sys_est_tokens INTEGER NOT NULL DEFAULT 0,
    tools_est_tokens INTEGER NOT NULL DEFAULT 0,
    msg_est_tokens INTEGER NOT NULL DEFAULT 0,
    status TEXT
)`); err != nil {
		t.Fatal(err)
	}
	d := &DB{DB: conn}

	rows := []*LLMUsage{
		// Worker normal turn (legacy empty CallReason should coalesce to "normal")
		{
			TaskID: "42", ExplorationID: 100, Worker: "worker", CallReason: "",
			Model: "claude-sonnet", ProfileName: "p1",
			InputTokens: 1000, CacheRead: 600, CacheWrite: 150, OutputTokens: 120,
			SysEstTokens: 200, ToolsEstTokens: 300, MsgEstTokens: 500, Status: "ok",
		},
		// Triggered reporter turn after report_finding
		{
			TaskID: "42", ExplorationID: 0, Worker: "reporter", CallReason: "trigger_run",
			Model: "claude-sonnet", ProfileName: "p1",
			InputTokens: 500, CacheRead: 200, CacheWrite: 100, OutputTokens: 250,
			SysEstTokens: 150, ToolsEstTokens: 150, MsgEstTokens: 200, Status: "ok",
		},
		// Background cold-digest compactor turn
		{
			TaskID: "42", ExplorationID: 100, Worker: "compactor", CallReason: "cold_digest",
			Model: "claude-sonnet", ProfileName: "p1",
			InputTokens: 300, CacheRead: 0, CacheWrite: 0, OutputTokens: 80,
			SysEstTokens: 100, ToolsEstTokens: 0, MsgEstTokens: 200, Status: "ok",
		},
		// Planner heartbeat turn
		{
			TaskID: "42", ExplorationID: 100, Worker: "planner", CallReason: "planner_heartbeat",
			Model: "claude-opus", ProfileName: "p2",
			InputTokens: 800, CacheRead: 500, CacheWrite: 100, OutputTokens: 90,
			SysEstTokens: 250, ToolsEstTokens: 250, MsgEstTokens: 300, Status: "ok",
		},
		// Foreign task row — must not bleed into task 42
		{
			TaskID: "99", ExplorationID: 200, Worker: "worker", CallReason: "normal",
			Model: "claude-sonnet", ProfileName: "p1",
			InputTokens: 9999, OutputTokens: 999, Status: "ok",
		},
	}
	for _, r := range rows {
		if err := d.InsertLLMUsage(r); err != nil {
			t.Fatalf("InsertLLMUsage(%+v): %v", r, err)
		}
	}

	byModel, err := d.TokenByModel("42")
	if err != nil {
		t.Fatal(err)
	}
	if len(byModel) != 2 {
		t.Fatalf("TokenByModel(42) got %d models, want 2: %+v", len(byModel), byModel)
	}
	// claude-sonnet includes worker(1000/120) + reporter(500/250) + compactor(300/80) = 1800 in / 450 out
	if byModel[0].Model != "claude-sonnet" || byModel[0].Calls != 3 ||
		byModel[0].InputTokens != 1800 || byModel[0].OutputTokens != 450 ||
		byModel[0].CacheReadTokens != 800 || byModel[0].CacheWriteTokens != 250 {
		t.Fatalf("TokenByModel[0] = %+v, want claude-sonnet 3 calls 1800/450 (read=800 write=250)", byModel[0])
	}

	breakdown, err := d.TokenBreakdownByTask("42")
	if err != nil {
		t.Fatal(err)
	}
	if len(breakdown) != 4 {
		t.Fatalf("TokenBreakdownByTask(42) got %d buckets, want 4: %+v", len(breakdown), breakdown)
	}

	foundReporter := false
	totalIn, totalOut := 0, 0
	for _, b := range breakdown {
		// Identity check: uncached_input + cache_read + cache_write == input_tokens
		if gotSum := b.UncachedInput + b.CacheReadTokens + b.CacheWriteTokens; gotSum != b.InputTokens {
			t.Fatalf("bucket (%s,%s,%s) violated input identity: uncached(%d)+read(%d)+write(%d)=%d != input(%d)",
				b.Worker, b.CallReason, b.Model, b.UncachedInput, b.CacheReadTokens, b.CacheWriteTokens, gotSum, b.InputTokens)
		}
		ratioSum := b.SysEstRatio + b.ToolsEstRatio + b.MsgEstRatio
		if math.Abs(ratioSum-1.0) > 1e-9 {
			t.Fatalf("bucket (%s,%s,%s) ratio sum = %f, want 1.0", b.Worker, b.CallReason, b.Model, ratioSum)
		}
		if b.Worker == "reporter" && b.CallReason == "trigger_run" {
			foundReporter = true
			if b.UncachedInput != 200 || b.CacheReadTokens != 200 || b.CacheWriteTokens != 100 || b.OutputTokens != 250 {
				t.Fatalf("reporter bucket = %+v, want uncached=200 read=200 write=100 out=250", b)
			}
		}
		totalIn += b.InputTokens
		totalOut += b.OutputTokens
	}
	if !foundReporter {
		t.Fatalf("reporter trigger_run bucket missing from TokenBreakdownByTask: %+v", breakdown)
	}
	if totalIn != 2600 || totalOut != 540 {
		t.Fatalf("breakdown totals = %d/%d, want 2600/540", totalIn, totalOut)
	}
}

func TestLLMUsageMigrateAddsStage0ColumnsToOldTable(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("EnsureLLMUsageTable: %v", err)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.Exec(`ALTER TABLE llm_usage
		DROP COLUMN IF EXISTS call_reason,
		DROP COLUMN IF EXISTS sys_est_tokens,
		DROP COLUMN IF EXISTS tools_est_tokens,
		DROP COLUMN IF EXISTS msg_est_tokens`); err != nil {
		t.Fatalf("simulate pre-Stage-0 table: %v", err)
	}
	if _, err := tx.Exec(llmUsageMigrate); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Re-run to verify idempotency.
	if _, err := tx.Exec(llmUsageMigrate); err != nil {
		t.Fatalf("migrate not idempotent: %v", err)
	}
	for _, col := range []string{"call_reason", "sys_est_tokens", "tools_est_tokens", "msg_est_tokens"} {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name='llm_usage' AND column_name=$1`, col).Scan(&n); err != nil {
			t.Fatalf("inspect %s: %v", col, err)
		}
		if n != 1 {
			t.Fatalf("column %s missing after llmUsageMigrate", col)
		}
	}
}
