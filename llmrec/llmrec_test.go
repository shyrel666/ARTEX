package llmrec

import (
	"context"
	"database/sql"
	"iter"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("exp7-main"); taskID != "7" || worker != "mainagent" {
		t.Fatalf("exp7-main should normalize to mainagent, got (%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("exp7-main-s3"); taskID != "7" || worker != "mainagent" {
		t.Fatalf("exp7-main-s3 should normalize to mainagent, got (%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("exp7-compactor"); taskID != "7" || worker != "compactor" {
		t.Fatalf("exp7-compactor parse=(%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestConversationRecordingsRemainDeletable(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE llm_records (id INTEGER PRIMARY KEY, model, profile_name, session_id, task_id, worker,
 latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error,
 request_body, response_body, raw_request, raw_response);
CREATE TABLE llm_usage (task_id, exploration_id, worker, call_reason, model, profile_name, latency_ms,
 input_tokens, output_tokens, cache_read, cache_write, sys_est_tokens, tools_est_tokens, msg_est_tokens, status);`); err != nil {
		t.Fatal(err)
	}
	pg := &db.DB{DB: conn}
	rec := Wrap(meteredStreamProvider{}, pg, "model", "profile", "", "", nil)
	ctx := transcript.WithSessionID(t.Context(), "exp0-btw-conversation")
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("question")}}
	for _, err := range rec.Stream(ctx, req) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := rec.Complete(ctx, req); err != nil {
		t.Fatal(err)
	}
	groups, err := pg.LLMTasks()
	if err != nil || len(groups) != 1 || groups[0] != (db.LLMTask{TaskID: "0", Count: 2}) {
		t.Fatalf("deletion groups = %+v, error = %v", groups, err)
	}
	if n, err := pg.DeleteLLMRecords("0"); err != nil || n != 2 {
		t.Fatalf("deleted %d recordings, error = %v", n, err)
	}
	var calls, assigned int
	if err := pg.QueryRow("SELECT count(*), count(task_id) FROM llm_usage").Scan(&calls, &assigned); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || assigned != 0 {
		t.Fatalf("usage ledger has %d calls, %d assigned to a task", calls, assigned)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated ARTEX_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}

func TestStreamAndCompleteRecordCallReasonAndEstimates(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE llm_usage (
    task_id TEXT, exploration_id INTEGER, worker TEXT, call_reason TEXT, model TEXT, profile_name TEXT,
    latency_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER, cache_write INTEGER,
    sys_est_tokens INTEGER, tools_est_tokens INTEGER, msg_est_tokens INTEGER, status TEXT
)`); err != nil {
		t.Fatal(err)
	}
	pg := &db.DB{DB: conn}
	rec := Wrap(meteredStreamProvider{}, pg, "claude-test", "prof-a", "", "", func() bool { return false })

	req := llm.CompletionRequest{
		System: []string{"You are a penetration testing reporter agent."},
		Tools: []llm.ToolSchema{{
			Name:        "get_finding_traffic",
			Description: "Load bound HTTP traffic proof for a finding.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"finding_id": map[string]any{"type": "integer"}}},
		}},
		Messages: []llm.Message{llm.UserText("Verify and format finding #18.")},
	}

	// 1) Streaming path with explicit reporter + trigger_run context
	streamCtx := WithCallReason(WithWorker(WithTaskID(t.Context(), "55"), "reporter"), CallReasonTriggerRun)
	for _, err := range rec.Stream(streamCtx, req) {
		if err != nil {
			t.Fatal(err)
		}
	}

	// 2) Non-streaming Complete path (Stream=false) with judge + intercept_judge context
	completeCtx := WithCallReason(WithWorker(WithTaskID(t.Context(), "55"), "judge"), CallReasonInterceptJudge)
	if _, _, _, err := rec.Complete(completeCtx, req); err != nil {
		t.Fatal(err)
	}

	breakdown, err := pg.TokenBreakdownByTask("55")
	if err != nil {
		t.Fatal(err)
	}
	if len(breakdown) != 2 {
		t.Fatalf("TokenBreakdownByTask(55) = %+v, want 2 buckets", breakdown)
	}
	byLane := map[string]db.TaskTokenBreakdown{}
	for _, b := range breakdown {
		byLane[b.Worker] = b
		if b.SysEstTokens <= 0 || b.ToolsEstTokens <= 0 || b.MsgEstTokens <= 0 {
			t.Fatalf("lane %s missing component estimates: %+v", b.Worker, b)
		}
	}
	if r := byLane["reporter"]; r.CallReason != CallReasonTriggerRun || r.InputTokens != 23 || r.OutputTokens != 5 {
		t.Fatalf("reporter stream bucket = %+v", r)
	}
	if j := byLane["judge"]; j.CallReason != CallReasonInterceptJudge || j.InputTokens != 7 || j.OutputTokens != 3 {
		t.Fatalf("judge non-stream bucket = %+v", j)
	}
}
