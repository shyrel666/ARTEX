package server

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	_ "modernc.org/sqlite"
)

// A long task goal repeated per event was the dominant bloat. These tests pin the
// fix: the task-context header (description + goal) is rendered ONCE per task, no
// matter how many same-task fires are merged.

const longGoal = "拿到题目 f2-05 的受保护 flag 并通过 submit_flag 提交；本题密文已高度收敛，flag 只能由二进制内嵌数据派生……" // 代表那段几千字的继承事实

func sameTaskFires(n int) []triggeredRun {
	items := make([]triggeredRun, n)
	for i := range items {
		items[i] = triggeredRun{
			agentKey: "tec_benchmark", taskID: 72, taskDesc: "f2-05 逆向", taskGoal: longGoal,
			message: "【本次由工具调用触发】\n工具: submit_flag\n入参: {...}\n返回: {correct:false}", mergeable: true,
		}
	}
	return items
}

func TestMergeAllRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeAllRuns(sameTaskFires(39))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a merged-all run, got %d", got)
	}
	if strings.Count(out.message, "── 触发 ") < 1 || !strings.Contains(out.message, "触发 39") {
		t.Fatalf("all 39 event bodies should be present: %q", out.message)
	}
	// A merged run embeds its header inline, so finalTriggerMessage must not re-add it.
	if out.taskDesc != "" || out.taskGoal != "" {
		t.Fatalf("merged run must clear taskDesc/taskGoal to avoid a duplicate header")
	}
	if finalTriggerMessage(out) != out.message {
		t.Fatalf("finalTriggerMessage must not prepend another header for a merged run")
	}
}

func TestMergeAllRunsGroupsInterleavedTasks(t *testing.T) {
	// Fires from two tasks arriving interleaved (A,B,A,B) must still carry each
	// task's context exactly once — grouping, not per-event repetition.
	mk := func(id int64, goal string) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: id, taskDesc: "d", taskGoal: goal, message: "body", mergeable: true}
	}
	out := mergeAllRuns([]triggeredRun{mk(1, "GOAL_A"), mk(2, "GOAL_B"), mk(1, "GOAL_A"), mk(2, "GOAL_B")})
	if got := strings.Count(out.message, "GOAL_A"); got != 1 {
		t.Fatalf("task #1 goal should appear once despite interleaving, got %d", got)
	}
	if got := strings.Count(out.message, "GOAL_B"); got != 1 {
		t.Fatalf("task #2 goal should appear once despite interleaving, got %d", got)
	}
	if !strings.Contains(out.message, "共 2 个任务") {
		t.Fatalf("header should report 2 tasks: %q", out.message)
	}
	if got := strings.Count(out.message, "── 触发 "); got != 4 {
		t.Fatalf("all 4 event bodies should be present, got %d", got)
	}
}

func TestMergeTriggeredRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeTriggeredRuns(sameTaskFires(5))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a by-task merge, got %d", got)
	}
}

func TestFinalTriggerMessageSingleFirePrependsHeaderOnce(t *testing.T) {
	item := sameTaskFires(1)[0]
	msg := finalTriggerMessage(item)
	if got := strings.Count(msg, longGoal); got != 1 {
		t.Fatalf("single fire should carry the task goal exactly once, got %d", got)
	}
	if !strings.HasPrefix(msg, "【任务 #72") {
		t.Fatalf("single fire should be prefixed with the task-context header: %q", msg)
	}
}

func TestTaskContextHeaderEmptyForIntervalFire(t *testing.T) {
	if h := taskContextHeader(0, "", ""); h != "" {
		t.Fatalf("interval/none trigger (no task) must produce no header, got %q", h)
	}
	// An interval fire's message must pass through untouched.
	item := triggeredRun{message: "定时触发正文"}
	if finalTriggerMessage(item) != "定时触发正文" {
		t.Fatalf("interval fire message must pass through unchanged")
	}
}

func TestTaskContextHeaderTruncatesLongGoal(t *testing.T) {
	huge := strings.Repeat("很", 5000)
	h := taskContextHeader(72, "d", huge)
	if len([]rune(h)) > 800 { // 200 desc + 500 goal + 截断标记/装饰，远小于 5000
		t.Fatalf("header should be bounded even for a huge goal, got %d runes", len([]rune(h)))
	}
}

type transientCompleteProvider struct {
	calls int
}

func (p *transientCompleteProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *transientCompleteProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.calls == 1 {
		return llm.Message{}, "", llm.Usage{InputTokens: 10}, errors.New("HTTP 503 service unavailable")
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("ok")},
	}, "end_turn", llm.Usage{InputTokens: 60, CacheReadTokens: 15, CacheWriteTokens: 5, OutputTokens: 12}, nil
}

func TestTriggeredRunContextAndTaskLLMRetryAttribution(t *testing.T) {
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE llm_usage (
    task_id TEXT, exploration_id INTEGER, worker TEXT, call_reason TEXT, model TEXT, profile_name TEXT,
    latency_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER,
    cache_write INTEGER, sys_est_tokens INTEGER, tools_est_tokens INTEGER, msg_est_tokens INTEGER, status TEXT
)`); err != nil {
		t.Fatal(err)
	}
	pg := &db.DB{DB: conn}

	tp := &transientCompleteProvider{}
	rec := llmrec.Wrap(tp, pg, "claude-s0-server", "prof-s0", "", "", func() bool { return false })

	req := llm.CompletionRequest{
		System:   []string{"Reporter static prompt"},
		Messages: []llm.Message{llm.UserText("Format finding #9")},
	}

	// 1) Triggered reporter context attribution (report_finding -> reporter)
	repCtx := triggeredRunContext(t.Context(), triggeredRun{
		agentKey: "reporter",
		taskID:   777,
		message:  "Format finding #9",
	})
	// Second call on tp succeeds directly after we prime or use a second call.
	// First, test completeTaskLLM same-provider retry on worker lane (attempt 0 fails -> normal, attempt 1 succeeds -> model_error_retry).
	workerCtx := llmrec.WithWorker(llmrec.WithTaskID(t.Context(), "777"), "worker")
	_, _, _, err = completeTaskLLM(workerCtx, "777", req, taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			return taskLLMSelection{
				provider: rec,
				retry:    agent.RetryConfig{ConnectAttempts: 1, ConnectInterval: time.Millisecond},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("completeTaskLLM retry failed: %v", err)
	}

	// Now run triggered reporter call on the same task 777.
	if _, _, _, err := rec.Complete(repCtx, req); err != nil {
		t.Fatalf("reporter Complete: %v", err)
	}

	byModel, err := pg.TokenByModel("777")
	if err != nil {
		t.Fatal(err)
	}
	if len(byModel) != 1 || byModel[0].Calls != 3 || byModel[0].InputTokens != 130 || byModel[0].OutputTokens != 24 {
		t.Fatalf("TokenByModel(777) = %+v, want 3 calls, 130 in, 24 out", byModel)
	}

	breakdown, err := pg.TokenBreakdownByTask("777")
	if err != nil {
		t.Fatal(err)
	}
	if len(breakdown) != 3 {
		t.Fatalf("TokenBreakdownByTask(777) = %+v, want 3 buckets", breakdown)
	}
	buckets := map[string]db.TaskTokenBreakdown{}
	for _, b := range breakdown {
		if b.UncachedInput+b.CacheReadTokens+b.CacheWriteTokens != b.InputTokens {
			t.Fatalf("input identity failed: %+v", b)
		}
		buckets[b.Worker+"/"+b.CallReason] = b
	}
	if r, ok := buckets["reporter/trigger_run"]; !ok || r.UncachedInput != 40 || r.CacheReadTokens != 15 || r.CacheWriteTokens != 5 {
		t.Fatalf("missing or wrong reporter/trigger_run bucket: %+v", buckets)
	}
	if wRetry, ok := buckets["worker/model_error_retry"]; !ok || wRetry.Calls != 1 || wRetry.InputTokens != 60 {
		t.Fatalf("missing or wrong worker/model_error_retry bucket: %+v", buckets)
	}
	if wNorm, ok := buckets["worker/normal"]; !ok || wNorm.Calls != 1 || wNorm.InputTokens != 10 {
		t.Fatalf("missing or wrong worker/normal failed-attempt bucket: %+v", buckets)
	}
}

func TestRunTriggeredRunAttributesReporterUsageToTask(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	defer s.Close()

	if err := m.pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_rep","usage":{"input_tokens":40,"output_tokens":1,"cache_read_input_tokens":15,"cache_creation_input_tokens":5}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"漏洞报告已核实落库"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
		``,
	}, "\r\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sse)
	}))
	defer srv.Close()

	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: "stage0-reporter-prof", Format: "anthropic", Model: "claude-reporter-test",
		APIKey: "sk-test", BaseURL: srv.URL, Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetActiveProfile(profID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE COALESCE(task_id,'')='777'`)
		_, _ = m.pg.Exec(`UPDATE llm_profiles SET is_default=false WHERE id=$1`, profID)
		_ = m.pg.DeleteProfile(profID)
	})
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()

	s.runTriggeredRun(triggeredRun{
		agentKey:  "reporter",
		title:     "finding 触发 · task#777",
		message:   "请核实并整理 finding #1 的报告证据",
		taskID:    777,
		taskDesc:  "综合靶场渗透",
		taskGoal:  "检出高危漏洞",
		mergeable: true,
	})

	byModel, err := m.pg.TokenByModel("777")
	if err != nil {
		t.Fatal(err)
	}
	if len(byModel) != 1 || byModel[0].Model != "claude-reporter-test" ||
		byModel[0].InputTokens != 60 || byModel[0].OutputTokens != 12 ||
		byModel[0].CacheReadTokens != 15 || byModel[0].CacheWriteTokens != 5 {
		t.Fatalf("TokenByModel(777) = %+v, want 1 row with 60/12 (read=15 write=5)", byModel)
	}

	breakdown, err := m.pg.TokenBreakdownByTask("777")
	if err != nil {
		t.Fatal(err)
	}
	if len(breakdown) != 1 {
		t.Fatalf("TokenBreakdownByTask(777) = %+v, want 1 bucket", breakdown)
	}
	b := breakdown[0]
	if b.Worker != "reporter" || b.CallReason != llmrec.CallReasonTriggerRun ||
		b.UncachedInput != 40 || b.CacheReadTokens != 15 || b.CacheWriteTokens != 5 ||
		b.UncachedInput+b.CacheReadTokens+b.CacheWriteTokens != b.InputTokens ||
		b.SysEstTokens <= 0 || b.MsgEstTokens <= 0 {
		t.Fatalf("unexpected reporter breakdown: %+v", b)
	}
}
