package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

func TestReasonHintCoversEveryTerminalReason(t *testing.T) {
	all := []harness.TerminalReason{
		harness.ReasonCompleted, harness.ReasonBlockingLimit, harness.ReasonImageError,
		harness.ReasonModelError, harness.ReasonAbortedStreaming, harness.ReasonAbortedTools,
		harness.ReasonPromptTooLong, harness.ReasonStopHookPrevented, harness.ReasonHookStopped,
		harness.ReasonMaxTurns, harness.ReasonTimeout,
	}
	for _, reason := range all {
		if strings.TrimSpace(reasonHint[reason]) == "" {
			t.Errorf("terminal reason %q has no explanation", reason)
		}
	}
}

func TestAbortCausePropagatesThroughRunContextChain(t *testing.T) {
	type key struct{}
	execCtx, cancelExec := context.WithCancelCause(context.Background())
	workCtx, cancelWork := context.WithCancelCause(execCtx)
	defer cancelWork(nil)
	valued := context.WithValue(workCtx, key{}, "task-1")
	runCtx, cancelRun := context.WithTimeoutCause(valued, time.Hour, AbortRunHardTimeout)
	defer cancelRun()

	cancelExec(AbortPausedByUser)
	code, _, text, ok := AbortReason(runCtx)
	if !ok || code != "paused_by_user" {
		t.Fatalf("code=%q ok=%v, want paused_by_user", code, ok)
	}
	if !strings.Contains(text, "frontier") {
		t.Fatalf("cause detail did not propagate: %q", text)
	}
}

func TestAbortReasonFallbacks(t *testing.T) {
	if _, _, _, ok := AbortReason(context.Background()); ok {
		t.Fatal("live context must not report an abort reason")
	}
	plain, cancel := context.WithCancel(context.Background())
	cancel()
	if code, _, _, ok := AbortReason(plain); !ok || code != "canceled_no_cause" {
		t.Fatalf("code=%q ok=%v, want canceled_no_cause", code, ok)
	}
	timed, cancelTimed := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelTimed()
	<-timed.Done()
	if code, _, _, _ := AbortReason(timed); code != "deadline_exceeded" {
		t.Fatalf("code=%q, want deadline_exceeded", code)
	}
}

func TestTerminalTextAbortedNamesCauseAndHangingTool(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortKilledByPlanner)
	trace := &runTrace{startedAt: time.Now().Add(-90 * time.Second)}
	trace.start("tu_1", "Bash", `{"command":"nmap -p- 10.0.0.1"}`)
	term := &harness.Terminal{
		Reason: harness.ReasonAbortedTools,
		Err:    context.Canceled,
		Turns:  7,
		Usage:  llm.Usage{InputTokens: 1200, OutputTokens: 340},
	}
	summary, detail := terminalText(ctx, term, trace)
	if !strings.Contains(summary, "规划者") || strings.Contains(summary, "\n") {
		t.Fatalf("unexpected summary: %q", summary)
	}
	for _, want := range []string{"killed_by_planner", "aborted_tools", "7 轮", "Bash", "未返回结果", "1200"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q:\n%s", want, detail)
		}
	}
}

func TestTerminalTextDirectContextCancellationKeepsCause(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortChatStoppedByUser)
	summary, detail := terminalText(ctx, &harness.Terminal{Err: context.Canceled}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "用户停止") || !strings.Contains(detail, "chat_stopped_by_user") {
		t.Fatalf("direct context cancellation lost cause: %q\n%s", summary, detail)
	}
	if !strings.Contains(detail, "context_canceled") {
		t.Fatalf("missing synthesized terminal label: %s", detail)
	}
}

func TestTerminalTextAbortedPreservesPartialOutput(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortPausedByUser)
	summary, detail := terminalText(ctx, &harness.Terminal{
		Reason: harness.ReasonAbortedStreaming,
		Text:   "已经生成的半段回答",
	}, &runTrace{startedAt: time.Now()})
	if !strings.Contains(summary, "用户暂停") {
		t.Fatalf("abort summary lost cause: %q", summary)
	}
	if !strings.Contains(detail, "已经生成的半段回答") {
		t.Fatalf("abort detail lost partial output: %s", detail)
	}
}

func TestTerminalTextCompletedToolNotBlamed(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(AbortShutdown)
	trace := &runTrace{startedAt: time.Now()}
	trace.start("tu_1", "Read", `{"path":"/etc/hosts"}`)
	trace.done("tu_1")
	_, detail := terminalText(ctx, &harness.Terminal{Reason: harness.ReasonAbortedStreaming}, trace)
	if strings.Contains(detail, "未返回结果") || !strings.Contains(detail, "已正常返回") {
		t.Fatalf("completed tool was blamed:\n%s", detail)
	}
}

func TestTerminalTextNonAbortReasons(t *testing.T) {
	trace := &runTrace{startedAt: time.Now()}
	summary, _ := terminalText(context.Background(), &harness.Terminal{Reason: harness.ReasonMaxTurns}, trace)
	if !strings.Contains(summary, "运行预算上限") || strings.Contains(summary, "中断") {
		t.Fatalf("unexpected max_turns summary: %q", summary)
	}
	summary, detail := terminalText(context.Background(), &harness.Terminal{
		Reason: harness.ReasonModelError, Err: errors.New("429 rate limited"),
	}, trace)
	if !strings.Contains(summary, "model_error") || !strings.Contains(detail, "429 rate limited") {
		t.Fatalf("model_error detail incomplete: %q\n%s", summary, detail)
	}
}

func TestAbortCausesAreWellFormed(t *testing.T) {
	all := []*AbortCause{
		AbortPausedByUser, AbortPausedByOrchestrator, AbortTaskDeleted, AbortPausedOnReload,
		AbortPlannerStalled, AbortGoalMet, AbortSettleDrainTimeout, AbortKilledByPlanner, AbortWorkPausedByUser,
		AbortWorkCancelledByUser, AbortWorkFinished, AbortPausedRaceGuard,
		AbortChatStoppedByUser, AbortChatPausedWithTask, AbortChatTurnFinished,
		AbortShutdown, AbortRunHardTimeout,
	}
	seen := map[string]bool{}
	for _, abort := range all {
		switch {
		case abort.Code == "" || seen[abort.Code]:
			t.Errorf("missing or duplicate code: %q", abort.Code)
		case abort.Short == "" || utf8.RuneCountInString(abort.Short) > 40:
			t.Errorf("%s has invalid short text: %q", abort.Code, abort.Short)
		case utf8.RuneCountInString(abort.Text) <= utf8.RuneCountInString(abort.Short):
			t.Errorf("%s detail must be longer than short text", abort.Code)
		}
		seen[abort.Code] = true
	}
}

type scriptedSettlementProvider struct {
	turn          int
	toolsSnapshots []string
	lastMessages  [][]llm.Message
}

func (p *scriptedSettlementProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.turn++
	toolsBytes, _ := json.Marshal(req.Tools)
	p.toolsSnapshots = append(p.toolsSnapshots, string(toolsBytes))
	p.lastMessages = append(p.lastMessages, append([]llm.Message(nil), req.Messages...))
	curTurn := p.turn

	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 50}}, nil) {
			return
		}
		switch curTurn {
		case 1:
			// Normal Turn 1 (hits MaxTurns=1 right after tool execution): call Bash (allowed!)
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu_norm_bash", ToolName: "Bash"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"cmd":"id"}`}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: 10}}, nil) {
				return
			}
		case 2:
			// Settlement Turn 1: beginSettlement just appended settlePrompt. Call record_fact (allowed!)
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu_settle_fact", ToolName: "record_fact"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"summary":"写回发现"}`}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: 12}}, nil) {
				return
			}
		case 3:
			// Settlement Turn 2: latest user message in req.Messages is now tool_result from record_fact,
			// NOT settlePrompt! Attempt to call Bash + WebFetch -> both MUST still be blocked by latch!
			if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu_settle_bash", ToolName: "Bash"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"cmd":"curl evil"}`}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use", Usage: llm.Usage{OutputTokens: 11}}, nil) {
				return
			}
		default:
			// Settlement Turn 3: output final wrap-up sentence and finish.
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "已完成写回并收尾。"}, nil) {
				return
			}
			if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 8}}, nil) {
				return
			}
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *scriptedSettlementProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected Complete in streaming test")
}

func TestSettlementPreservesToolSchemasAndLatchesMultiTurnBlock(t *testing.T) {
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

	bashExecCount := 0
	factExecCount := 0
	mockBash := actool.Build(actool.Spec{
		Name:        "Bash",
		Description: "execute shell command",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"cmd": map[string]any{"type": "string"}}},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			bashExecCount++
			return actool.Text("uid=0(root)"), nil
		},
	})
	mockRecordFact := actool.Build(actool.Spec{
		Name:        "record_fact",
		Description: "write exploration fact",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{"summary": map[string]any{"type": "string"}}},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			factExecCount++
			return actool.Text("fact recorded: 101"), nil
		},
	})

	scriptProv := &scriptedSettlementProvider{}
	recProv := llmrec.Wrap(scriptProv, pg, "claude-settle-test", "p-settle", "", "", func() bool { return false })

	opts := agentcore.Options{
		Provider:               recProv,
		SystemPrompt:           []string{"worker static system"},
		DynamicBoundary:        1,
		Tools:                  []actool.CoreTool{mockBash, mockRecordFact},
		PermissionMode:         permission.ModeBypass,
		MaxTurns:               1, // Hit budget after Turn 1 -> enters Settlement!
		Settlement:             wrapupSettlement("worker", nil),
		DisableBackgroundTasks: true,
	}

	s, tracker := newTrackedSessionWithSettlementBlock(opts, workerSettlementBlockedTools)
	defer s.Close()
	defer tracker.CloseAndWait()

	ctx := llmrec.WithWorker(llmrec.WithTaskID(t.Context(), "301"), "worker")
	var blockedBashResult string
	text, reason, err := captureRunTrackedSession(ctx, s, tracker, "开始探测目标", func(a db.Activity) {
		if a.Kind == "tool_result" && a.Tool == "Bash" && a.IsError {
			blockedBashResult = a.Detail
		}
	})
	if err != nil {
		t.Fatalf("captureRunTrackedSession error: %v", err)
	}
	if reason != harness.ReasonMaxTurns {
		t.Fatalf("terminal reason = %q, want %q", reason, harness.ReasonMaxTurns)
	}
	if !strings.Contains(text, "已完成写回并收尾") {
		t.Fatalf("unexpected final text: %q", text)
	}

	// 1. Normal turn + 3 settlement turns = 4 model calls total.
	if len(scriptProv.toolsSnapshots) != 4 {
		t.Fatalf("expected 4 model turns (1 normal + 3 settlement), got %d", len(scriptProv.toolsSnapshots))
	}
	// Assert CompletionRequest.Tools bytes are 100% IDENTICAL across normal turn and ALL settlement turns!
	baseTools := scriptProv.toolsSnapshots[0]
	for i := 1; i < len(scriptProv.toolsSnapshots); i++ {
		if scriptProv.toolsSnapshots[i] != baseTools {
			t.Fatalf("turn %d CompletionRequest.Tools mutated during settlement!\nnormal=%s\nturn%d=%s",
				i+1, baseTools, i+1, scriptProv.toolsSnapshots[i])
		}
	}

	// 2. Multi-turn latch regression:
	// - Bash ran ONCE on normal turn 1, and was BLOCKED on settlement turn 2 (after record_fact succeeded on settlement turn 1)!
	if bashExecCount != 1 {
		t.Fatalf("Bash handler executed %d times; want 1 (normal turn only, blocked on settlement turn 2)", bashExecCount)
	}
	if factExecCount != 1 {
		t.Fatalf("record_fact handler executed %d times; want 1 (allowed during settlement)", factExecCount)
	}
	if !strings.Contains(blockedBashResult, "收尾阶段") {
		t.Fatalf("expected settlement block guidance on turn-2 Bash attempt, got %q", blockedBashResult)
	}
	if !tracker.settling.Load() {
		t.Fatal("tracker.settling latch should remain true at end of run")
	}

	// 3. Verify llm_usage call_reason attribution: 1 normal call + 3 settlement calls!
	breakdown, err := pg.TokenBreakdownByTask("301")
	if err != nil {
		t.Fatal(err)
	}
	byReason := map[string]int{}
	for _, b := range breakdown {
		byReason[b.CallReason] = b.Calls
	}
	if byReason[llmrec.CallReasonNormal] != 1 || byReason[llmrec.CallReasonSettlement] != 3 {
		t.Fatalf("llm_usage call_reason counts = %+v, want normal=1 settlement=3", byReason)
	}
}

func TestFirstLineCapsByRuneNotByte(t *testing.T) {
	if got := firstLine(strings.Repeat("恢复", 10), 5); got != "恢复恢复恢…" {
		t.Fatalf("firstLine split a Unicode character: %q", got)
	}
	if got := firstLine("头\n尾", 100); got != "头" {
		t.Fatalf("firstLine did not stop at newline: %q", got)
	}
}
