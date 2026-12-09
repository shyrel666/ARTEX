package agent

import (
	"context"
	"iter"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// workerSettlementBlockedTools lists execution/network probing tools blocked at
// PreToolUse once a Worker enters Settlement, keeping CompletionRequest.Tools
// 100% unchanged so prompt caches across tools -> system -> messages stay warm.
var workerSettlementBlockedTools = []string{
	"Bash",
	"WebFetch",
	"web_search",
	"shell_open",
	"shell_send",
}

// inflightHookTracker bridges Norma's detached tool goroutines into the session's
// caller lifetime and enforces monotonic Settlement tool gating without mutating
// wire ToolSchemas.
type inflightHookTracker struct {
	inner                   harness.HookRunner
	settling                atomic.Bool
	blockedDuringSettlement map[string]bool
	settlePrompts           map[string]bool

	mu                   sync.Mutex
	closed               bool
	baselineRecorded     bool
	initialSettleMatches int
	wg                   sync.WaitGroup
}

func collectSettlementPrompts(s *harness.Settlement) map[string]bool {
	if s == nil {
		return nil
	}
	out := map[string]bool{}
	if s.Prompt != "" {
		out[s.Prompt] = true
	}
	for _, p := range s.PromptByReason {
		if p != "" {
			out[p] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func settlementBlockedMessage(toolName string) string {
	return "当前已进入收尾阶段（Settlement），禁止调用探测或执行类工具 " + toolName + "。请立即使用 record_fact / insert_assets / report_finding 将已获得的结论写回，随后输出一句话总结并结束。"
}

func newTrackedSession(opts agentcore.Options) (*agentcore.Session, *inflightHookTracker) {
	return newTrackedSessionWithSettlementBlock(opts, nil)
}

func newTrackedSessionWithSettlementBlock(opts agentcore.Options, settlementBlocked []string) (*agentcore.Session, *inflightHookTracker) {
	if len(opts.Tools) > 0 {
		wrapped := make([]actool.CoreTool, len(opts.Tools))
		for i, t := range opts.Tools {
			if _, ok := t.(*guardedTool); ok {
				wrapped[i] = t
			} else {
				wrapped[i] = guardPanic(t)
			}
		}
		opts.Tools = wrapped
	}
	var blockedMap map[string]bool
	if len(settlementBlocked) > 0 {
		blockedMap = make(map[string]bool, len(settlementBlocked))
		for _, name := range settlementBlocked {
			if name != "" {
				blockedMap[name] = true
			}
		}
	}
	tracker := &inflightHookTracker{
		inner:                   opts.Hooks,
		blockedDuringSettlement: blockedMap,
		settlePrompts:           collectSettlementPrompts(opts.Settlement),
	}
	if len(tracker.settlePrompts) > 0 {
		streamFn := opts.Deps.CallModel
		if streamFn == nil && opts.Provider != nil {
			streamFn = opts.Provider.Stream
		}
		completeFn := opts.Deps.CallModelSync
		if completeFn == nil && opts.Provider != nil {
			completeFn = opts.Provider.Complete
		}
		if streamFn != nil {
			opts.Deps.CallModel = func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
				ctx = tracker.observeModelRequest(ctx, req)
				return streamFn(ctx, req)
			}
		}
		if completeFn != nil {
			opts.Deps.CallModelSync = func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				ctx = tracker.observeModelRequest(ctx, req)
				return completeFn(ctx, req)
			}
		}
	}
	opts.Hooks = tracker
	return agentcore.NewSession(opts), tracker
}

func (h *inflightHookTracker) countSettlePromptMessages(msgs []llm.Message) int {
	if len(h.settlePrompts) == 0 {
		return 0
	}
	n := 0
	for _, m := range msgs {
		if m.Role != llm.RoleUser || len(m.Content) != 1 || m.Content[0].Type != llm.BlockText {
			continue
		}
		if h.settlePrompts[m.Content[0].Text] {
			n++
		}
	}
	return n
}

func (h *inflightHookTracker) resetPromptBaseline() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.baselineRecorded = false
	h.initialSettleMatches = 0
	h.mu.Unlock()
}

// observeModelRequest detects when norma's beginSettlement injects the wrap-up
// user message and permanently latches h.settling = true (never resetting to
// false on subsequent tool-result wrap-up turns), while tagging llm_usage with
// call_reason="settlement".
func (h *inflightHookTracker) observeModelRequest(ctx context.Context, req llm.CompletionRequest) context.Context {
	if h == nil || len(h.settlePrompts) == 0 {
		return ctx
	}
	if !h.settling.Load() {
		curMatches := h.countSettlePromptMessages(req.Messages)
		h.mu.Lock()
		if !h.baselineRecorded {
			h.baselineRecorded = true
			h.initialSettleMatches = curMatches
		} else if curMatches > h.initialSettleMatches {
			h.settling.Store(true)
		}
		h.mu.Unlock()
	}
	if h.settling.Load() {
		ctx = llmrec.WithCallReason(ctx, llmrec.CallReasonSettlement)
	}
	return ctx
}

func (h *inflightHookTracker) PreToolUse(ctx context.Context, name string, input []byte) (block bool, message string, updated []byte) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return true, "工作已取消，平台安全管控阻止执行", nil
	}
	h.wg.Add(1)
	h.mu.Unlock()

	keepForTool := false
	defer func() {
		if !keepForTool {
			h.wg.Done()
		}
	}()
	if h.settling.Load() && h.blockedDuringSettlement[name] {
		return true, settlementBlockedMessage(name), nil
	}
	if h.inner != nil {
		block, message, updated = h.inner.PreToolUse(ctx, name, input)
		if block {
			return true, message, updated
		}
	}
	if ctx.Err() != nil {
		return true, "工作已取消，平台安全管控阻止执行", nil
	}
	keepForTool = true
	return false, message, updated
}

func (h *inflightHookTracker) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	defer h.wg.Done()
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *inflightHookTracker) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

func (h *inflightHookTracker) CloseAndWait() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.wg.Wait()
}

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx = intercept.WithToolSchemas(ctx, opts.Tools)
	s, tracker := newTrackedSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	defer tracker.CloseAndWait()
	return captureRunTrackedSession(ctx, s, tracker, input, emit)
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	return captureRunTrackedSession(ctx, s, nil, input, emit)
}

func captureRunTrackedSession(ctx context.Context, s *agentcore.Session, tracker *inflightHookTracker, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	tracker.resetPromptBaseline()
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	promptCtx, cancelPrompt := context.WithCancelCause(ctx)
	defer func() {
		cause := context.Cause(ctx)
		if cause == nil {
			cause = AbortWorkFinished
		}
		cancelPrompt(cause)
		tracker.CloseAndWait()
	}()
	var reason harness.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if emit != nil {
			emit(r)
		}
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.Usage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(promptCtx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &harness.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return finalText, reason, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "执行出错: " + err.Error(), Detail: err.Error()}, lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case harness.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case harness.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			lastTool.done(ev.ToolResult.ToolUseID)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: toolNames[ev.ToolResult.ToolUseID], ToolUseID: ev.ToolResult.ToolUseID,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
		case harness.KindText:
			addDelta("text", ev.Text)
		case harness.KindThinking:
			addDelta("thinking", ev.Text)
		case harness.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
			}
		case harness.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != harness.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Reason == harness.ReasonAbortedTools || ev.Terminal.Reason == harness.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				rec(db.Activity{Kind: "result", IsError: ev.Terminal.Err != nil,
					Summary: firstLine(sum, 400), Detail: detail,
					InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
					CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
