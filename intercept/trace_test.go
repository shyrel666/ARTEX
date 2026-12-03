package intercept

import (
	"context"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestTraceExactCorrelationAndSnapshot(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "save report", []db.InterceptContextEntry{{Kind: "user", Text: "prior message"}})
	trace.Start("call-a", "Write", []byte(`{"path":"a","n":12345678901234567890}`))
	trace.Append(db.InterceptContextEntry{Kind: "text", Text: "later context"})
	callCtx := WithCall(ctx, "Write", []byte(`{ "n":12345678901234567890, "path":"a" }`))
	// "pending" (the ask path) keeps the full snapshot; see TestAuditAllowDropsSnapshot
	// for why a routine allow does not.
	a := auditFor(callCtx, Decision{Action: "ask"}, nil, "pending")
	if a.Correlation != "exact" || a.ToolUseID != "call-a" || len(a.Context) != 1 || a.Context[0].Text != "prior message" {
		t.Fatalf("wrong snapshot: %+v", a)
	}
	var got string
	trace.bind(callCtx.Value(callKey{}).(callContext).call, func(status, output string, cut bool) { got = status + ":" + output })
	trace.Complete("different-call", "wrong", false)
	if got != "" {
		t.Fatal("unrelated result attached")
	}
	trace.Complete("call-a", "written", false)
	trace.Finish()
	if got != "succeeded:written" {
		t.Fatalf("result %q", got)
	}
}

// A rule allow is logged for auditability but must not carry the replay
// snapshot: with the fallback judge on those rows are emitted per tool call, and
// keeping 24×8KiB of context plus a 32KiB prompt each would put hundreds of MB
// into intercept_pending (and from there into the task archive). Decision
// metadata and correlation must survive so the execution result still binds.
func TestAuditAllowDropsSnapshot(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "a long user prompt", []db.InterceptContextEntry{{Kind: "user", Text: "prior message"}})
	input := []byte(`{"path":"a"}`)
	trace.Start("call-a", "Write", input)
	a := auditFor(WithCall(ctx, "Write", input), Decision{Action: "allow", RuleName: "auto"}, input, "allowed")
	if a.UserMessage != "" || a.UserTruncated || a.Context != nil || a.ContextTruncated {
		t.Fatalf("allow kept the replay snapshot: %+v", a)
	}
	if a.Correlation != "exact" || a.ToolUseID != "call-a" || a.EffectiveAction != "allow" ||
		a.ExecutionStatus != "awaiting_result" || a.RuleName != "auto" || a.InputDigest == "" {
		t.Fatalf("allow lost decision metadata: %+v", a)
	}

	// A denial is rare and worth the full context, so it keeps its snapshot.
	denied := []byte(`{"path":"b"}`)
	trace.Start("call-b", "Write", denied)
	d := auditFor(WithCall(ctx, "Write", denied), Decision{Action: "deny"}, denied, "denied")
	if len(d.Context) == 0 || d.Context[0].Text != "prior message" || d.UserMessage == "" {
		t.Fatalf("deny lost the snapshot: %+v", d)
	}
}

func TestTraceIdenticalParallelCallsAreNeverGuessed(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "test", nil)
	input := []byte(`{"command":"pwd"}`)
	trace.Start("first", "Bash", input)
	trace.Start("second", "Bash", input)
	for range 2 {
		a := auditFor(WithCall(ctx, "Bash", input), Decision{}, input, "pending")
		if a.Correlation != "ambiguous" || a.ToolUseID != "" {
			t.Fatalf("guessed identity: %+v", a)
		}
	}
	trace.Complete("first", "first-result", false)
	a := auditFor(WithCall(ctx, "Bash", input), Decision{}, input, "pending")
	if a.Correlation != "ambiguous" {
		t.Fatal("ambiguity must survive the other call completing")
	}
}

func TestTraceSequentialIdenticalCallsAndRunIsolation(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "test", nil)
	input := []byte(`{}`)
	trace.Start("a", "Read", input)
	a := auditFor(WithCall(ctx, "Read", input), Decision{}, input, "pending")
	trace.Start("b", "Read", input)
	b := auditFor(WithCall(ctx, "Read", input), Decision{}, input, "pending")
	other, next := WithTrace(context.Background(), "next run", nil)
	next.Start("a", "Read", input)
	c := auditFor(WithCall(other, "Read", input), Decision{}, input, "pending")
	if a.ToolUseID != "a" || b.ToolUseID != "b" || a.RunID == c.RunID {
		t.Fatal("run or call identities overlap")
	}
}

func TestTraceBoundsAndMissingResult(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), strings.Repeat("中文", promptLimit), nil)
	for range contextLimit + 5 {
		trace.Append(db.InterceptContextEntry{Kind: "text", Text: strings.Repeat("中", entryLimit)})
	}
	trace.Start("a", "Read", []byte(`{}`))
	callCtx := WithCall(ctx, "Read", []byte(`{}`))
	a := auditFor(callCtx, Decision{}, nil, "pending")
	if !a.UserTruncated || !a.ContextTruncated || len(a.Context) != contextLimit || !utf8.ValidString(a.UserMessage) {
		t.Fatal("unbounded/invalid snapshot")
	}
	for _, e := range a.Context {
		if len(e.Text) > entryLimit || !utf8.ValidString(e.Text) {
			t.Fatal("invalid entry bound")
		}
	}
	got := ""
	trace.bind(callCtx.Value(callKey{}).(callContext).call, func(status, _ string, _ bool) { got = status })
	trace.Finish()
	if got != "unknown" {
		t.Fatalf("missing result presented as %q", got)
	}
}

func TestTraceCancelsInterruptedReviewAndCompletesLateBinding(t *testing.T) {
	ctx, trace := WithTrace(t.Context(), "test", nil)
	t.Cleanup(trace.Finish)
	input := []byte(`{"path":"notes.txt"}`)
	trace.Start("call", "Read", input)
	callCtx := WithCall(ctx, "Read", input)
	trace.Complete("call", "tool execution interrupted", true)
	if callCtx.Err() == nil {
		t.Fatal("interrupted call still has a live approval context")
	}
	got := ""
	trace.bind(callCtx.Value(callKey{}).(callContext).call, func(status, _ string, _ bool) { got = status })
	if got != "unknown" {
		t.Fatalf("late audit binding got %q", got)
	}
	trace.Start("late", "Read", input)
	trace.Complete("late", "tool execution interrupted", true)
	if WithCall(ctx, "Read", input).Err() == nil {
		t.Fatal("late tool hook can still start a review")
	}
}

func TestTraceDrainsLateHooksWithoutClaimingLiveCalls(t *testing.T) {
	ctx, trace := WithTrace(t.Context(), "test", nil)
	defer trace.Finish()
	input := []byte("{}")
	for _, id := range []string{"late-1", "late-2"} {
		trace.Start(id, "Read", input)
		trace.Complete(id, "tool execution interrupted", true)
	}

	trace.Start("overlap", "Read", input)
	hook := WithCall(ctx, "Read", input)
	if hook.Err() == nil || hook.Value(callKey{}).(callContext).audit.Correlation != "ambiguous" {
		t.Fatal("a hook overlapping an interruption must not be authorized or bound")
	}
	trace.Complete("overlap", "blocked", true)

	for range 2 {
		if WithCall(ctx, "Read", input).Err() == nil {
			t.Fatal("late hook must be denied")
		}
	}

	trace.Start("fresh", "Read", input)
	hook = WithCall(ctx, "Read", input)
	if hook.Err() != nil || hook.Value(callKey{}).(callContext).audit.ToolUseID != "fresh" {
		t.Fatal("fresh call after all late hooks drained must correlate normally")
	}
}

func TestTraceDelayedInterruptedHookCannotClaimSubsequentRetry(t *testing.T) {
	ctx, trace := WithTrace(t.Context(), "test", nil)
	defer trace.Finish()
	input := []byte(`{"path":"notes.txt"}`)

	// An interrupted call whose PreToolUse goroutine has not exited yet.
	trace.Start("old", "Read", input)
	trace.Complete("old", "tool execution interrupted", true)

	// retry-1 starts, gets blocked, and finishes while old's hook is still delayed.
	trace.Start("retry-1", "Read", input)
	first := WithCall(ctx, "Read", input)
	if first.Err() == nil || context.Cause(first) != ErrInterruptedCallAmbiguous {
		t.Fatalf("retry-1 hook = %v (%v), want ambiguous cancel", first.Err(), context.Cause(first))
	}
	trace.Complete("retry-1", "Blocked by hook", true)

	// retry-2 appears before old's delayed hook arrives: old must NOT claim retry-2.
	trace.Start("retry-2", "Read", input)
	delayedOld := WithCall(ctx, "Read", input)
	if delayedOld.Err() == nil || context.Cause(delayedOld) != ErrInterruptedCallAmbiguous {
		t.Fatalf("delayed old hook during retry-2 = %v (%v), want ambiguous cancel", delayedOld.Err(), context.Cause(delayedOld))
	}
	if a := delayedOld.Value(callKey{}).(callContext).audit; a.Correlation != "ambiguous" || a.ToolUseID != "" {
		t.Fatalf("delayed old hook bound to retry-2: %+v", a)
	}

	// retry-2's own hook also stays blocked; now 3 hooks arrived for 2 retries,
	// proving old's hook has drained.
	retry2Hook := WithCall(ctx, "Read", input)
	if retry2Hook.Err() == nil || context.Cause(retry2Hook) != ErrInterruptedCallAmbiguous {
		t.Fatalf("retry-2 hook = %v (%v), want ambiguous cancel", retry2Hook.Err(), context.Cause(retry2Hook))
	}
	trace.Complete("retry-2", "Blocked by hook", true)

	// Once old has provably drained, retry-3 correlates normally.
	trace.Start("retry-3", "Read", input)
	live := WithCall(ctx, "Read", input)
	if live.Err() != nil || live.Value(callKey{}).(callContext).audit.ToolUseID != "retry-3" {
		t.Fatalf("retry-3 after drain failed: err=%v audit=%+v", live.Err(), live.Value(callKey{}).(callContext).audit)
	}
	trace.Complete("retry-3", "ok", false)
}

func TestTraceUnobservedInterruptionRemainsBlockedUntilDrained(t *testing.T) {
	ctx, trace := WithTrace(t.Context(), "test", nil)
	defer trace.Finish()
	input := []byte(`{"path":"notes.txt"}`)

	trace.Start("old", "Read", input)
	trace.Complete("old", "tool execution interrupted", true)

	// As long as only one hook arrives per retry, old's hook might still be in flight.
	for _, id := range []string{"retry-1", "retry-2"} {
		trace.Start(id, "Read", input)
		hook := WithCall(ctx, "Read", input)
		if hook.Err() == nil || context.Cause(hook) != ErrInterruptedCallAmbiguous {
			t.Fatalf("%s hook = %v (%v), want ambiguous cancel", id, hook.Err(), context.Cause(hook))
		}
		trace.Complete(id, "Blocked by hook", true)
	}

	// Once old's late hook arrives with no live candidate, it drains the pending count.
	if orphaned := WithCall(ctx, "Read", input); orphaned.Err() == nil || context.Cause(orphaned) != context.Canceled {
		t.Fatalf("orphaned late hook = %v (%v), want context.Canceled", orphaned.Err(), context.Cause(orphaned))
	}

	trace.Start("retry-3", "Read", input)
	live := WithCall(ctx, "Read", input)
	if live.Err() != nil || live.Value(callKey{}).(callContext).audit.ToolUseID != "retry-3" {
		t.Fatalf("retry-3 after orphaned drain failed: err=%v audit=%+v", live.Err(), live.Value(callKey{}).(callContext).audit)
	}
	trace.Complete("retry-3", "ok", false)
}

func TestTraceConcurrentDistinctCalls(t *testing.T) {
	ctx, trace := WithTrace(context.Background(), "test", nil)
	var wg sync.WaitGroup
	for _, id := range []string{"a", "b", "c", "d"} {
		wg.Go(func() {
			input := []byte(`{"path":"` + id + `"}`)
			trace.Start(id, "Read", input)
			a := auditFor(WithCall(ctx, "Read", input), Decision{}, input, "allowed")
			if a.ToolUseID != id {
				t.Errorf("got %s for %s", a.ToolUseID, id)
			}
			trace.Complete(id, "ok", false)
		})
	}
	wg.Wait()
}
