package intercept

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	contextLimit = 24
	entryLimit   = 8 * 1024
	promptLimit  = 32 * 1024
	outputLimit  = 64 * 1024
)

// ErrInterruptedCallAmbiguous means the SDK cannot identify which of two
// overlapping calls owns a pre-tool hook after an interruption.
var ErrInterruptedCallAmbiguous = errors.New("无法区分已中断的工具调用与参数相同的新调用")

type traceKey struct{}
type callKey struct{}
type completion func(status, output string, truncated bool)

type traceResult struct {
	status, output string
	truncated      bool
}

type callContext struct {
	audit  db.InterceptAudit
	call   *tracedCall
	review *hookReview
}

type hookReview struct {
	cancel     context.CancelFunc
	candidates []*tracedCall
	approvalID int64
}

type tracedCall struct {
	key         string
	audit       db.InterceptAudit
	claimed     bool
	ambiguous   bool
	cancel      context.CancelFunc
	onInterrupt map[*hookReview]bool
	group       *hookGroup
	complete    completion
	result      *traceResult
}

// Calls of one fingerprint share a group until all their hooks are observed.
// A synthetic result can arrive before its hook.
type hookGroup struct {
	unseen, live int
	interrupted  bool
}

// Trace belongs to ONE Prompt invocation. SDK v0.4.3 hooks omit the tool ID;
// correlate only when exactly one outstanding event has matching input. Never
// guess between simultaneous identical requests, even when results arrive FIFO.
type Trace struct {
	mu      sync.Mutex
	runID   string
	user    string
	userCut bool
	entries []db.InterceptContextEntry
	cut     bool
	calls   map[string]*tracedCall
	cancel  context.CancelFunc
	// Track interrupted calls whose SDK hook may still arrive, by fingerprint.
	groups map[string]*hookGroup
}

func WithTrace(ctx context.Context, user string, prior []db.InterceptContextEntry) (context.Context, *Trace) {
	ctx, cancel := context.WithCancel(ctx)
	t := &Trace{runID: rand.Text(), calls: make(map[string]*tracedCall), cancel: cancel}
	t.user, t.userCut = bounded(user, promptLimit)
	for _, e := range prior {
		t.append(e)
	}
	return context.WithValue(ctx, traceKey{}, t), t
}

func (t *Trace) append(e db.InterceptContextEntry) {
	var cut bool
	e.Text, cut = bounded(e.Text, entryLimit)
	e.Truncated = e.Truncated || cut
	t.cut = t.cut || e.Truncated
	t.entries = append(t.entries, e)
	if len(t.entries) > contextLimit {
		t.entries = append([]db.InterceptContextEntry(nil), t.entries[len(t.entries)-contextLimit:]...)
		t.cut = true
	}
}

func (t *Trace) Append(e db.InterceptContextEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.append(e)
}

func (t *Trace) Start(id, tool string, input []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	digest := digestInput(input)
	key := tool + ":" + digest
	if t.groups == nil {
		t.groups = make(map[string]*hookGroup)
	}
	group := t.groups[key]
	if group == nil {
		group = &hookGroup{}
		t.groups[key] = group
	}
	group.unseen++
	group.live++
	t.calls[id] = &tracedCall{key: key, group: group, audit: db.InterceptAudit{
		RunID: t.runID, ToolUseID: id, ExecutionTool: tool, Correlation: "exact", InputDigest: digest,
		UserMessage: t.user, UserTruncated: t.userCut, CapturedAt: time.Now().UTC(),
		Context: append([]db.InterceptContextEntry{}, t.entries...), ContextTruncated: t.cut,
	}}
	t.append(db.InterceptContextEntry{Kind: "tool_use", Tool: tool, ToolUseID: id, Text: string(input)})
}

// WithCall claims the event before model review starts, so subsequent tools
// cannot change this approval's context while the judge is running.
func WithCall(ctx context.Context, tool string, input []byte) context.Context {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	a := db.InterceptAudit{Correlation: "unavailable", InputDigest: digestInput(input), CapturedAt: time.Now().UTC()}
	var call *tracedCall
	review := &hookReview{}
	if t != nil {
		key := tool + ":" + a.InputDigest
		t.mu.Lock()
		group := t.groups[key]
		var candidates []*tracedCall
		for _, c := range t.calls {
			if !c.claimed && c.key == key && (group == nil || c.group == group) {
				candidates = append(candidates, c)
			}
		}
		interrupted := group != nil && group.interrupted
		if group != nil {
			group.unseen--
			if group.unseen == 0 {
				delete(t.groups, key)
			}
		}
		if interrupted {
			a.RunID = t.runID
			cause := context.Canceled
			if len(candidates) > 0 {
				cause = ErrInterruptedCallAmbiguous
				a.Correlation = "ambiguous"
				for _, c := range candidates {
					c.ambiguous = true
				}
			}
			var cancel context.CancelCauseFunc
			ctx, cancel = context.WithCancelCause(ctx)
			cancel(cause)
		} else if len(candidates) == 1 && !candidates[0].ambiguous {
			call = candidates[0]
			call.claimed = true
			a = call.audit
			ctx, call.cancel = context.WithCancel(ctx)
			review.cancel = call.cancel
		} else {
			a.RunID, a.UserMessage, a.UserTruncated = t.runID, t.user, t.userCut
			if len(candidates) > 0 {
				a.Correlation = "ambiguous"
				ctx, review.cancel = context.WithCancel(ctx)
				review.candidates = candidates
				for _, c := range candidates {
					c.ambiguous = true
					if c.onInterrupt == nil {
						c.onInterrupt = make(map[*hookReview]bool)
					}
					c.onInterrupt[review] = true
				}
			}
		}
		t.mu.Unlock()
	}
	return context.WithValue(ctx, callKey{}, callContext{audit: a, call: call, review: review})
}

// ReleaseCall releases this hook's own context after review.
func ReleaseCall(ctx context.Context) {
	c, _ := ctx.Value(callKey{}).(callContext)
	if c.review == nil || c.review.cancel == nil {
		return
	}
	c.review.cancel()
	if len(c.review.candidates) != 0 {
		t := ctx.Value(traceKey{}).(*Trace)
		t.mu.Lock()
		for _, candidate := range c.review.candidates {
			delete(candidate.onInterrupt, c.review)
		}
		t.mu.Unlock()
	}
}

// MarkNotExecuted persists a known pre-dispatch cancellation, including when
// the SDK's synthetic result arrived while the approval was being recorded.
func (i *Interceptor) MarkNotExecuted(ctx context.Context) {
	c, _ := ctx.Value(callKey{}).(callContext)
	if c.review != nil && c.review.approvalID != 0 {
		_ = i.db.MarkInterceptNotExecuted(c.review.approvalID)
	}
}

func (t *Trace) bind(call *tracedCall, f completion) {
	t.mu.Lock()
	result := call.result
	if result == nil {
		call.complete = f
	}
	t.mu.Unlock()
	if result != nil {
		f(result.status, result.output, result.truncated)
	}
}

func (t *Trace) Complete(id, output string, isError bool) {
	status := "succeeded"
	if isError {
		status = "failed"
	}
	// Norma emits a synthetic error result when the tool's budget expires.
	interrupted := isError && output == "tool execution interrupted"
	if interrupted {
		status = "unknown"
	}
	out, truncated := bounded(output, outputLimit)
	result := traceResult{status: status, output: out, truncated: truncated}
	t.mu.Lock()
	call := t.calls[id]
	if call == nil {
		t.mu.Unlock()
		return
	}
	delete(t.calls, id)
	group := call.group
	group.live--
	if group.unseen > 0 && t.groups[call.key] == group {
		if interrupted && !call.claimed {
			group.interrupted = true
		} else if !call.claimed && !call.ambiguous {
			// Validation or permission rejected this call before its hook.
			group.unseen--
		}
		if group.unseen == 0 || (group.live == 0 && !group.interrupted) {
			delete(t.groups, call.key)
		}
	}
	if interrupted {
		for review := range call.onInterrupt {
			review.cancel()
		}
	}
	complete := finishCall(call, &result)
	t.mu.Unlock()
	if complete != nil {
		complete(result.status, result.output, result.truncated)
	}
}

// finishCall records the outcome for a review that may still be binding its
// audit row. The caller holds the trace lock.
func finishCall(call *tracedCall, result *traceResult) completion {
	if call.cancel != nil {
		call.cancel()
	}
	call.result = result
	complete := call.complete
	call.complete = nil
	return complete
}

// Finish marks missing results unknown, never successful. The tool may have
// been interrupted or its final event lost; this is distinct from a tool error.
func (t *Trace) Finish() {
	t.cancel()
	result := traceResult{status: "unknown", output: "执行结束但未收到工具结果"}
	t.mu.Lock()
	var completions []completion
	for _, call := range t.calls {
		if complete := finishCall(call, &result); complete != nil {
			completions = append(completions, complete)
		}
	}
	clear(t.calls)
	clear(t.groups)
	t.mu.Unlock()
	for _, complete := range completions {
		complete(result.status, result.output, result.truncated)
	}
}

func auditFor(ctx context.Context, dec Decision, input []byte, status string) *db.InterceptAudit {
	call, ok := ctx.Value(callKey{}).(callContext)
	a := call.audit
	if !ok {
		a = db.InterceptAudit{Correlation: "unavailable", CapturedAt: time.Now().UTC()}
	}
	a.InputDigest = digestInput(input)
	a.InitialAction, a.InitialReason = dec.Action, dec.Message
	a.ModelFallback = dec.ModelFallback
	a.ModelInput, a.ModelInputDigest = dec.ModelInput, dec.ModelInputDigest
	a.RuleName, a.ConfigDigest, a.ProfileID = dec.RuleName, dec.ConfigDigest, dec.ProfileID
	a.ExecutionStatus = "not_started"
	if status == "allowed" {
		a.EffectiveAction, a.ExecutionStatus = "allow", "awaiting_result"
		if a.Correlation != "exact" {
			a.ExecutionStatus = "unknown"
		}
		// Keep the exact model input for EVERY model verdict, including automatic
		// allows. Raw audit history is not model input. Preserve the existing
		// lightweight allow-retention policy; render the saved input directly.
		a.UserMessage, a.UserTruncated = "", false
		a.Context, a.ContextTruncated = nil, false
	}
	if status == "denied" {
		a.EffectiveAction, a.ExecutionStatus = "deny", "not_executed"
	}
	return &a
}

func (i *Interceptor) bindResult(ctx context.Context, id int64, audit *db.InterceptAudit) {
	t, _ := ctx.Value(traceKey{}).(*Trace)
	call, _ := ctx.Value(callKey{}).(callContext)
	if call.review != nil && audit.EffectiveAction != "deny" {
		call.review.approvalID = id
	}
	if t == nil || call.call == nil || audit.Correlation != "exact" || audit.ToolUseID == "" {
		return
	}
	t.bind(call.call, func(status, output string, cut bool) {
		_ = i.db.CompleteIntercept(id, audit.RunID, audit.ToolUseID, status, output, cut)
	})
}

func digestInput(input []byte) string {
	var value any
	if len(input) > maxPolicyInput {
		h := sha256.Sum256(input)
		return hex.EncodeToString(h[:])
	}
	d := json.NewDecoder(bytes.NewReader(input))
	d.UseNumber()
	if d.Decode(&value) == nil {
		if canonical, err := json.Marshal(value); err == nil {
			input = canonical
		}
	}
	h := sha256.Sum256(input)
	return hex.EncodeToString(h[:])
}

func bounded(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	end := limit
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end], true
}
