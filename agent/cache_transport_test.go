package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func countWireBreakpoints(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal wire JSON: %v\n%s", err, string(raw))
	}
	return doc
}

func TestCacheTransportAnthropicRollingBreakpointsAndFourthAnchor(t *testing.T) {
	var (
		gotBodies         [][]byte
		gotContentLengths []int64
	)
	sseOK := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_ct","usage":{"input_tokens":100,"output_tokens":1}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		gotBodies = append(gotBodies, b)
		gotContentLengths = append(gotContentLengths, r.ContentLength)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseOK)
	}))
	defer srv.Close()

	cfg := ConfigFrom("anthropic", "claude-cache-bp-test", srv.URL, "sk-ant", "")
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}

	tools := []llm.ToolSchema{
		{Name: "Read", Description: "read file", InputSchema: map[string]any{"type": "object"}},
		{Name: "Bash", Description: "run command", InputSchema: map[string]any{"type": "object"}},
	}

	// Case A: Turn 1 (single user message) -> 3 breakpoints (tools[last], system[0], messages[0].content[last])
	ctx1, capt1 := llmrec.NewCapture(transcript.WithSessionID(t.Context(), "exp1-worker-i1"))
	for _, err := range prov.Stream(ctx1, llm.CompletionRequest{
		System:          []string{"static sys", "dynamic intent"},
		DynamicBoundary: 1,
		Tools:           tools,
		Messages:        []llm.Message{llm.UserText("turn 1 prompt")},
		MaxTokens:       256,
	}) {
		if err != nil {
			t.Fatalf("turn 1 stream: %v", err)
		}
	}
	if len(gotBodies) != 1 {
		t.Fatalf("got %d requests, want 1", len(gotBodies))
	}
	if gotContentLengths[0] != int64(len(gotBodies[0])) {
		t.Fatalf("turn 1 ContentLength=%d != len(body)=%d", gotContentLengths[0], len(gotBodies[0]))
	}
	if capt1.RawRequest() != string(gotBodies[0]) {
		t.Fatalf("llmrec.Capture RawRequest must reflect rewritten wire bytes")
	}
	doc1 := countWireBreakpoints(t, gotBodies[0])
	if n := countExistingAnthropicBreakpoints(doc1); n != 3 {
		t.Fatalf("turn 1 total breakpoints = %d, want 3", n)
	}

	// Case B: Normal 10-turn conversation (<= 18 blocks between last two user turns) -> 3 breakpoints
	var msgs10 []llm.Message
	for turn := 1; turn <= 10; turn++ {
		if turn == 1 {
			msgs10 = append(msgs10, llm.UserText("initial task brief"))
		} else {
			id := fmt.Sprintf("tu_%d", turn-1)
			msgs10 = append(msgs10,
				llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
					llm.TextBlock(fmt.Sprintf("step %d", turn-1)),
					{Type: llm.BlockToolUse, ID: id, Name: "Bash", Input: json.RawMessage(`{"command":"id"}`)},
				}},
				llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{
					llm.ToolResultText(id, "uid=0(root)", false),
				}},
			)
		}
	}
	for _, err := range prov.Stream(t.Context(), llm.CompletionRequest{
		System:          []string{"static sys", "dynamic intent"},
		DynamicBoundary: 1,
		Tools:           tools,
		Messages:        msgs10,
		MaxTokens:       256,
	}) {
		if err != nil {
			t.Fatalf("10-turn stream: %v", err)
		}
	}
	body10 := gotBodies[len(gotBodies)-1]
	if gotContentLengths[len(gotContentLengths)-1] != int64(len(body10)) {
		t.Fatalf("10-turn ContentLength=%d != len(body)=%d", gotContentLengths[len(gotContentLengths)-1], len(body10))
	}
	doc10 := countWireBreakpoints(t, body10)
	if n := countExistingAnthropicBreakpoints(doc10); n != 3 {
		t.Fatalf("normal 10-turn total breakpoints = %d, want 3", n)
	}
	wireMsgs10 := doc10["messages"].([]any)
	lastMsg10 := wireMsgs10[len(wireMsgs10)-1].(map[string]any)
	lastBlocks10 := lastMsg10["content"].([]any)
	if !hasCacheControl(lastBlocks10[len(lastBlocks10)-1].(map[string]any)) {
		t.Fatal("10-turn last user message final block missing cache_control")
	}

	// Case C: Span > 18 ContentBlocks between prevUser and lastUser (e.g. 10 tool_use + 10 tool_result = 20 blocks) -> 4th anchor added on prevUser
	var asstBatch, userBatch []llm.ContentBlock
	for k := 0; k < 10; k++ {
		id := fmt.Sprintf("batch_%d", k)
		asstBatch = append(asstBatch, llm.ContentBlock{
			Type: llm.BlockToolUse, ID: id, Name: "Read", Input: json.RawMessage(`{"file_path":"a"}`),
		})
		userBatch = append(userBatch, llm.ToolResultText(id, "ok", false))
	}
	msgsSpan := append([]llm.Message(nil), msgs10...)
	msgsSpan = append(msgsSpan,
		llm.Message{Role: llm.RoleAssistant, Content: asstBatch},
		llm.Message{Role: llm.RoleUser, Content: userBatch},
	)
	for _, err := range prov.Stream(t.Context(), llm.CompletionRequest{
		System:          []string{"static sys", "dynamic intent"},
		DynamicBoundary: 1,
		Tools:           tools,
		Messages:        msgsSpan,
		MaxTokens:       256,
	}) {
		if err != nil {
			t.Fatalf("large-span stream: %v", err)
		}
	}
	bodySpan := gotBodies[len(gotBodies)-1]
	if gotContentLengths[len(gotContentLengths)-1] != int64(len(bodySpan)) {
		t.Fatalf("large-span ContentLength=%d != len(body)=%d", gotContentLengths[len(gotContentLengths)-1], len(bodySpan))
	}
	docSpan := countWireBreakpoints(t, bodySpan)
	if n := countExistingAnthropicBreakpoints(docSpan); n != 4 {
		t.Fatalf("large-span (>18 blocks) total breakpoints = %d, want 4", n)
	}
	wireMsgsSpan := docSpan["messages"].([]any)
	prevUserSpan := wireMsgsSpan[len(wireMsgsSpan)-3].(map[string]any)
	prevBlocksSpan := prevUserSpan["content"].([]any)
	if !hasCacheControl(prevBlocksSpan[len(prevBlocksSpan)-1].(map[string]any)) {
		t.Fatal("prevUser final ContentBlock should receive the 4th cache_control anchor when span > 18 blocks")
	}
}

func TestCacheTransportUpstreamIdempotencyAndCollisionGuard(t *testing.T) {
	base := &fakeRT{}
	rt := newCacheTransport(base, llm.FormatAnthropic, "https://api.anthropic.test", "claude-idempotent")

	// 1. Pre-populated with 4 cache_control blocks -> untouched byte-for-byte, total stays 4.
	pre4 := `{"model":"claude-idempotent","tools":[{"name":"t1","cache_control":{"type":"ephemeral"}},{"name":"t2","cache_control":{"type":"ephemeral"}}],"system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":[{"type":"text","text":"u1","cache_control":{"type":"ephemeral"}}]},{"role":"assistant","content":[{"type":"text","text":"a1"}]},{"role":"user","content":[{"type":"text","text":"u2"}]}]}`
	req4, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.anthropic.test/v1/messages", strings.NewReader(pre4))
	if _, err := rt.RoundTrip(req4); err != nil {
		t.Fatalf("RoundTrip pre4: %v", err)
	}
	sent4, _ := io.ReadAll(base.seen.Body)
	if string(sent4) != pre4 {
		t.Fatalf("pre-populated 4 breakpoints should pass through untouched:\ngot:  %s\nwant: %s", string(sent4), pre4)
	}
	if n := countExistingAnthropicBreakpoints(countWireBreakpoints(t, sent4)); n != 4 {
		t.Fatalf("total breakpoints = %d, want 4", n)
	}

	// 2. Pre-populated with 3 cache_control blocks at tools[last], system[0], messages[lastUser]
	// plus >18 blocks span -> adds at most 1 more (never exceeding 4) and does not overwrite existing targets.
	var midBlocks []string
	for i := 0; i < 20; i++ {
		midBlocks = append(midBlocks, fmt.Sprintf(`{"type":"text","text":"b%d"}`, i))
	}
	pre3 := `{"model":"claude-idempotent","tools":[{"name":"t1","cache_control":{"type":"ephemeral","ttl":"1h"}}],"system":[{"type":"text","text":"sys","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":[{"type":"text","text":"u1"}]},{"role":"assistant","content":[` + strings.Join(midBlocks, ",") + `]},{"role":"user","content":[{"type":"text","text":"u2","cache_control":{"type":"ephemeral"}}]}]}`
	req3, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.anthropic.test/v1/messages", strings.NewReader(pre3))
	if _, err := rt.RoundTrip(req3); err != nil {
		t.Fatalf("RoundTrip pre3: %v", err)
	}
	sent3, _ := io.ReadAll(base.seen.Body)
	doc3 := countWireBreakpoints(t, sent3)
	if n := countExistingAnthropicBreakpoints(doc3); n != 4 {
		t.Fatalf("pre3 + span>18 total breakpoints = %d, want <=4 (got 4)", n)
	}
	// Verify existing custom ttl on tools[0].cache_control was NOT overwritten.
	t0 := doc3["tools"].([]any)[0].(map[string]any)
	if cc := t0["cache_control"].(map[string]any); cc["ttl"] != "1h" {
		t.Fatalf("existing tools[last] cache_control was overwritten: %+v", cc)
	}

	// 3. OpenAI /chat/completions & /responses idempotency with pre-existing prompt_cache_key.
	oaiRT := newCacheTransport(base, llm.FormatOpenAI, "https://api.openai.test/v1", "gpt-test")
	ctxSID := transcript.WithSessionID(t.Context(), "exp9-worker-i2")
	preOAI := `{"model":"gpt-test","prompt_cache_key":"upstream-fixed-key","messages":[{"role":"user","content":"hi"}]}`
	reqOAI, _ := http.NewRequestWithContext(ctxSID, http.MethodPost, "https://api.openai.test/v1/chat/completions", strings.NewReader(preOAI))
	if _, err := oaiRT.RoundTrip(reqOAI); err != nil {
		t.Fatalf("RoundTrip preOAI: %v", err)
	}
	sentOAI, _ := io.ReadAll(base.seen.Body)
	if string(sentOAI) != preOAI {
		t.Fatalf("existing prompt_cache_key must not be overwritten: got %s", string(sentOAI))
	}

	// Missing prompt_cache_key on /responses -> injected from SessionID.
	respRT := newCacheTransport(base, llm.FormatOpenAIResponses, "https://api.openai.test/v1", "gpt-resp-test")
	rawResp := `{"model":"gpt-resp-test","input":[{"role":"user","content":"hi"}]}`
	reqResp, _ := http.NewRequestWithContext(ctxSID, http.MethodPost, "https://api.openai.test/v1/responses", strings.NewReader(rawResp))
	if _, err := respRT.RoundTrip(reqResp); err != nil {
		t.Fatalf("RoundTrip /responses: %v", err)
	}
	sentResp, _ := io.ReadAll(base.seen.Body)
	var docResp map[string]any
	if err := json.Unmarshal(sentResp, &docResp); err != nil {
		t.Fatal(err)
	}
	if docResp["prompt_cache_key"] != "exp9-worker-i2" {
		t.Fatalf("prompt_cache_key = %v, want exp9-worker-i2", docResp["prompt_cache_key"])
	}
	if base.seen.ContentLength != int64(len(sentResp)) {
		t.Fatalf("ContentLength=%d != len=%d", base.seen.ContentLength, len(sentResp))
	}
}

type trackingBody struct {
	r       *strings.Reader
	drained atomic.Bool
	closed  atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.drained.Store(true)
	}
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestCacheTransport400FallbackDrainsBodyAndSharesDegradationAcrossProviders(t *testing.T) {
	// Part 1: Direct transport-level verification that 400 body is fully drained + closed
	// and retry uses in-memory rawBytes WITHOUT ever calling req.GetBody.
	var (
		attempt      atomic.Int32
		first400Body *trackingBody
		seenPayloads []string
	)
	mockBase := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		n := attempt.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if r.ContentLength != int64(len(b)) {
			t.Errorf("attempt %d ContentLength=%d != len=%d", n, r.ContentLength, len(b))
		}
		seenPayloads = append(seenPayloads, string(b))
		if n == 1 {
			first400Body = &trackingBody{r: strings.NewReader(`{"error":{"type":"invalid_request_error","message":"unknown field cache_control"}}`)}
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Status:     "400 Bad Request",
				Header:     make(http.Header),
				Body:       first400Body,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"id":"ok"}`)),
		}, nil
	})

	const rawAnthropic = `{"model":"claude-strict-gw-1","messages":[{"role":"user","content":[{"type":"text","text":"ping"}]}]}`
	rt1 := newCacheTransport(mockBase, llm.FormatAnthropic, "https://strict-gw.invalid", "claude-strict-gw-1")
	req1, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://strict-gw.invalid/v1/messages", strings.NewReader(rawAnthropic))
	// Poison req1.GetBody to prove fallback uses in-memory rawBytes rather than req.GetBody.
	req1.GetBody = func() (io.ReadCloser, error) {
		t.Fatal("cacheTransport must NOT rely on req.GetBody for 400 fallback")
		return nil, errors.New("forbidden GetBody call")
	}

	resp1, err := rt1.RoundTrip(req1)
	if err != nil {
		t.Fatalf("RoundTrip fallback: %v", err)
	}
	_ = resp1.Body.Close()

	if attempt.Load() != 2 {
		t.Fatalf("attempts = %d, want 2 (1st with cache_control -> 400, 2nd clean -> 200)", attempt.Load())
	}
	if first400Body == nil || !first400Body.drained.Load() || !first400Body.closed.Load() {
		t.Fatalf("400 response body must be drained (%v) and closed (%v) before retry",
			first400Body != nil && first400Body.drained.Load(),
			first400Body != nil && first400Body.closed.Load())
	}
	if !strings.Contains(seenPayloads[0], `"cache_control"`) {
		t.Fatalf("1st attempt should contain cache_control: %s", seenPayloads[0])
	}
	if seenPayloads[1] != rawAnthropic {
		t.Fatalf("2nd attempt must equal exact rawBytes:\ngot:  %s\nwant: %s", seenPayloads[1], rawAnthropic)
	}

	// Part 2: End-to-end across two separate Config.NewProvider() instances sharing BaseURL+Model.
	var srvCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvCalls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if bytes.Contains(b, []byte(`"cache_control"`)) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"Extra inputs are not permitted: cache_control (extra_forbidden)"}}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"clean ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`)
	}))
	defer srv.Close()

	provA, err := ConfigFrom("anthropic", "claude-shared-deg", srv.URL, "sk-a", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msgA, _, _, err := provA.Complete(t.Context(), llm.CompletionRequest{
		System:   []string{"sys"},
		Messages: []llm.Message{llm.UserText("hello")},
	})
	if err != nil || msgA.Text() != "clean ok" {
		t.Fatalf("provA.Complete = %q, %v", msgA.Text(), err)
	}
	if srvCalls.Load() != 2 {
		t.Fatalf("provA HTTP calls = %d, want 2 (initial 400 + clean retry)", srvCalls.Load())
	}

	// Second independent Provider instance (even configured with trailing /v1/messages)
	// must hit the process-wide sync.Map and send clean request on attempt #1!
	provB, err := ConfigFrom("anthropic", "claude-shared-deg", srv.URL+"/v1/messages", "sk-b", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msgB, _, _, err := provB.Complete(t.Context(), llm.CompletionRequest{
		System:   []string{"sys"},
		Messages: []llm.Message{llm.UserText("hello again")},
	})
	if err != nil || msgB.Text() != "clean ok" {
		t.Fatalf("provB.Complete = %q, %v", msgB.Text(), err)
	}
	if srvCalls.Load() != 3 {
		t.Fatalf("after provB call, total HTTP calls = %d, want 3 (provB took 1 clean call with 0 400s)", srvCalls.Load())
	}
}

func TestCacheTransportSessionIDAvailableWithoutTranscriptStore(t *testing.T) {
	var seenKeys []string
	var seenSessionHeaders []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var doc map[string]any
		_ = json.Unmarshal(b, &doc)
		k, _ := doc["prompt_cache_key"].(string)
		seenKeys = append(seenKeys, k)
		seenSessionHeaders = append(seenSessionHeaders, r.Header.Get("X-Session-ID"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-1","object":"chat.completion","model":"gpt-sid-test","choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":2,"total_tokens":14}}`)
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "gpt-sid-test", srv.URL+"/v1", "sk-oai", "")
	cfg.Stream = false
	cfg.SessionHeaderKey = "X-Session-ID"
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}

	workDir := t.TempDir()

	// 1. Worker with tx == nil
	w := NewWorker(prov, cfg.Model, workDir, nil, 128000, 1)
	w.SetNonStreaming(func() bool { return true })
	intent := &db.Node{ID: 77, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"probe sid"}`)}
	if _, _, err := w.Execute(t.Context(), "worker-1", 1, nil, nil, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("Worker.Execute(tx=nil): %v", err)
	}

	// 2. Planner with tx == nil
	p := NewPlanner(prov, cfg.Model, workDir, nil, 128000, 1)
	p.SetNonStreaming(func() bool { return true })
	if _, _, _, err := p.Plan(t.Context(), 1, nil, nil, "test goal", nil, nil, nil); err != nil {
		t.Fatalf("Planner.Plan(tx=nil): %v", err)
	}

	// 3. MainAgent with tx == nil
	m := NewMainAgent(prov, cfg.Model, workDir, nil, 128000, 1)
	m.SetNonStreaming(func() bool { return true })
	if _, err := m.Chat(t.Context(), 1, 0, nil, nil, "test goal", "status?", nil, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("MainAgent.Chat(tx=nil): %v", err)
	}

	// 4. ChatAgent with tx == nil
	c := NewChatAgent(prov, cfg.Model, workDir, nil, 128000)
	c.SetNonStreaming(func() bool { return true })
	if _, err := c.Chat(t.Context(), "assistant", "conv-no-tx-99", "hi", 1, 0, false, nil); err != nil {
		t.Fatalf("ChatAgent.Chat(tx=nil): %v", err)
	}

	want := []string{"exp0-worker-i77", "exp0-planner", "exp0-main", "conv-no-tx-99"}
	if len(seenKeys) != len(want) {
		t.Fatalf("seenKeys=%v, want %v", seenKeys, want)
	}
	for i, wKey := range want {
		if seenKeys[i] != wKey {
			t.Fatalf("call %d prompt_cache_key=%q, want %q", i, seenKeys[i], wKey)
		}
		if seenSessionHeaders[i] != wKey {
			t.Fatalf("call %d X-Session-ID=%q, want %q", i, seenSessionHeaders[i], wKey)
		}
	}
}

type countingCloseBody struct {
	data      []byte
	pos       int
	bytesRead atomic.Int64
	closed    atomic.Bool
}

func (b *countingCloseBody) Read(p []byte) (int, error) {
	if b.pos >= len(b.data) {
		return 0, io.EOF
	}
	n := copy(p, b.data[b.pos:])
	b.pos += n
	b.bytesRead.Add(int64(n))
	return n, nil
}

func (b *countingCloseBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestCacheTransport400OversizedBodyCapAndCaptureOverwriteOnFallback(t *testing.T) {
	// 1. Oversized (> 1 MiB) 400 error body is bounded via io.LimitReader and closed cleanly.
	hugeErr := `{"error":{"message":"unknown field cache_control"}}` + strings.Repeat("X", (1<<20)+(512<<10))
	hugeBody := &countingCloseBody{data: []byte(hugeErr)}
	var attempts atomic.Int32
	rt := newCacheTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		n := attempts.Add(1)
		_, _ = io.ReadAll(r.Body)
		if n == 1 {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Status:     "400 Bad Request",
				Header:     make(http.Header),
				Body:       hugeBody,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"id":"ok"}`)),
		}, nil
	}), llm.FormatAnthropic, "https://oversized-400.invalid", "claude-oversized-400")

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://oversized-400.invalid/v1/messages",
		strings.NewReader(`{"model":"claude-oversized-400","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip oversized 400: %v", err)
	}
	_ = resp.Body.Close()
	if attempts.Load() != 2 || !hugeBody.closed.Load() {
		t.Fatalf("attempts=%d closed=%v, want 2 and true", attempts.Load(), hugeBody.closed.Load())
	}
	const maxAllowedRead = (1 << 20) + (64 << 10) + 16
	if gotRead := hugeBody.bytesRead.Load(); gotRead > maxAllowedRead {
		t.Fatalf("oversized 400 body read %d bytes, expected bounded <= %d", gotRead, maxAllowedRead)
	}

	// 1b. Oversized (> 1 MiB) NON-cache 400 error body MUST be forwarded upstream
	// 100% byte-for-byte without dropping the (1<<20)+1 sentinel byte!
	nonCachePrefix := `{"error":{"message":"invalid tool input schema"}}`
	padTo1MiB := strings.Repeat("A", (1<<20)-len(nonCachePrefix)-4) + "MARK_BOUNDARY_" + strings.Repeat("Z", 128<<10)
	wantNonCache400 := nonCachePrefix + padTo1MiB
	nonCacheSrc := &countingCloseBody{data: []byte(wantNonCache400)}
	rtNonCache := newCacheTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		_, _ = io.ReadAll(r.Body)
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Status:     "400 Bad Request",
			Header:     make(http.Header),
			Body:       nonCacheSrc,
		}, nil
	}), llm.FormatAnthropic, "https://noncache-oversized-400.invalid", "claude-noncache-400")
	reqNC, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://noncache-oversized-400.invalid/v1/messages",
		strings.NewReader(`{"model":"claude-noncache-400","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`))
	respNC, err := rtNonCache.RoundTrip(reqNC)
	if err != nil {
		t.Fatalf("RoundTrip non-cache oversized 400: %v", err)
	}
	gotNC, err := io.ReadAll(respNC.Body)
	if err != nil {
		t.Fatalf("read non-cache oversized 400 body: %v", err)
	}
	_ = respNC.Body.Close()
	if len(gotNC) != len(wantNonCache400) || string(gotNC) != wantNonCache400 {
		t.Fatalf("non-cache >1MiB 400 lost bytes: got len=%d, want len=%d", len(gotNC), len(wantNonCache400))
	}
	if !nonCacheSrc.closed.Load() {
		t.Fatal("non-cache >1MiB 400 underlying body was not closed")
	}

	// 2. End-to-end llmrec.Capture RawRequest reflects the clean accepted retry request body.
	var acceptedWireBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if bytes.Contains(b, []byte(`"cache_control"`)) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"unknown field cache_control"}}`)
			return
		}
		acceptedWireBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_cap","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":8,"output_tokens":2}}`)
	}))
	defer srv.Close()

	prov, err := ConfigFrom("anthropic", "claude-capture-overwrite", srv.URL, "sk-cap", "").NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	ctxCap, capt := llmrec.NewCapture(t.Context())
	if _, _, _, err := prov.Complete(ctxCap, llm.CompletionRequest{
		System:   []string{"sys"},
		Messages: []llm.Message{llm.UserText("verify capture overwrite")},
	}); err != nil {
		t.Fatalf("prov.Complete fallback: %v", err)
	}
	if acceptedWireBody == "" || strings.Contains(acceptedWireBody, `"cache_control"`) {
		t.Fatalf("unexpected acceptedWireBody: %s", acceptedWireBody)
	}
	if capt.RawRequest() != acceptedWireBody {
		t.Fatalf("capt.RawRequest() kept rejected 400 body instead of accepted retry body:\ngot:  %s\nwant: %s", capt.RawRequest(), acceptedWireBody)
	}
}
