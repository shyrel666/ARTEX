package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// scriptProvider is a minimal deterministic llm.Provider that replays scripted
// assistant turns (used to verify norma's Stage 1 DisallowedTools under ModeBypass).
type scriptProvider struct {
	turns   [][]llm.ContentBlock
	step    int
	sawMsgs [][]llm.Message
}

func (p *scriptProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.sawMsgs = append(p.sawMsgs, append([]llm.Message(nil), req.Messages...))
	if p.step >= len(p.turns) {
		return llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("done")},
		}, "end_turn", llm.Usage{}, nil
	}
	blocks := p.turns[p.step]
	p.step++
	stop := "end_turn"
	for _, b := range blocks {
		if b.Type == llm.BlockToolUse {
			stop = "tool_use"
			break
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}, stop, llm.Usage{}, nil
}

func (p *scriptProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) {
		msg, stop, _, err := p.Complete(ctx, req)
		if err != nil {
			y(llm.StreamEvent{}, err)
			return
		}
		for _, b := range msg.Content {
			if b.Type == llm.BlockToolUse {
				if !y(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: b.ID, ToolName: b.Name}, nil) {
					return
				}
				if !y(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(b.Input)}, nil) {
					return
				}
			} else if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: b.Text}, nil) {
				return
			}
		}
		if !y(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil) {
			return
		}
		y(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestStrictAgent_DisablesWebFetchMonitorAndScopeTools(t *testing.T) {
	// 1. Verify norma agentcore session under ModeBypass rejects Monitor,
	//    WebFetch, web_search, add_task_scope, add_company_scope while keeping Bash.
	var toolResults []string
	prov := &scriptProvider{
		turns: [][]llm.ContentBlock{
			{
				{Type: llm.BlockToolUse, ID: "c1", Name: "Monitor", Input: json.RawMessage(`{"command":"echo hi"}`)},
				{Type: llm.BlockToolUse, ID: "c2", Name: "WebFetch", Input: json.RawMessage(`{"url":"http://example.com"}`)},
				{Type: llm.BlockToolUse, ID: "c3", Name: "web_search", Input: json.RawMessage(`{"query":"test"}`)},
				{Type: llm.BlockToolUse, ID: "c4", Name: "add_task_scope", Input: json.RawMessage(`{"kind":"subdomain","value":"evil.test"}`)},
				{Type: llm.BlockToolUse, ID: "c5", Name: "add_company_scope", Input: json.RawMessage(`{"company":"X","scope":"evil.test"}`)},
			},
			{llm.TextBlock("all blocked as expected")},
		},
	}
	g := guard.New()
	opts := agentcore.Options{
		Provider:        prov,
		SystemPrompt:    []string{"strict test"},
		Tools:           dropToolsByName(actool.DefaultTools(), "MultiEdit", "Glob", "Grep"),
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  false,
		EnableWebSearch: false,
		DisallowedTools: StrictScopeDisallowedTools(),
		Hooks:           g.Hooks(),
		WorkingDir:      t.TempDir(),
		NonStreaming:    true,
		MaxTurns:        4,
	}
	sess, tracker := newTrackedSession(opts)
	defer sess.Close()
	defer tracker.CloseAndWait()

	strictCtx := intercept.WithStrictScope(context.Background(), true)
	if _, _, err := captureRunTrackedSession(strictCtx, sess, tracker, "attempt blocked tools", nil); err != nil {
		t.Fatalf("captureRunTrackedSession error: %v", err)
	}
	blocksText := func(bs []llm.ContentBlock) string {
		var sb strings.Builder
		for _, b := range bs {
			sb.WriteString(b.Text)
		}
		return sb.String()
	}
	for _, msg := range sess.Messages() {
		for _, blk := range msg.Content {
			if blk.Type == llm.BlockToolResult {
				txt := blocksText(blk.Content)
				if !blk.IsError {
					t.Errorf("tool_use %s was NOT rejected in strict ModeBypass session: %q", blk.ToolUseID, txt)
				}
				toolResults = append(toolResults, blk.ToolUseID+":"+txt)
			}
		}
	}
	if len(toolResults) != 5 {
		t.Fatalf("expected 5 rejected tool results, got %d (%v)", len(toolResults), toolResults)
	}

	// 2. Verify guard.Guard preToolUse blocks both direct and ExecuteExtraTool-wrapped calls.
	for _, name := range []string{"Monitor", "WebFetch", "web_search", "add_task_scope", "add_company_scope"} {
		if blocked, _, _ := g.Hooks().PreToolUse(strictCtx, name, []byte(`{}`)); !blocked {
			t.Errorf("guard direct call to %s was not blocked", name)
		}
		wrapped, _ := json.Marshal(map[string]any{"tool_name": name, "params": map[string]any{}})
		if blocked, _, _ := g.Hooks().PreToolUse(strictCtx, actool.ExecuteExtraToolName, wrapped); !blocked {
			t.Errorf("guard forwarded ExecuteExtraTool(%s) was not blocked", name)
		}
	}
	// Non-strict context must still allow them through guard.
	if blocked, reason, _ := g.Hooks().PreToolUse(context.Background(), "WebFetch", []byte(`{}`)); blocked {
		t.Fatalf("non-strict context must not block WebFetch: %q", reason)
	}
	// Bash must remain allowed in strict context.
	if blocked, reason, _ := g.Hooks().PreToolUse(strictCtx, "Bash", []byte(`{"command":"echo ok"}`)); blocked {
		t.Fatalf("strict context must keep Bash allowed: %q", reason)
	}

	// 3. Direct ToolSet add_task_scope / add_company_scope reject when strictScope=true.
	tsx := NewToolSet(nil, "planner")
	tsx.SetStrictScope(true)
	if out, err := tsx.addTaskScope().Call(strictCtx, json.RawMessage(`{"kind":"subdomain","value":"evil.test"}`), nil); err != nil || !out.IsError {
		t.Fatalf("addTaskScope strict call = (%+v, %v), want error result", out, err)
	}
	if out, err := tsx.addCompanyScope().Call(strictCtx, json.RawMessage(`{"company":"Acme","scope":"evil.test"}`), nil); err != nil || !out.IsError {
		t.Fatalf("addCompanyScope strict call = (%+v, %v), want error result", out, err)
	}

	// 4. workerTrafficBlock decoupled from caCert when traffic_capture=false in strict mode.
	wk := NewWorker(prov, "m", t.TempDir(), nil, 8000, 1)
	wk.SetProxy("http://127.0.0.1:54321", "/fake/_ca/mitmproxy-ca-cert.pem")
	wk.SetStrictScope(true)
	wk.SetTrafficRecording(false)
	promptNoRec := workerSystemCtxWithOptions(context.Background(), wk.proxyAddr, wk.isTrafficRecording(), wk.strictScope, "/data", "/data/run")
	if strings.Contains(promptNoRec, "traffic_search") {
		t.Fatalf("worker prompt must omit traffic_search when traffic_capture=false even if caCert is set")
	}
	if !strings.Contains(promptNoRec, "严格范围门禁") {
		t.Fatalf("worker prompt missing strict scope note")
	}
	wk.SetTrafficRecording(true)
	promptRec := workerSystemCtxWithOptions(context.Background(), wk.proxyAddr, wk.isTrafficRecording(), wk.strictScope, "/data", "/data/run")
	if !strings.Contains(promptRec, "traffic_search") {
		t.Fatalf("worker prompt should include traffic_search when traffic_capture=true")
	}

	// 5. guard.postToolUse must not misattribute ARTEX strict scope 403 as target WAF.
	gWAF := guard.New()
	gWAF.Hooks().PostToolUse(strictCtx, "Bash", nil, []byte("HTTP/1.1 403 Forbidden\n【ARTEX 严格范围门禁】禁止访问未授权目标 (deny_not_in_allowlist)"), false)
	if got := gWAF.Attributions()["blocked"]; got != 0 {
		t.Fatalf("ARTEX scope 403 misattributed as target WAF block: %d", got)
	}
	gWAF.Hooks().PostToolUse(strictCtx, "Bash", nil, []byte("HTTP/1.1 403 Forbidden\nCloudflare WAF"), false)
	if got := gWAF.Attributions()["blocked"]; got != 1 {
		t.Fatalf("real target 403 should be attributed as blocked=1, got %d", got)
	}

	// 6. add_intent URL extraction & strict policy pre-check.
	urls := extractSummaryURLs("探测 https://evil.test:8443/admin，顺带看 http://allowed.example.com/health。")
	if len(urls) != 2 || urls[0] != "https://evil.test:8443/admin" || urls[1] != "http://allowed.example.com/health" {
		t.Fatalf("extractSummaryURLs got %v", urls)
	}
	allowRule, _ := scope.ParseRule(1, "task_scope_manual", scope.ActionAllow, scope.KindExactDomain, "allowed.example.com", "")
	pol := scope.CompilePolicy(7, 1, scope.Options{Strict: true}, nil, []scope.Rule{allowRule})
	tsxPre := NewToolSet(nil, "planner")
	tsxPre.SetTaskID(7)
	tsxPre.SetStrictScope(true)
	tsxPre.SetHooks(&Hooks{ScopePolicyForTask: func(id int64) *scope.Policy { return pol }})
	if _, err := tsxPre.addOneIntent(intentItem{Summary: "扫描 https://evil.test/login"}); err == nil || !strings.Contains(err.Error(), "严格范围预检拒绝") {
		t.Fatalf("addOneIntent should reject out-of-scope URL in strict mode, got err=%v", err)
	}
}

func TestHelperPrintProxyEnv(t *testing.T) {
	if os.Getenv("ARTEX_TEST_PRINT_PROXY_ENV") != "1" {
		return
	}
	out, _ := json.Marshal(map[string]string{
		"HTTP_PROXY":  os.Getenv("HTTP_PROXY"),
		"HTTPS_PROXY": os.Getenv("HTTPS_PROXY"),
		"http_proxy":  os.Getenv("http_proxy"),
		"NO_PROXY":    os.Getenv("NO_PROXY"),
		"no_proxy":    os.Getenv("no_proxy"),
	})
	fmt.Print("ENV_JSON=" + string(out))
}

func TestProxyEnv_ClearsInheritedNoProxy(t *testing.T) {
	t.Setenv("NO_PROXY", "*,127.0.0.1,localhost,10.0.0.0/8")
	t.Setenv("no_proxy", "127.0.0.1,localhost")

	// clearNoProxy=false preserves legacy behavior (does not emit NO_PROXY=).
	legacy := ProxyEnv("http://127.0.0.1:8788", "/ca.pem", false)
	for _, entry := range legacy {
		if strings.HasPrefix(strings.ToUpper(entry), "NO_PROXY=") {
			t.Fatalf("ProxyEnv(clearNoProxy=false) must not emit NO_PROXY: %v", legacy)
		}
	}

	// clearNoProxy=true clears inherited NO_PROXY and no_proxy in spawned child process.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperPrintProxyEnv$")
	forced := append(ProxyEnv("http://127.0.0.1:54321", "/tmp/ca.pem", true), "ARTEX_TEST_PRINT_PROXY_ENV=1")
	cmd.Env = mcphttp.MergeEnv(os.Environ(), nil, forced)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper subprocess failed: %v\n%s", err, string(raw))
	}
	s := string(raw)
	idx := strings.Index(s, "ENV_JSON=")
	if idx < 0 {
		t.Fatalf("missing ENV_JSON marker in output:\n%s", s)
	}
	jsonPart := s[idx+len("ENV_JSON="):]
	if nl := strings.IndexAny(jsonPart, "\r\n"); nl >= 0 {
		jsonPart = jsonPart[:nl]
	}
	// Trim trailing "PASS" from go test output if printed on same line.
	if end := strings.IndexByte(jsonPart, '}'); end >= 0 {
		jsonPart = jsonPart[:end+1]
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(jsonPart), &got); err != nil {
		t.Fatalf("unmarshal child env %q: %v", jsonPart, err)
	}
	if got["HTTP_PROXY"] != "http://127.0.0.1:54321" || got["HTTPS_PROXY"] != "http://127.0.0.1:54321" {
		t.Fatalf("unexpected child proxy env: %+v", got)
	}
	if got["NO_PROXY"] != "" || got["no_proxy"] != "" {
		t.Fatalf("child inherited non-empty NO_PROXY: %+v", got)
	}
}
