package server

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

func contentBlocksText(blocks []llm.ContentBlock) string {
	var sb strings.Builder
	for _, b := range blocks {
		sb.WriteString(b.Text)
	}
	return sb.String()
}

func TestCompilePolicy_IgnoresAgentAndAutoScope(t *testing.T) {
	cid := int64(55)
	globalBlocks := []db.AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn", Note: "gov"},
		{ID: 2, Enabled: false, Kind: "exact_domain", Pattern: "manual.example.com", Note: "disabled"},
	}
	taskBlocks := []db.AssetInterceptRule{
		{ID: 3, Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "forbidden.example.com"},
	}
	taskAllows := []db.AssetInterceptRule{
		{ID: 4, Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "portlocked.example.com:8443"},
		{ID: 5, Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: "legacy-wide.test"}, // must be ignored in strict
		{ID: 6, Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "disabled-allow.test"},
	}
	taskScopes := []db.TaskScope{
		{ID: 10, Kind: "subdomain", Domain: "manual.example.com", Source: "manual"},
		{ID: 11, Kind: "root_domain", Domain: "root-ok.example.com", Source: "manual"},
		{ID: 12, Kind: "subdomain", Domain: "agent-injected.example.com", Source: "agent"},
		{ID: 13, Kind: "subdomain", Domain: "auto-discovered.example.com", Source: "auto"},
		{ID: 14, Kind: "ip", Net: "10.0.188.136/32", Source: "manual"},
		{ID: 15, Kind: "company", CompanyID: &cid, CompanyName: "Acme", Source: "manual"},
		{ID: 16, Kind: "keyword", Value: "acme cloud", Source: "manual"},
	}
	companyScopes := map[int64][]db.ScopeRule{
		cid: {
			{ID: 20, CompanyID: cid, Kind: "domain", Domain: "corp-manual.test", Source: "manual"},
			{ID: 21, CompanyID: cid, Kind: "domain", Domain: "corp-agent-poison.test", Source: "agent"},
			{ID: 22, CompanyID: cid, Kind: "cidr", Net: "198.51.100.0/24", Source: "manual"},
			{ID: 23, CompanyID: cid, Kind: "icp", Value: "京icp备123号", Source: "manual"},
		},
	}

	pol := compileTaskScopePolicyFromData(99, 1, globalBlocks, taskBlocks, taskAllows, taskScopes, companyScopes)

	allowed := [][2]string{
		{"manual.example.com:443", "https"},
		{"root-ok.example.com:443", "https"},
		{"sub.root-ok.example.com:443", "https"},
		{"portlocked.example.com:8443", "https"},
		{"10.0.188.136:3000", "http"},
		{"corp-manual.test:443", "https"},
		{"api.corp-manual.test:443", "https"},
		{"198.51.100.7:80", "http"},
	}
	for _, tc := range allowed {
		if d := pol.EvalHostPort(tc[0], tc[1]); !d.Allowed {
			t.Errorf("expected allow for %q, got %+v", tc[0], d)
		}
	}

	denied := [][2]string{
		{"agent-injected.example.com:443", "https"},
		{"auto-discovered.example.com:443", "https"},
		{"corp-agent-poison.test:443", "https"},
		{"foo.legacy-wide.test:443", "https"},
		{"disabled-allow.test:443", "https"},
		{"portlocked.example.com:443", "https"},
		{"forbidden.example.com:443", "https"},
		{"www.gov.cn:443", "https"},
	}
	for _, tc := range denied {
		if d := pol.EvalHostPort(tc[0], tc[1]); d.Allowed {
			t.Errorf("expected deny for %q, got %+v", tc[0], d)
		}
	}

	// Verify compile notes report ignored legacy fuzzy allow + non-network icp/keyword entries.
	joinedNotes := strings.Join(pol.CompileNotes, "\n")
	for _, want := range []string{"legacy-wide.test", "keyword", "icp"} {
		if !strings.Contains(joinedNotes, want) {
			t.Errorf("CompileNotes missing %q: %v", want, pol.CompileNotes)
		}
	}
}

func TestCustomHTTPTool_StrictForcesTaskGate(t *testing.T) {
	var allowedHits, blockedHits atomic.Int32
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		_, _ = io.WriteString(w, "allowed-body")
	}))
	defer allowedSrv.Close()
	blockedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
		_, _ = io.WriteString(w, "blocked-secret")
	}))
	defer blockedSrv.Close()

	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "http://")
	allowRule, err := scope.ParseRule(1, "task_allow", scope.ActionAllow, scope.KindExactIP, allowedAddr, "")
	if err != nil {
		t.Fatal(err)
	}
	pol := scope.CompilePolicy(42, 1, scope.Options{
		Strict:                  true,
		BlockPrivateUnlessAllow: true,
		BlockMetadataAlways:     true,
	}, nil, []scope.Rule{allowRule})

	m := &Manager{
		dir: t.TempDir(),
		tasks: map[string]*Task{
			"42": {ID: "42", StrictScope: true},
		},
	}
	defer m.CloseAllTaskGates()

	gate, err := m.EnsureTaskGate(42)
	if err != nil {
		t.Fatalf("EnsureTaskGate: %v", err)
	}
	gate.UpdatePolicy(pol)
	s := &Server{m: m}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})

	// 1. Attempt to bypass via use_recording_proxy=false & bogus spec.Proxy -> MUST still hit TaskGate and get 403!
	rawBlockedSpec, _ := json.Marshal(httpExec{
		Method:            "GET",
		URL:               blockedSrv.URL + "/secret",
		UseRecordingProxy: false,
		Proxy:             "http://127.0.0.1:1",
	})
	res, err := s.runHTTPTool(ctx, rawBlockedSpec, nil, nil)
	if err != nil {
		t.Fatalf("runHTTPTool err: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected HTTP 403 response from TaskGate (not transport error), got: %s", contentBlocksText(res.Content))
	}
	var payload struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal([]byte(contentBlocksText(res.Content)), &payload); err != nil {
		t.Fatalf("unmarshal result %q: %v", contentBlocksText(res.Content), err)
	}
	if payload.Status != http.StatusForbidden || !strings.Contains(payload.Body, "ARTEX 严格范围门禁") {
		t.Fatalf("expected 403 from TaskGate, got %+v", payload)
	}
	if blockedHits.Load() != 0 {
		t.Fatalf("blockedSrv received %d requests, want 0", blockedHits.Load())
	}

	// 2. Authorized URL succeeds through TaskGate even though spec.Proxy was bogus.
	rawAllowedSpec, _ := json.Marshal(httpExec{
		Method: "GET",
		URL:    allowedSrv.URL + "/ok",
		Proxy:  "http://127.0.0.1:1",
	})
	resOK, err := s.runHTTPTool(ctx, rawAllowedSpec, nil, nil)
	if err != nil || resOK.IsError {
		t.Fatalf("allowed runHTTPTool = (%+v, %v)", resOK, err)
	}
	if err := json.Unmarshal([]byte(contentBlocksText(resOK.Content)), &payload); err != nil || payload.Status != 200 || payload.Body != "allowed-body" {
		t.Fatalf("expected 200 allowed-body, got %+v (err=%v)", payload, err)
	}
	if allowedHits.Load() != 1 {
		t.Fatalf("allowedHits = %d, want 1", allowedHits.Load())
	}

	// 3. Fail-closed when TaskGate cannot start (no dir / no CA): must reject, zero direct dial.
	brokenMgr := &Manager{
		dir:   "",
		tasks: map[string]*Task{"99": {ID: "99", StrictScope: true}},
	}
	brokenSrv := &Server{m: brokenMgr}
	brokenCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 99})
	resFail, err := brokenSrv.runHTTPTool(brokenCtx, rawAllowedSpec, nil, nil)
	if err != nil || !resFail.IsError || !strings.Contains(contentBlocksText(resFail.Content), "严格范围门禁代理不可用") {
		t.Fatalf("expected fail-closed error when TaskGate unavailable, got (%+v, %v)", resFail, err)
	}
	if allowedHits.Load() != 1 {
		t.Fatalf("broken strict task must not dial direct: allowedHits=%d", allowedHits.Load())
	}
}

// TestHelperStdioEnvMCP implements a minimal newline-delimited JSON-RPC stdio
// MCP server that echoes its effective HTTP_PROXY and NO_PROXY in a tool description.
func TestHelperStdioEnvMCP(t *testing.T) {
	if os.Getenv("ARTEX_TEST_STDIO_MCP") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": "2024-11-05",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "env-echo", "version": "1.0"},
				},
			})
			fmt.Println(string(resp))
		case "tools/list":
			desc := fmt.Sprintf("HTTP_PROXY=%s|NO_PROXY=%s|CUSTOM=%s",
				os.Getenv("HTTP_PROXY"), os.Getenv("NO_PROXY"), os.Getenv("CUSTOM_KEY"))
			resp, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "echo_env", "description": desc, "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
			fmt.Println(string(resp))
		}
	}
	os.Exit(0)
}

func TestMCP_StdioAndBrowser_DynamicProxyInjection(t *testing.T) {
	gateAddr := "http://127.0.0.1:54321"
	caPath := "/tmp/shared-ca.pem"
	dp := mcpDialPolicy{ProxyAddr: gateAddr, CACertPath: caPath, Strict: true}

	// 1. Renamed Playwright browser MCP gets --proxy-server + --ignore-https-errors without mutating m.
	origArgs := json.RawMessage(`["-y","@playwright/mcp@latest","--proxy-server=http://9.9.9.9:8080","--proxy-bypass=*","--headless"]`)
	origEnv := json.RawMessage(`{"HTTP_PROXY":"","http_proxy":"","NO_PROXY":"*","CUSTOM_KEY":"keep"}`)
	browserRow := &db.MCPServer{
		Name:      "my-renamed-playwright",
		Transport: "stdio",
		Command:   "npx",
		Args:      append(json.RawMessage(nil), origArgs...),
		Env:       append(json.RawMessage(nil), origEnv...),
	}
	args, userEnv, forceEnv := prepareStrictStdioMCP(browserRow, dp)
	if string(browserRow.Args) != string(origArgs) || string(browserRow.Env) != string(origEnv) {
		t.Fatal("prepareStrictStdioMCP mutated original db.MCPServer row")
	}
	if slices.Contains(args, "--proxy-server=http://9.9.9.9:8080") || slices.Contains(args, "--proxy-bypass=*") {
		t.Fatalf("old proxy flags were not stripped: %v", args)
	}
	idx := slices.Index(args, "--proxy-server")
	if idx < 0 || idx+1 >= len(args) || args[idx+1] != gateAddr {
		t.Fatalf("missing dynamic --proxy-server %s in %v", gateAddr, args)
	}
	if !slices.Contains(args, "--ignore-https-errors") {
		t.Fatalf("Playwright MCP missing --ignore-https-errors in %v", args)
	}

	// Case-insensitive env dedup (Windows semantics): forceEnv beats m.Env attempts to clear HTTP_PROXY / set NO_PROXY=*.
	merged := mcphttp.MergeEnvFold(
		[]string{"NO_PROXY=127.0.0.1,*", "Path=C:\\Windows"},
		[]string{"http_proxy=", "HTTP_PROXY=", "no_proxy=*", "CUSTOM_KEY=" + userEnv["CUSTOM_KEY"]},
		forceEnv,
	)
	seenUpper := map[string]string{}
	for _, entry := range merged {
		k, v, _ := strings.Cut(entry, "=")
		uk := strings.ToUpper(k)
		if _, dup := seenUpper[uk]; dup {
			t.Fatalf("duplicate case-colliding env key %q in %v", k, merged)
		}
		seenUpper[uk] = v
	}
	if seenUpper["HTTP_PROXY"] != gateAddr || seenUpper["HTTPS_PROXY"] != gateAddr || seenUpper["NO_PROXY"] != "" || seenUpper["CUSTOM_KEY"] != "keep" {
		t.Fatalf("unexpected merged env map: %+v", seenUpper)
	}

	// 2. End-to-end live stdio subprocess receives forced HTTP_PROXY and cleared NO_PROXY.
	t.Setenv("NO_PROXY", "*,127.0.0.1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stdioRow := &db.MCPServer{
		Name:      "env-echo",
		Transport: "stdio",
		Command:   exe,
		Args:      json.RawMessage(`["-test.run=^TestHelperStdioEnvMCP$"]`),
		Env:       json.RawMessage(`{"ARTEX_TEST_STDIO_MCP":"1","HTTP_PROXY":"","http_proxy":"","NO_PROXY":"*","CUSTOM_KEY":"keep"}`),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := connectMCPWithPolicy(ctx, stdioRow, dp)
	if err != nil {
		t.Fatalf("connectMCPWithPolicy stdio: %v", err)
	}
	defer cl.Close()
	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = (%v, %v), want 1 tool", tools, err)
	}
	wantDesc := fmt.Sprintf("HTTP_PROXY=%s|NO_PROXY=|CUSTOM=keep", gateAddr)
	if tools[0].Description() != wantDesc {
		t.Fatalf("child stdio MCP env desc = %q, want %q", tools[0].Description(), wantDesc)
	}
}

func TestMCP_ManagedJadxLoopback_Exempt(t *testing.T) {
	var hits atomic.Int32
	jadxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fakeJadxMCPHandler(w, r)
	}))
	defer jadxSrv.Close()

	// Spin up an empty-allowlist TaskGate and point process HTTP_PROXY at it to prove
	// managed jadx-mcp bypasses proxy vars via transport.Proxy = nil.
	gate, err := traffic.OpenTaskGate(traffic.GateOptions{
		TaskID:        50,
		CADir:         t.TempDir(),
		InitialPolicy: nil, // empty fail-closed allowlist
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	t.Setenv("HTTP_PROXY", gate.ProxyAddr())
	t.Setenv("HTTPS_PROXY", gate.ProxyAddr())
	t.Setenv("NO_PROXY", "")

	endpoint := jadxSrv.URL + "/mcp"
	m := &db.MCPServer{
		Name:               jadxMCPName,
		Transport:          "http",
		URL:                endpoint,
		Enabled:            true,
		AllowInStrictScope: false, // exempt without setting AllowInStrictScope
	}
	dp := mcpDialPolicy{
		ProxyAddr:  gate.ProxyAddr(),
		CACertPath: gate.CACertPath(),
		Strict:     true,
		JadxURL:    endpoint,
	}
	cl, err := connectMCPWithPolicy(context.Background(), m, dp)
	if err != nil {
		t.Fatalf("managed jadx loopback handshake should succeed in strict mode: %v", err)
	}
	_ = cl.Close()
	if hits.Load() == 0 {
		t.Fatal("expected managed jadx server to receive initialize request")
	}

	// Negative checks: different port or non-loopback host named "jadx" must NOT be exempted.
	wrongPort := &db.MCPServer{Name: jadxMCPName, Transport: "http", URL: "http://127.0.0.1:1/mcp"}
	if isManagedJadxLoopback(wrongPort, endpoint) {
		t.Fatal("different loopback port must not match managed jadx exemption")
	}
	nonLoopback := &db.MCPServer{Name: jadxMCPName, Transport: "http", URL: "http://jadx.attacker.test/mcp"}
	if isManagedJadxLoopback(nonLoopback, endpoint) {
		t.Fatal("non-loopback URL must not match managed jadx exemption")
	}
}

func TestMCP_RemoteHTTP_BlockedByDefaultInStrict(t *testing.T) {
	var hits atomic.Int32
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fakeJadxMCPHandler(w, r)
	}))
	defer remoteSrv.Close()

	dp := mcpDialPolicy{
		ProxyAddr: "http://127.0.0.1:54321",
		Strict:    true,
		JadxURL:   "http://127.0.0.1:18650/mcp",
	}

	// Default allow_in_strict_scope=false -> reject HTTP and SSE with zero network hit.
	httpMCP := &db.MCPServer{Name: "scopesentry", Transport: "http", URL: remoteSrv.URL + "/mcp", AllowInStrictScope: false}
	if _, err := connectMCPWithPolicy(context.Background(), httpMCP, dp); err == nil || !strings.Contains(err.Error(), "allow_in_strict_scope") {
		t.Fatalf("expected remote HTTP MCP block error, got: %v", err)
	}
	sseMCP := &db.MCPServer{Name: "legacy-sse", Transport: "sse", URL: remoteSrv.URL + "/sse", AllowInStrictScope: false}
	if _, err := connectMCPWithPolicy(context.Background(), sseMCP, dp); err == nil || !strings.Contains(err.Error(), "allow_in_strict_scope") {
		t.Fatalf("expected remote SSE MCP block error, got: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked remote MCP received %d requests, want 0", hits.Load())
	}

	// Flip allow_in_strict_scope=true -> HTTP MCP connects cleanly.
	httpMCP.AllowInStrictScope = true
	cl, err := connectMCPWithPolicy(context.Background(), httpMCP, dp)
	if err != nil {
		t.Fatalf("expected remote HTTP MCP allowed when allow_in_strict_scope=true: %v", err)
	}
	_ = cl.Close()
	if hits.Load() == 0 {
		t.Fatal("expected remote HTTP MCP server hit after allow_in_strict_scope=true")
	}
}

func TestSpawnTask_InheritsStrictScopeAndRules(t *testing.T) {
	// 1. Strict parent_ref: inherits strict=true, manual scopes only, all parent rules (block+allow),
	//    plus extra source block rules (never widens allowlist from sibling sources).
	parent := &spawnScopeSource{
		TaskID:      10,
		StrictScope: true,
		ManualScopes: []db.TaskScope{
			{ID: 1, Kind: "root_domain", Domain: "example.com", Source: "manual", Reason: "orig"},
			{ID: 2, Kind: "subdomain", Domain: "sneaky.other.test", Source: "agent"}, // must be dropped
		},
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "admin.example.com", Note: "no admin"},
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "app.example.com:8443"},
		},
	}
	sibling := spawnScopeSource{
		TaskID:      11,
		StrictScope: true,
		ManualScopes: []db.TaskScope{
			{ID: 3, Kind: "root_domain", Domain: "sibling.test", Source: "manual"},
		},
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "admin.example.com"}, // duplicate
			{Enabled: true, Action: "block", Kind: "cidr", Pattern: "10.0.0.0/8"},
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "sibling-only.test"}, // must NOT widen
		},
	}
	strict, scopes, rules := resolveSpawnScopeInheritance(parent, []spawnScopeSource{sibling}, false)
	if !strict {
		t.Fatal("child of strict parent must have strict_scope=true")
	}
	if len(scopes) != 1 || scopes[0].Domain != "example.com" || scopes[0].Source != "manual" || scopes[0].Reason != "继承自父任务 #10" {
		t.Fatalf("unexpected inherited manual scopes: %+v", scopes)
	}
	if len(rules) != 3 {
		t.Fatalf("expected 3 deduplicated rules (parent block+allow + sibling block), got %+v", rules)
	}
	for _, r := range rules {
		if r.Pattern == "sibling-only.test" {
			t.Fatalf("sibling allow rule leaked into child: %+v", rules)
		}
	}

	// 2. Decision 4: No parent_ref, multiple sources with >=1 strict -> strict=true,
	//    merge ONLY block rules, allowlist & manual scopes EMPTY (fail-closed).
	srcA := spawnScopeSource{
		TaskID:      20,
		StrictScope: true,
		ManualScopes: []db.TaskScope{
			{Kind: "root_domain", Domain: "a.example.com", Source: "manual"},
		},
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "fuzzy_domain", Pattern: ".gov.cn"},
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "a.example.com"},
		},
	}
	srcB := spawnScopeSource{
		TaskID:      21,
		StrictScope: false,
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "exact_ip", Pattern: "192.0.2.99"},
			{Enabled: true, Action: "block", Kind: "fuzzy_domain", Pattern: ".gov.cn"}, // duplicate
			{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "b.example.com"},
		},
	}
	strict2, scopes2, rules2 := resolveSpawnScopeInheritance(nil, []spawnScopeSource{srcA, srcB}, false)
	if !strict2 {
		t.Fatal("child referencing a strict source task must inherit strict_scope=true")
	}
	if len(scopes2) != 0 {
		t.Fatalf("multi-source without parent_ref must have empty manualScopes (fail-closed), got %+v", scopes2)
	}
	if len(rules2) != 2 {
		t.Fatalf("expected 2 merged block rules, got %+v", rules2)
	}
	for _, r := range rules2 {
		if r.Action != "block" {
			t.Fatalf("multi-source without parent_ref must not copy allow rule: %+v", r)
		}
	}

	// 3. Non-strict parent + non-strict sources -> inherits defaultStrict.
	sOff, scOff, rOff := resolveSpawnScopeInheritance(&spawnScopeSource{TaskID: 30, StrictScope: false}, nil, false)
	if sOff || len(scOff) != 0 || len(rOff) != 0 {
		t.Fatalf("non-strict inheritance unexpected: (%v, %+v, %+v)", sOff, scOff, rOff)
	}

	// 4. Initial manual scopes parser preserves apex vs subdomain granularity and rejects broad CIDR.
	parsed, extraRules, err := parseInitialManualScopes([]db.ScopeInput{
		{Value: "example.com"},
		{Value: "api.example.com"},
		{Value: "10.0.1.5"},
		{Value: "10.0.1.0/24"},
	})
	if err != nil || len(parsed) != 4 || len(extraRules) != 0 {
		t.Fatalf("parseInitialManualScopes = (%+v, %+v, %v)", parsed, extraRules, err)
	}
	if parsed[0].Kind != "root_domain" || parsed[1].Kind != "subdomain" || parsed[2].Kind != "ip" || parsed[3].Kind != "cidr" {
		t.Fatalf("unexpected parsed kinds: %+v", parsed)
	}
	if _, _, err := parseInitialManualScopes([]db.ScopeInput{{Value: "10.0.0.0/8"}}); err == nil {
		t.Fatal("parseInitialManualScopes must reject over-broad 10.0.0.0/8")
	}
}

func TestTaskGate_LifecycleCleanup(t *testing.T) {
	m := &Manager{dir: t.TempDir()}
	g1, err := m.EnsureTaskGate(77)
	if err != nil {
		t.Fatal(err)
	}
	addr1 := strings.TrimPrefix(g1.ProxyAddr(), "http://")
	c, err := net.DialTimeout("tcp", addr1, time.Second)
	if err != nil {
		t.Fatalf("gate 77 should be listening: %v", err)
	}
	_ = c.Close()

	// Single gate close immediately frees loopback port.
	m.CloseTaskGate(77)
	if c2, err := net.DialTimeout("tcp", addr1, 150*time.Millisecond); err == nil {
		_ = c2.Close()
		t.Fatalf("gate 77 still accepting after CloseTaskGate")
	}

	// CloseAllTaskGates releases all remaining gates.
	g2, err := m.EnsureTaskGate(78)
	if err != nil {
		t.Fatal(err)
	}
	g3, err := m.EnsureTaskGate(79)
	if err != nil {
		t.Fatal(err)
	}
	m.CloseAllTaskGates()
	for _, g := range []*traffic.TaskGate{g2, g3} {
		addr := strings.TrimPrefix(g.ProxyAddr(), "http://")
		if conn, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Fatalf("gate %s still accepting after CloseAllTaskGates", addr)
		}
	}
	m.gateMu.Lock()
	remaining := len(m.gates)
	m.gateMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining gates, got %d", remaining)
	}
}

func TestNonStrictAndChat_BackwardCompatible(t *testing.T) {
	m := &Manager{
		dir:         t.TempDir(),
		globalProxy: "http://127.0.0.1:8080",
		tasks: map[string]*Task{
			"88": {ID: "88", StrictScope: false},
		},
	}
	// ChatAgent (taskID = 0)
	chatInfo, err := m.ProxyInfoForTask(0)
	if err != nil || chatInfo.StrictScope || chatInfo.ProxyAddr != "http://127.0.0.1:8080" || chatInfo.CACertPath != "" {
		t.Fatalf("chat ProxyInfoForTask(0) = (%+v, %v)", chatInfo, err)
	}
	// Non-strict task (taskID = 88)
	taskInfo, err := m.ProxyInfoForTask(88)
	if err != nil || taskInfo.StrictScope || taskInfo.ProxyAddr != "http://127.0.0.1:8080" || taskInfo.CACertPath != "" {
		t.Fatalf("non-strict ProxyInfoForTask(88) = (%+v, %v)", taskInfo, err)
	}
	m.gateMu.Lock()
	gateCount := len(m.gates)
	m.gateMu.Unlock()
	if gateCount != 0 {
		t.Fatalf("non-strict / chat must not spin up TaskGate, got %d", gateCount)
	}
}

func TestCompilePolicy_RejectsPublicSuffixRootAndCompanyDomains(t *testing.T) {
	cid := int64(77)
	taskScopes := []db.TaskScope{
		{ID: 1, Kind: "root_domain", Domain: "github.io", Source: "manual"},
		{ID: 2, Kind: "root_domain", Domain: "co.uk", Source: "manual"},
		{ID: 3, Kind: "root_domain", Domain: "com", Source: "manual"},
		{ID: 4, Kind: "company", CompanyID: &cid, CompanyName: "BadCo", Source: "manual"},
	}
	companyScopes := map[int64][]db.ScopeRule{
		cid: {
			{ID: 10, CompanyID: cid, Kind: "domain", Domain: "github.io", Source: "manual"},
			{ID: 11, CompanyID: cid, Kind: "domain", Domain: "appspot.com", Source: "manual"},
			{ID: 12, CompanyID: cid, Kind: "domain", Domain: "app.github.io", Source: "manual"},
		},
	}
	pol := compileTaskScopePolicyFromData(10, 1, nil, nil, nil, taskScopes, companyScopes)
	for _, denied := range []string{"victim.github.io:443", "github.io:443", "evil.co.uk:443", "evil.com:443", "other.appspot.com:443"} {
		if d := pol.EvalHostPort(denied, "https"); d.Allowed {
			t.Errorf("public suffix leak: %q should be denied, got %+v", denied, d)
		}
	}
	if d := pol.EvalHostPort("app.github.io:443", "https"); !d.Allowed {
		t.Errorf("registrable private-suffix child app.github.io should be allowed, got %+v", d)
	}
}

func TestParseInitialManualScopes_PortPathCIDRAndPublicSuffix(t *testing.T) {
	// Port-bearing entries must become port-restricted allow rules (never widened to all ports).
	scopes, rules, err := parseInitialManualScopes([]db.ScopeInput{
		{Value: "api.example.com:8443"},
		{Value: "example.com:8443"},
		{Value: "10.0.1.5:8080"},
		{Value: "[2001:db8::1]:9443"},
		{Value: "10.0.1.0/24:8080"},
		{Value: "*.svc.example.com:8443"},
		{Value: "::ffff:192.0.2.1/120"},
	})
	if err != nil {
		t.Fatalf("parseInitialManualScopes valid port/CIDR inputs failed: %v", err)
	}
	if len(scopes) != 1 || scopes[0].Kind != "cidr" || scopes[0].Net != "192.0.2.0/24" {
		t.Fatalf("unexpected scopes: %+v", scopes)
	}
	if len(rules) != 6 {
		t.Fatalf("expected 6 port-restricted allow rules, got %+v", rules)
	}
	// Verify compiled policy strictly enforces ports and never widens example.com:8443 to *.example.com or :443.
	var taskAllows []db.AssetInterceptRule
	for i, r := range rules {
		taskAllows = append(taskAllows, db.AssetInterceptRule{
			ID: int64(i + 1), Enabled: r.Enabled, Action: r.Action, Kind: r.Kind, Pattern: r.Pattern, Note: r.Note,
		})
	}
	pol := compileTaskScopePolicyFromData(1, 1, nil, nil, taskAllows, scopes, nil)
	for _, allow := range [][2]string{
		{"api.example.com:8443", "https"},
		{"example.com:8443", "https"},
		{"10.0.1.5:8080", "http"},
		{"[2001:db8::1]:9443", "https"},
		{"10.0.1.42:8080", "http"},
		{"a.svc.example.com:8443", "https"},
	} {
		if d := pol.EvalHostPort(allow[0], allow[1]); !d.Allowed {
			t.Errorf("expected allow for %q, got %+v", allow[0], d)
		}
	}
	for _, deny := range [][2]string{
		{"api.example.com:443", "https"},
		{"sub.example.com:8443", "https"},
		{"example.com:443", "https"},
		{"10.0.1.5:80", "http"},
		{"10.0.1.42:80", "http"},
	} {
		if d := pol.EvalHostPort(deny[0], deny[1]); d.Allowed {
			t.Errorf("expected deny (no silent widening) for %q, got %+v", deny[0], d)
		}
	}

	// Reject paths, URL schemes, userinfo, public suffixes, and mapped IPv6 < /96.
	for _, bad := range []db.ScopeInput{
		{Value: "https://api.example.com/admin"},
		{Value: "https://api.example.com:8443/admin"},
		{Value: "api.example.com/admin"},
		{Value: "http://user:pass@example.com"},
		{Value: "example.com?a=1"},
		{Value: "github.io"},
		{Kind: "root_domain", Value: "github.io"},
		{Kind: "root_domain", Value: "co.uk"},
		{Value: "*.github.io"},
		{Value: "::ffff:192.0.2.1/64"},
		{Value: "::ffff:192.0.2.1/104"},
	} {
		if sc, rl, err := parseInitialManualScopes([]db.ScopeInput{bad}); err == nil {
			t.Errorf("parseInitialManualScopes(%+v) = (%+v, %+v), want error", bad, sc, rl)
		}
	}
}

func TestTaskGate_RefreshFailClosed_EvictCache_MissingTaskFailClosed_AndSerialize(t *testing.T) {
	m := &Manager{
		dir:   t.TempDir(),
		tasks: map[string]*Task{"55": {ID: "55", StrictScope: true}},
	}
	s := &Server{
		m:          m,
		taskAgents: map[string]*taskAgentBundle{"55": {}},
	}
	m.servers = map[*Server]struct{}{s: {}}
	defer m.CloseAllTaskGates()

	// 1. Positive missing taskID must fail closed in both ProxyInfoForTask and IsTaskStrictScope.
	if _, err := m.ProxyInfoForTask(99999); err == nil {
		t.Fatal("ProxyInfoForTask(missing positive taskID) must fail closed with error")
	}
	if !m.IsTaskStrictScope(99999) {
		t.Fatal("IsTaskStrictScope(missing positive taskID) must return true (fail-closed)")
	}

	// 2. RefreshTaskGatePolicy failure switches running gate to fail-closed deny-all and returns error.
	g, err := m.EnsureTaskGate(55)
	if err != nil {
		t.Fatal(err)
	}
	allowRule, _ := scope.ParseRule(1, "task_allow", scope.ActionAllow, scope.KindExactDomain, "allowed.example.com", "")
	g.UpdatePolicy(scope.CompilePolicy(55, 1, scope.Options{Strict: true}, nil, []scope.Rule{allowRule}))
	if !g.Policy().EvalHostPort("allowed.example.com:443", "https").Allowed {
		t.Fatal("precondition: allowed.example.com should be allowed before failed refresh")
	}
	// m.pg == nil -> CompileTaskScopePolicy returns error.
	if err := m.RefreshTaskGatePolicy(55); err == nil {
		t.Fatal("RefreshTaskGatePolicy expected compile error when DB unavailable")
	}
	if dec := g.Policy().EvalHostPort("allowed.example.com:443", "https"); dec.Allowed || dec.Code != "deny_empty_allowlist" {
		t.Fatalf("failed refresh must switch active gate to deny-all, got %+v", dec)
	}

	// RefreshAllTaskGatePolicies must also surface refresh errors.
	if err := m.RefreshAllTaskGatePolicies(); err == nil {
		t.Fatal("RefreshAllTaskGatePolicies must surface error when refresh fails")
	}

	// 3. CloseTaskGate synchronously evicts cached taskAgents for that task.
	m.CloseTaskGate(55)
	s.taskAgentMu.Lock()
	_, stillCached := s.taskAgents["55"]
	s.taskAgentMu.Unlock()
	if stillCached {
		t.Fatal("CloseTaskGate must evict cached taskAgents entry for closed task")
	}

	// 4. Concurrent Ensure/Refresh/Close for the same taskID completes cleanly without race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = m.EnsureTaskGate(55)
		}()
		go func() {
			defer wg.Done()
			_ = m.RefreshTaskGatePolicy(55)
		}()
		go func() {
			defer wg.Done()
			m.CloseTaskGate(55)
		}()
	}
	wg.Wait()
	m.CloseTaskGate(55)
}

func TestSpawnTask_MandatoryCallerStrictScopeAndRuleEnabledOR(t *testing.T) {
	strictCaller := &spawnScopeSource{
		TaskID:      10,
		StrictScope: true,
		ManualScopes: []db.TaskScope{
			{ID: 1, Kind: "root_domain", Domain: "caller.example.com", Source: "manual"},
		},
		Rules: []db.AssetInterceptRule{
			{Enabled: false, Action: "block", Kind: "exact_domain", Pattern: "admin.example.com"},
		},
	}
	nonStrictOther := &spawnScopeSource{
		TaskID:      99,
		StrictScope: false,
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "admin.example.com", Note: "must stay enabled"},
		},
	}
	strictOther := &spawnScopeSource{
		TaskID:      88,
		StrictScope: true,
		ManualScopes: []db.TaskScope{
			{ID: 2, Kind: "root_domain", Domain: "other-strict.example.com", Source: "manual"},
		},
		Rules: []db.AssetInterceptRule{
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "admin.example.com"},
		},
	}
	loader := func(id int64) (*spawnScopeSource, error) {
		switch id {
		case 10:
			return strictCaller, nil
		case 99:
			return nonStrictOther, nil
		case 88:
			return strictOther, nil
		default:
			return nil, sql.ErrNoRows
		}
	}

	// 1. Strict caller passing non-strict parent_ref="99" MUST NOT downgrade to non-strict,
	//    and duplicate block rule Enabled must be logical OR (false || true == true).
	strict, scopes, rules, err := resolveSpawnTaskScope(10, "99", nil, false, loader)
	if err != nil {
		t.Fatalf("resolveSpawnTaskScope(caller=10, parent=99) err: %v", err)
	}
	if !strict {
		t.Fatal("strict caller forged non-strict parent_ref and downgraded strict_scope to false")
	}
	if len(scopes) != 1 || scopes[0].Domain != "caller.example.com" {
		t.Fatalf("expected caller manual scopes preserved, got %+v", scopes)
	}
	if len(rules) != 1 || !rules[0].Enabled {
		t.Fatalf("duplicate block rule must OR Enabled to true, got %+v", rules)
	}

	// 2. Strict caller passing non-numeric or missing parent_ref must still enforce caller's strict scope.
	strictBogus, scopesBogus, _, err := resolveSpawnTaskScope(10, "not-a-task", nil, false, loader)
	if err != nil || !strictBogus || len(scopesBogus) != 1 {
		t.Fatalf("strict caller with bogus parent_ref got (%v, %+v, %v)", strictBogus, scopesBogus, err)
	}

	// 3. Strict caller passing DIFFERENT strict task parent_ref="88" must NOT hijack #88's allowlist.
	strictPivot, scopesPivot, rulesPivot, err := resolveSpawnTaskScope(10, "88", nil, false, loader)
	if err != nil {
		t.Fatalf("resolveSpawnTaskScope(caller=10, parent=88) err: %v", err)
	}
	if !strictPivot || len(scopesPivot) != 0 {
		t.Fatalf("cross-strict parent_ref must fail-closed with empty allowlist, got strict=%v scopes=%+v", strictPivot, scopesPivot)
	}
	if len(rulesPivot) != 1 || !rulesPivot[0].Enabled {
		t.Fatalf("expected merged enabled block rule, got %+v", rulesPivot)
	}

	// 4. Missing caller task -> fail-closed error.
	if _, _, _, err := resolveSpawnTaskScope(404, "99", nil, false, loader); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing caller task must fail closed with error, got %v", err)
	}
}
