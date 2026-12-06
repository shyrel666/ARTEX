package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestRenderTemplateCommand(t *testing.T) {
	// command: string params shell-quoted; array → JSON (also quoted).
	got := renderTemplate("nmap -p {ports} {target}", map[string]any{
		"target": "10.0.0.1; rm -rf /", // injection attempt → must be single-quoted
		"ports":  []any{80.0, 443.0},
	}, shellQuote)
	if !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("target not shell-quoted: %q", got)
	}
	if strings.Contains(got, "rm -rf /'") && !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("possible injection leak: %q", got)
	}
	if strings.Contains(got, "{target}") || strings.Contains(got, "{ports}") {
		t.Fatalf("placeholders not replaced: %q", got)
	}
}

func TestRenderTemplateHTTP(t *testing.T) {
	// http: identity (no shell quoting) — raw substitution into url/body.
	got := renderTemplate("https://x/submit?flag={flag}", map[string]any{"flag": "CTF{abc}"}, identity)
	if got != "https://x/submit?flag=CTF{abc}" {
		t.Fatalf("http render: %q", got)
	}
}

func TestScalarStr(t *testing.T) {
	cases := []struct {
		v    any
		want string
		ok   bool
	}{
		{"hi", "hi", true},
		{true, "true", true},
		{float64(80), "80", true},   // integer-valued float → no decimal
		{float64(1.5), "1.5", true}, // real float
		{[]any{1, 2}, "", false},    // array → not scalar
		{map[string]any{}, "", false},
	}
	for _, c := range cases {
		got, ok := scalarStr(c.v)
		if ok != c.ok || (ok && got != c.want) {
			t.Fatalf("scalarStr(%v) = (%q,%v), want (%q,%v)", c.v, got, ok, c.want, c.ok)
		}
	}
}

func TestEnsureSchema(t *testing.T) {
	// empty → thin {args:string}
	m := ensureSchema(nil)
	props, _ := m["properties"].(map[string]any)
	if _, ok := props["args"]; !ok {
		t.Fatalf("empty schema should default to args: %v", m)
	}
	// non-empty → passthrough
	raw := json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}}}`)
	m2 := ensureSchema(raw)
	p2, _ := m2["properties"].(map[string]any)
	if _, ok := p2["target"]; !ok {
		t.Fatalf("non-empty schema should pass through: %v", m2)
	}
}

func TestShellQuote(t *testing.T) {
	want := `'a'\''b'`
	if runtime.GOOS == "windows" && localCommandShell != "bash" {
		want = `'a''b'`
	}
	if got := shellQuote("a'b"); got != want {
		t.Fatalf("shellQuote(a'b) = %q", got)
	}
}

func TestRunCommandToolLiteralParams(t *testing.T) {
	command := `printf '%s' {name}`
	if runtime.GOOS == "windows" && localCommandShell != "bash" {
		command = `Write-Output {name}`
	}
	spec, err := json.Marshal(commandExec{Command: command})
	if err != nil {
		t.Fatal(err)
	}
	want := "O'Brien ‘hello’ {other}"
	res, err := (&Server{}).runCommandTool(t.Context(), spec,
		map[string]any{"name": want, "other": "world"}, nil)
	if err != nil || res.IsError || len(res.Content) == 0 {
		t.Fatalf("runCommandTool = %+v, %v", res, err)
	}
	if got := strings.TrimSpace(res.Content[0].Text); got != want {
		t.Fatalf("rendered argument = %q, want %q", got, want)
	}
}

func TestHTTPToolConfiguredProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "test.invalid" {
			t.Errorf("proxy request URL = %q", r.URL)
		}
		_, _ = io.WriteString(w, "proxied")
	}))
	defer proxy.Close()
	for _, addr := range []string{proxy.URL, strings.TrimPrefix(proxy.URL, "http://")} {
		spec, err := json.Marshal(httpExec{URL: "http://test.invalid/resource", Proxy: addr})
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&Server{}).runHTTPTool(t.Context(), spec, nil, nil)
		if err != nil || res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, "proxied") {
			t.Fatalf("runHTTPTool = %+v, %v", res, err)
		}
	}
}

func TestHTTPToolInvalidProxyRefusesFallback(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request bypassed the configured proxy")
	}))
	defer origin.Close()
	for _, spec := range []httpExec{
		{URL: origin.URL, Proxy: "http://"},
		{URL: origin.URL, UseRecordingProxy: true},
	} {
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&Server{}).runHTTPTool(t.Context(), raw, nil, nil)
		if err != nil || !res.IsError {
			t.Fatalf("runHTTPTool = %+v, %v", res, err)
		}
	}
}

func TestCustomHTTPErrorOmitsRequestCredentials(t *testing.T) {
	const marker = "fixture-private-value"
	for _, spec := range []httpExec{
		{URL: "http://fixture.invalid/" + marker + "%zz"},
		{URL: "fixture://example.invalid/request?key=" + marker},
		{URL: "http://example.invalid/", Proxy: "http://user:" + marker + "@%zz"},
	} {
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		result, err := (&Server{}).runHTTPTool(t.Context(), raw, nil, nil)
		if err != nil || !result.IsError || len(result.Content) == 0 ||
			strings.Contains(result.Content[0].Text, marker) {
			t.Fatal("tool failure must report an error without exposing the configured URL")
		}
	}
}

func TestMCPDiscoveryErrorOmitsResponseCredentials(t *testing.T) {
	const marker = "fixture-private-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, r.Header.Get("X-Fixture"), http.StatusUnauthorized)
	}))
	defer srv.Close()
	m := &db.MCPServer{Transport: "http", URL: srv.URL, Env: json.RawMessage(`{"X-Fixture":"fixture-private-value"}`)}
	if err := (&Server{}).discoverAndCacheMCP(t.Context(), m); err == nil || strings.Contains(err.Error(), marker) {
		t.Fatal("discovery failure must omit the remote response body")
	}
	if err := externalToolError("连接 MCP 失败", context.Canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation must remain distinguishable")
	}
}

func TestHTTPToolRecordingProxyAddress(t *testing.T) {
	proxy, err := traffic.Open(t.TempDir(), "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	s := &Server{m: &Manager{traffic: proxy, trafficOn: true}}
	tr, err := s.httpProxyTransport(t.Context(), httpExec{UseRecordingProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://test.invalid/resource", nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := tr.Proxy(req)
	if err != nil || addr == nil || addr.String() != proxy.ProxyAddr() {
		t.Fatalf("proxy URL = %v, %v; want %q", addr, err, proxy.ProxyAddr())
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("recording proxy CA was not configured")
	}
}

// TestExecPython runs a real Python script end-to-end: it must read params from
// stdin JSON and the mirrored env var, then print — verifying the whole script
// param-passing path. Skips if no python3.
func TestExecPython(t *testing.T) {
	interp, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	code := `import json,sys,os
a = json.load(sys.stdin)
print("stdin_target=" + a["target"])
print("env_target=" + os.environ.get("TOOL_TARGET",""))
print("port=" + str(a["port"]))
`
	out, err := execPython(context.Background(), interp, "test", code,
		map[string]any{"target": "example.com", "port": float64(8080)},
		t.TempDir(), nil, 10*time.Second)
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	for _, want := range []string{"stdin_target=example.com", "env_target=example.com", "port=8080"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

// TestRunHTTPTool functionally exercises the http executor against a local server:
// method/url/header/body templates are rendered from params, the request is sent,
// and the response status+body are returned. No recording proxy → s.m untouched.
func TestRunHTTPTool(t *testing.T) {
	var gotMethod, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     srv.URL + "/submit?flag={flag}",
		"headers": map[string]string{"Authorization": "Bearer {token}"},
		"body":    `{"flag":"{flag}"}`,
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw,
		map[string]any{"flag": "CTF{x}", "token": "sekret"}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	_ = json.Unmarshal([]byte(res.Content[0].Text), &out)

	if gotMethod != "POST" {
		t.Fatalf("method: %q", gotMethod)
	}
	if gotAuth != "Bearer sekret" {
		t.Fatalf("header template not rendered: %q", gotAuth)
	}
	if gotBody != `{"flag":"CTF{x}"}` {
		t.Fatalf("body template not rendered: %q", gotBody)
	}
	if out.Status != 201 || !strings.Contains(out.Body, `"ok":true`) {
		t.Fatalf("response not captured: %+v", out)
	}
}

func TestDetectPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if p := detectPython(); p == "" {
		t.Fatal("detectPython returned empty despite python3 on PATH")
	}
}

// The http tool must truncate an oversized response through norma's Capture, the
// same valve every other tool uses — a session with no OutputDir falls back to a
// head+tail cut, so a body far past the default cap comes back shortened.
func TestHTTPToolTruncatesLargeBody(t *testing.T) {
	big := strings.Repeat("x", 40000) // past Capture's 30000 default
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": srv.URL})
	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	out := res.Flatten()
	if len(out) >= 40000 {
		t.Fatalf("oversized http body was not truncated: len=%d", len(out))
	}
}
