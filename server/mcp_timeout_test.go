package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const serverMCPStdioHelperEnv = "ARTEX_SERVER_MCP_TIMEOUT_HELPER"

func TestMCPServerStdioHelperProcess(t *testing.T) {
	if os.Getenv(serverMCPStdioHelperEnv) == "" {
		return
	}
	type rpcReq struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	type rpcResp struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req rpcReq
		if json.Unmarshal(scanner.Bytes(), &req) != nil {
			os.Exit(2)
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		var result json.RawMessage
		switch req.Method {
		case "initialize":
			result = json.RawMessage(`{}`)
		case "tools/list":
			result = json.RawMessage(`{"tools":[{"name":"slow","inputSchema":{"type":"object"}},{"name":"fast","inputSchema":{"type":"object"}}]}`)
		case "tools/call":
			var params struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &params)
			if params.Name == "slow" {
				time.Sleep(3 * time.Second)
			}
			result = json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)
		default:
			result = json.RawMessage(`{}`)
		}
		if encoder.Encode(rpcResp{JSONRPC: "2.0", ID: req.ID, Result: result}) != nil {
			os.Exit(2)
		}
	}
	os.Exit(0)
}

func TestMCPConnectPassesTimeoutAcrossTransports(t *testing.T) {
	findTool := func(t *testing.T, cl mcpClient, suffix string) func() (string, bool) {
		t.Helper()
		tools, err := cl.Tools(t.Context())
		if err != nil {
			t.Fatalf("Tools(): %v", err)
		}
		for _, tl := range tools {
			if strings.HasSuffix(tl.Name(), "__"+suffix) {
				tool := tl
				return func() (string, bool) {
					res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
					if err != nil {
						t.Fatalf("tool %s returned Go error: %v", tool.Name(), err)
					}
					var text strings.Builder
					for _, blk := range res.Content {
						text.WriteString(blk.Text)
					}
					return text.String(), res.IsError
				}
			}
		}
		t.Fatalf("tool ending in __%s not found", suffix)
		return nil
	}

	t.Run("http", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusOK)
				return
			}
			var req struct {
				ID     int             `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			var result any = map[string]any{}
			switch req.Method {
			case "tools/list":
				result = map[string]any{"tools": []any{
					map[string]any{"name": "fast", "inputSchema": map[string]any{"type": "object"}},
					map[string]any{"name": "slow", "inputSchema": map[string]any{"type": "object"}},
				}}
			case "tools/call":
				var params struct {
					Name string `json:"name"`
				}
				_ = json.Unmarshal(req.Params, &params)
				if params.Name == "slow" {
					select {
					case <-time.After(3 * time.Second):
					case <-r.Context().Done():
						return
					}
				}
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		}))
		defer srv.Close()

		// Zero timeout (default) works normally.
		cl0, err := connectMCP(t.Context(), &db.MCPServer{Name: "h0", Transport: "http", URL: srv.URL, TimeoutSeconds: 0})
		if err != nil {
			t.Fatalf("connectMCP http default: %v", err)
		}
		defer cl0.Close()
		if text, isErr := findTool(t, cl0, "fast")(); isErr || text != "ok" {
			t.Fatalf("http default fast call = %q, isErr=%v", text, isErr)
		}

		// Custom 1s timeout cuts off the 3s slow tool call.
		cl1, err := connectMCP(t.Context(), &db.MCPServer{Name: "h1", Transport: "http", URL: srv.URL, TimeoutSeconds: 1})
		if err != nil {
			t.Fatalf("connectMCP http 1s: %v", err)
		}
		defer cl1.Close()
		start := time.Now()
		text, isErr := findTool(t, cl1, "slow")()
		elapsed := time.Since(start)
		if !isErr || (!strings.Contains(strings.ToLower(text), "deadline") && !strings.Contains(strings.ToLower(text), "timeout")) {
			t.Fatalf("http 1s slow call = %q, isErr=%v; want timeout error", text, isErr)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("http 1s slow call took %v, want timeout near 1s", elapsed)
		}
	})

	t.Run("sse", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		sessions := map[string]chan []byte{}
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				sid := strings.ToLower(rand.Text())
				ch := make(chan []byte, 8)
				mu.Lock()
				sessions[sid] = ch
				mu.Unlock()
				defer func() {
					mu.Lock()
					delete(sessions, sid)
					mu.Unlock()
				}()
				w.Header().Set("Content-Type", "text/event-stream")
				flusher := w.(http.Flusher)
				fmt.Fprintf(w, "event: endpoint\ndata: /message?sid=%s\n\n", sid)
				flusher.Flush()
				for {
					select {
					case payload := <-ch:
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
						flusher.Flush()
					case <-r.Context().Done():
						return
					}
				}
			case "/message":
				sid := r.URL.Query().Get("sid")
				mu.Lock()
				ch := sessions[sid]
				mu.Unlock()
				if ch == nil {
					http.Error(w, "unknown session", http.StatusBadRequest)
					return
				}
				var req struct {
					ID     int             `json:"id"`
					Method string          `json:"method"`
					Params json.RawMessage `json:"params"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				if req.ID == 0 {
					return
				}
				var delay time.Duration
				var result any = map[string]any{}
				switch req.Method {
				case "tools/list":
					result = map[string]any{"tools": []any{
						map[string]any{"name": "fast", "inputSchema": map[string]any{"type": "object"}},
						map[string]any{"name": "slow", "inputSchema": map[string]any{"type": "object"}},
					}}
				case "tools/call":
					var params struct {
						Name string `json:"name"`
					}
					_ = json.Unmarshal(req.Params, &params)
					if params.Name == "slow" {
						delay = 3 * time.Second
					}
					result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
				}
				payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
				if delay > 0 {
					go func() {
						select {
						case <-time.After(delay):
						case <-done:
							return
						}
						select {
						case ch <- payload:
						case <-done:
						default:
						}
					}()
					return
				}
				ch <- payload
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cl0, err := connectMCP(t.Context(), &db.MCPServer{Name: "s0", Transport: "sse", URL: srv.URL + "/sse", TimeoutSeconds: 0})
		if err != nil {
			t.Fatalf("connectMCP sse default: %v", err)
		}
		defer cl0.Close()
		if text, isErr := findTool(t, cl0, "fast")(); isErr || text != "ok" {
			t.Fatalf("sse default fast call = %q, isErr=%v", text, isErr)
		}

		cl1, err := connectMCP(t.Context(), &db.MCPServer{Name: "s1", Transport: "sse", URL: srv.URL + "/sse", TimeoutSeconds: 1})
		if err != nil {
			t.Fatalf("connectMCP sse 1s: %v", err)
		}
		defer cl1.Close()
		start := time.Now()
		text, isErr := findTool(t, cl1, "slow")()
		elapsed := time.Since(start)
		if !isErr || !strings.Contains(strings.ToLower(text), "deadline") {
			t.Fatalf("sse 1s slow call = %q, isErr=%v; want deadline exceeded", text, isErr)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("sse 1s slow call took %v, want timeout near 1s", elapsed)
		}
	})

	t.Run("stdio", func(t *testing.T) {
		t.Parallel()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		argsJSON, _ := json.Marshal([]string{"-test.run=^TestMCPServerStdioHelperProcess$"})
		// Override ARTEX_PG_DSN so the child test binary skips TestMain's PG
		// advisory lock (already held by the parent test process) immediately.
		envJSON, _ := json.Marshal(map[string]string{
			serverMCPStdioHelperEnv: "1",
			"ARTEX_PG_DSN":          "invalid",
		})

		hsCtx, hsCancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer hsCancel()
		cl0, err := connectMCP(hsCtx, &db.MCPServer{
			Name: "p0", Transport: "stdio", Command: exe, Args: argsJSON, Env: envJSON, TimeoutSeconds: 0,
		})
		if err != nil {
			t.Fatalf("connectMCP stdio default: %v", err)
		}
		defer cl0.Close()
		if text, isErr := findTool(t, cl0, "fast")(); isErr || text != "ok" {
			t.Fatalf("stdio default fast call = %q, isErr=%v", text, isErr)
		}

		cl1, err := connectMCP(t.Context(), &db.MCPServer{
			Name: "p1", Transport: "stdio", Command: exe, Args: argsJSON, Env: envJSON, TimeoutSeconds: 1,
		})
		if err != nil {
			t.Fatalf("connectMCP stdio 1s: %v", err)
		}
		defer cl1.Close()
		start := time.Now()
		text, isErr := findTool(t, cl1, "slow")()
		elapsed := time.Since(start)
		if !isErr || !strings.Contains(strings.ToLower(text), "deadline") {
			t.Fatalf("stdio 1s slow call = %q, isErr=%v; want deadline exceeded", text, isErr)
		}
		if elapsed > 2500*time.Millisecond {
			t.Fatalf("stdio 1s slow call took %v, want timeout near 1s", elapsed)
		}
	})
}

func TestMCPPlatformToolsTimeout(t *testing.T) {
	m := openRouteTestManager(t)
	s := &Server{m: m}

	// Both create_mcp and update_mcp schemas expose timeout_seconds.
	for _, tl := range []struct {
		name   string
		schema map[string]any
	}{
		{"create_mcp", s.toolCreateMCP().InputSchema()},
		{"update_mcp", s.toolUpdateMCP().InputSchema()},
	} {
		props, _ := tl.schema["properties"].(map[string]any)
		if _, ok := props["timeout_seconds"]; !ok {
			t.Fatalf("%s schema missing timeout_seconds property", tl.name)
		}
	}

	callTool := func(t *testing.T, params map[string]any, create bool, wantErr bool) string {
		t.Helper()
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		tl := s.toolUpdateMCP()
		if create {
			tl = s.toolCreateMCP()
		}
		res, err := tl.Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatalf("%s Go error: %v", tl.Name(), err)
		}
		var out strings.Builder
		for _, blk := range res.Content {
			out.WriteString(blk.Text)
		}
		if res.IsError != wantErr {
			t.Fatalf("%s(%s) isError=%v (want %v), text=%q", tl.Name(), raw, res.IsError, wantErr, out.String())
		}
		return out.String()
	}

	findByName := func(t *testing.T, name string) *db.MCPServer {
		t.Helper()
		list, err := m.pg.ListMCP()
		if err != nil {
			t.Fatalf("ListMCP: %v", err)
		}
		for _, srv := range list {
			if srv.Name == name {
				return srv
			}
		}
		t.Fatalf("MCP %q not found", name)
		return nil
	}

	suffix := strings.ToLower(rand.Text())

	// 1. create_mcp omitting timeout_seconds -> 0.
	nDef := "pt-mcp-def-" + suffix
	callTool(t, map[string]any{
		"name":      nDef,
		"transport": "http",
		"url":       "https://fixture.invalid/mcp",
	}, true, false)
	if got := findByName(t, nDef); got.TimeoutSeconds != 0 {
		t.Fatalf("default created TimeoutSeconds = %d, want 0", got.TimeoutSeconds)
	}

	// 2. create_mcp with timeout_seconds=0 -> 0.
	nZero := "pt-mcp-zero-" + suffix
	callTool(t, map[string]any{
		"name":            nZero,
		"transport":       "http",
		"url":             "https://fixture.invalid/mcp",
		"timeout_seconds": 0,
	}, true, false)
	if got := findByName(t, nZero); got.TimeoutSeconds != 0 {
		t.Fatalf("explicit zero created TimeoutSeconds = %d, want 0", got.TimeoutSeconds)
	}

	// 3. create_mcp with valid custom timeout_seconds=300 -> 300.
	nCustom := "pt-mcp-custom-" + suffix
	callTool(t, map[string]any{
		"name":            nCustom,
		"transport":       "sse",
		"url":             "https://fixture.invalid/sse",
		"env":             map[string]any{"Authorization": "Bearer sample"},
		"timeout_seconds": 300,
	}, true, false)
	row := findByName(t, nCustom)
	if row.TimeoutSeconds != 300 {
		t.Fatalf("custom created TimeoutSeconds = %d, want 300", row.TimeoutSeconds)
	}

	// 4. create_mcp rejects invalid timeout_seconds clearly.
	for _, bad := range []any{-1, 5, 9, 1801, "not-an-int"} {
		msg := callTool(t, map[string]any{
			"name":            "pt-mcp-bad-" + suffix,
			"transport":       "http",
			"url":             "https://fixture.invalid/mcp",
			"timeout_seconds": bad,
		}, true, true)
		if strings.TrimSpace(msg) == "" {
			t.Fatalf("create_mcp(timeout_seconds=%v) returned empty error message", bad)
		}
	}

	// 5. update_mcp can patch ONLY timeout_seconds without touching env credentials.
	callTool(t, map[string]any{
		"id":              row.ID,
		"timeout_seconds": 600,
	}, false, false)
	row = findByName(t, nCustom)
	if row.TimeoutSeconds != 600 || !row.Enabled || !strings.Contains(string(row.Env), "Bearer sample") {
		t.Fatalf("after timeout-only patch: %+v", row)
	}

	// 6. update_mcp omitting timeout_seconds preserves custom 600.
	callTool(t, map[string]any{
		"id":      row.ID,
		"enabled": false,
	}, false, false)
	row = findByName(t, nCustom)
	if row.TimeoutSeconds != 600 || row.Enabled {
		t.Fatalf("after enabled-only patch: enabled=%v timeout=%d, want false/600", row.Enabled, row.TimeoutSeconds)
	}

	// 7. update_mcp passing timeout_seconds=0 preserves custom 600.
	callTool(t, map[string]any{
		"id":              row.ID,
		"timeout_seconds": 0,
	}, false, false)
	row = findByName(t, nCustom)
	if row.TimeoutSeconds != 600 {
		t.Fatalf("after zero timeout patch: timeout=%d, want preserved 600", row.TimeoutSeconds)
	}

	// 8. update_mcp rejects invalid timeout_seconds and preserves custom 600.
	for _, bad := range []any{-1, 9, 1801, "bad"} {
		callTool(t, map[string]any{
			"id":              row.ID,
			"timeout_seconds": bad,
		}, false, true)
	}
	row = findByName(t, nCustom)
	if row.TimeoutSeconds != 600 {
		t.Fatalf("after rejected patches: timeout=%d, want preserved 600", row.TimeoutSeconds)
	}

	// 9. Unit check applyMCPPatch directly for zero-preservation and validation.
	inMem := &db.MCPServer{Name: "unit", Transport: "http", URL: "https://fixture.invalid/mcp", TimeoutSeconds: 300}
	patchZero := []byte(`{"timeout_seconds":0}`)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(patchZero, &fields)
	if err := applyMCPPatch(inMem, patchZero, fields); err != nil {
		t.Fatalf("applyMCPPatch(0) unexpected err: %v", err)
	}
	if inMem.TimeoutSeconds != 300 {
		t.Fatalf("applyMCPPatch(0) mutated TimeoutSeconds to %d, want 300", inMem.TimeoutSeconds)
	}
	patchBad := []byte(`{"timeout_seconds":5}`)
	fields = nil
	_ = json.Unmarshal(patchBad, &fields)
	if err := applyMCPPatch(inMem, patchBad, fields); err == nil {
		t.Fatal("applyMCPPatch(5) succeeded, want validation error")
	}
}

func TestMCPAPITimeoutRoundTrip(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	defer s.Close()
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	findAPI := func(t *testing.T, id int64) map[string]any {
		t.Helper()
		code, out := do("GET", "/api/mcp", nil)
		if code != 200 {
			t.Fatalf("GET /api/mcp: %d %v", code, out)
		}
		servers, _ := out["servers"].([]any)
		for _, item := range servers {
			obj, _ := item.(map[string]any)
			if int64(obj["id"].(float64)) == id {
				return obj
			}
		}
		t.Fatalf("MCP id=%d not found in GET /api/mcp", id)
		return nil
	}

	// Create via POST /api/mcp with custom timeout_seconds=300 (enabled=false avoids live dial).
	code, out := do("POST", "/api/mcp", map[string]any{
		"name":            "api-mcp-timeout",
		"transport":       "http",
		"url":             "https://fixture.invalid/mcp",
		"enabled":         false,
		"timeout_seconds": 300,
	})
	if code != 200 {
		t.Fatalf("POST /api/mcp create: %d %v", code, out)
	}
	id := int64(out["id"].(float64))

	got := findAPI(t, id)
	if int(got["timeout_seconds"].(float64)) != 300 {
		t.Fatalf("created timeout_seconds = %v, want 300", got["timeout_seconds"])
	}

	// Update via POST /api/mcp WITHOUT timeout_seconds (simulating unmodified frontend save).
	code, out = do("POST", "/api/mcp", map[string]any{
		"id":        id,
		"name":      "api-mcp-timeout",
		"transport": "http",
		"url":       "https://fixture.invalid/mcp-v2",
		"enabled":   false,
	})
	if code != 200 {
		t.Fatalf("POST /api/mcp frontend update: %d %v", code, out)
	}
	got = findAPI(t, id)
	if got["url"] != "https://fixture.invalid/mcp-v2" {
		t.Fatalf("url not updated: %v", got["url"])
	}
	if int(got["timeout_seconds"].(float64)) != 300 {
		t.Fatalf("timeout_seconds after frontend save without field = %v, want preserved 300", got["timeout_seconds"])
	}

	// Update via POST /api/mcp WITH timeout_seconds=0 preserves 300.
	code, out = do("POST", "/api/mcp", map[string]any{
		"id":              id,
		"name":            "api-mcp-timeout",
		"transport":       "http",
		"url":             "https://fixture.invalid/mcp-v2",
		"enabled":         false,
		"timeout_seconds": 0,
	})
	if code != 200 {
		t.Fatalf("POST /api/mcp zero timeout update: %d %v", code, out)
	}
	got = findAPI(t, id)
	if int(got["timeout_seconds"].(float64)) != 300 {
		t.Fatalf("timeout_seconds after zero update = %v, want preserved 300", got["timeout_seconds"])
	}

	// Update via POST /api/mcp WITH timeout_seconds=480 overwrites cleanly.
	code, out = do("POST", "/api/mcp", map[string]any{
		"id":              id,
		"name":            "api-mcp-timeout",
		"transport":       "http",
		"url":             "https://fixture.invalid/mcp-v2",
		"enabled":         false,
		"timeout_seconds": 480,
	})
	if code != 200 {
		t.Fatalf("POST /api/mcp 480 update: %d %v", code, out)
	}
	got = findAPI(t, id)
	if int(got["timeout_seconds"].(float64)) != 480 {
		t.Fatalf("timeout_seconds after 480 update = %v, want 480", got["timeout_seconds"])
	}

	// Invalid timeout_seconds is rejected and leaves 480 untouched.
	for _, bad := range []int{-1, 5, 1801} {
		code, _ = do("POST", "/api/mcp", map[string]any{
			"id":              id,
			"name":            "api-mcp-timeout",
			"transport":       "http",
			"url":             "https://fixture.invalid/mcp-v2",
			"enabled":         false,
			"timeout_seconds": bad,
		})
		if code == 200 {
			t.Fatalf("POST /api/mcp with invalid timeout_seconds=%d succeeded, want error", bad)
		}
	}
	got = findAPI(t, id)
	if int(got["timeout_seconds"].(float64)) != 480 {
		t.Fatalf("timeout_seconds after invalid updates = %v, want preserved 480", got["timeout_seconds"])
	}

	// Seeded create_mcp and update_mcp rows in tools table expose timeout_seconds,
	// and schema migration backfills older seeded rows that lacked it.
	for _, key := range []string{"create_mcp", "update_mcp"} {
		if _, err := m.pg.Exec(`UPDATE tools SET schema = schema #- '{properties,timeout_seconds}' WHERE key = $1`, key); err != nil {
			t.Fatalf("strip timeout_seconds from %s: %v", key, err)
		}
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatalf("db.DSN: %v", err)
	}
	reopened, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("reopen db to run schema migration: %v", err)
	}
	defer reopened.Close()
	for _, key := range []string{"create_mcp", "update_mcp"} {
		toolRow, err := reopened.GetTool(key)
		if err != nil || toolRow == nil {
			t.Fatalf("GetTool(%s): %v, row=%v", key, err, toolRow)
		}
		var schema map[string]any
		if err := json.Unmarshal(toolRow.Schema, &schema); err != nil {
			t.Fatalf("unmarshal %s schema: %v", key, err)
		}
		props, _ := schema["properties"].(map[string]any)
		if _, ok := props["timeout_seconds"]; !ok {
			t.Fatalf("migrated DB tool %s missing properties.timeout_seconds: %s", key, toolRow.Schema)
		}
	}
}
