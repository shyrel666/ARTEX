package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

const (
	stdioTimeoutModeEnv  = "ARTEX_MCP_STDIO_TIMEOUT_MODE"
	stdioTimeoutDelayEnv = "ARTEX_MCP_STDIO_TIMEOUT_DELAY_MS"
)

// TestStdioTimeoutHelperProcess is a self-hosted Go subprocess used by stdio
// timeout tests so they run natively on Windows without external binaries.
func TestStdioTimeoutHelperProcess(t *testing.T) {
	mode := os.Getenv(stdioTimeoutModeEnv)
	if mode == "" {
		return
	}
	delayMS, _ := strconv.Atoi(os.Getenv(stdioTimeoutDelayEnv))
	delay := time.Duration(delayMS) * time.Millisecond

	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req rpcRequest
		if json.Unmarshal(scanner.Bytes(), &req) != nil {
			os.Exit(2)
		}
		if req.Method == "notifications/initialized" {
			continue
		}
		if (mode == "slow-init" && req.Method == "initialize") ||
			(mode == "slow-call" && req.Method == "tools/call") {
			time.Sleep(delay)
		}
		var result json.RawMessage
		switch req.Method {
		case "initialize":
			result = json.RawMessage(`{}`)
		case "tools/list":
			result = json.RawMessage(`{"tools":[{"name":"work","inputSchema":{"type":"object"}}]}`)
		case "tools/call":
			var params struct {
				Name string `json:"name"`
			}
			if b, err := json.Marshal(req.Params); err == nil {
				_ = json.Unmarshal(b, &params)
			}
			if mode == "slow-by-tool" && params.Name == "slow" {
				time.Sleep(delay)
			}
			result = json.RawMessage(`{"content":[{"type":"text","text":"stdio-ok"}]}`)
		default:
			result = json.RawMessage(`{}`)
		}
		if encoder.Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result}) != nil {
			os.Exit(2)
		}
	}
	os.Exit(0)
}

func startStdioTimeoutHelper(ctx context.Context, t *testing.T, mode string, delay time.Duration, timeout time.Duration) (*Client, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		stdioTimeoutModeEnv:  mode,
		stdioTimeoutDelayEnv: strconv.Itoa(int(delay / time.Millisecond)),
	}
	return NewStdioWithTimeout(ctx, "timeout-fixture", exe, env, timeout, "-test.run=^TestStdioTimeoutHelperProcess$")
}

func TestHTTPWithTimeout(t *testing.T) {
	newMockHTTP := func(initDelay, slowDelay time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusOK)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Method == "notifications/initialized" {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			if req.Method == "initialize" && initDelay > 0 {
				select {
				case <-time.After(initDelay):
				case <-r.Context().Done():
					return
				}
			}
			var result any = map[string]any{}
			if req.Method == "tools/call" {
				var params struct {
					Name string `json:"name"`
				}
				if b, err := json.Marshal(req.Params); err == nil {
					_ = json.Unmarshal(b, &params)
				}
				if params.Name == "slow" && slowDelay > 0 {
					select {
					case <-time.After(slowDelay):
					case <-r.Context().Done():
						return
					}
				}
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "http-ok"}}}
			}
			resBytes, _ := json.Marshal(result)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: resBytes})
		}))
	}

	t.Run("zero timeout falls back to 120s default", func(t *testing.T) {
		srv := newMockHTTP(0, 0)
		defer srv.Close()

		c0, err := NewWithTimeout(t.Context(), "http-zero", srv.URL, nil, false, 0)
		if err != nil {
			t.Fatalf("NewWithTimeout(0): %v", err)
		}
		defer c0.Close()
		if c0.effectiveTimeout() != requestTimeout || c0.http.Timeout != requestTimeout {
			t.Fatalf("zero timeout client: effective=%v http.Timeout=%v, want %v", c0.effectiveTimeout(), c0.http.Timeout, requestTimeout)
		}
		if got, err := c0.Call(t.Context(), "fast", nil); err != nil || got != "http-ok" {
			t.Fatalf("Call(fast) = %q, %v", got, err)
		}

		cLegacy, err := New(t.Context(), "http-legacy", srv.URL, nil, false)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer cLegacy.Close()
		if cLegacy.effectiveTimeout() != requestTimeout || cLegacy.http.Timeout != requestTimeout {
			t.Fatalf("New client: effective=%v http.Timeout=%v, want %v", cLegacy.effectiveTimeout(), cLegacy.http.Timeout, requestTimeout)
		}
	})

	t.Run("custom timeout aborts slow handshake", func(t *testing.T) {
		srv := newMockHTTP(1500*time.Millisecond, 0)
		defer srv.Close()

		start := time.Now()
		c, err := NewWithTimeout(t.Context(), "http-slow-init", srv.URL, nil, false, 150*time.Millisecond)
		elapsed := time.Since(start)
		if c != nil {
			_ = c.Close()
		}
		if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !os.IsTimeout(err)) {
			t.Fatalf("slow HTTP handshake err = %v, want timeout", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("slow HTTP handshake took %v, expected abort near 150ms", elapsed)
		}
	})

	t.Run("custom timeout aborts slow call and allows fast call", func(t *testing.T) {
		srv := newMockHTTP(0, 1500*time.Millisecond)
		defer srv.Close()

		c, err := NewWithTimeout(t.Context(), "http-custom", srv.URL, nil, false, 150*time.Millisecond)
		if err != nil {
			t.Fatalf("NewWithTimeout: %v", err)
		}
		defer c.Close()
		if c.http.Timeout != 150*time.Millisecond {
			t.Fatalf("http.Timeout = %v, want 150ms", c.http.Timeout)
		}

		if got, err := c.Call(t.Context(), "fast", nil); err != nil || got != "http-ok" {
			t.Fatalf("fast Call = %q, %v", got, err)
		}

		start := time.Now()
		_, err = c.Call(t.Context(), "slow", nil)
		elapsed := time.Since(start)
		if err == nil || (!errors.Is(err, context.DeadlineExceeded) && !os.IsTimeout(err)) {
			t.Fatalf("slow Call err = %v, want timeout", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("slow Call took %v, expected abort near 150ms", elapsed)
		}
	})
}

func TestLegacySSEWithTimeout(t *testing.T) {
	newMockSSE := func(t *testing.T, endpointDelay, slowCallDelay time.Duration) *httptest.Server {
		t.Helper()
		var mu sync.Mutex
		messages := make(chan []byte, 8)
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				flusher := w.(http.Flusher)
				if endpointDelay > 0 {
					fmt.Fprint(w, ": keepalive\n\n")
					flusher.Flush()
					select {
					case <-time.After(endpointDelay):
					case <-r.Context().Done():
						return
					}
				}
				fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
				flusher.Flush()
				for {
					select {
					case payload := <-messages:
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
						flusher.Flush()
					case <-r.Context().Done():
						return
					}
				}
			case "/message":
				var req rpcRequest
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
				if req.Method == "tools/call" {
					var params struct {
						Name string `json:"name"`
					}
					if b, err := json.Marshal(req.Params); err == nil {
						_ = json.Unmarshal(b, &params)
					}
					if params.Name == "slow" {
						delay = slowCallDelay
					}
					result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "sse-ok"}}}
				}
				resBytes, _ := json.Marshal(result)
				payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: resBytes})
				if delay > 0 {
					go func() {
						select {
						case <-time.After(delay):
						case <-done:
							return
						}
						mu.Lock()
						defer mu.Unlock()
						select {
						case messages <- payload:
						case <-done:
						default:
						}
					}()
					return
				}
				messages <- payload
			default:
				http.NotFound(w, r)
			}
		}))
	}

	t.Run("zero timeout keeps 120s default and unbounded SSE stream", func(t *testing.T) {
		srv := newMockSSE(t, 0, 0)
		defer srv.Close()

		c, err := NewSSEWithTimeout(t.Context(), "sse-zero", srv.URL+"/sse", nil, false, 0)
		if err != nil {
			t.Fatalf("NewSSEWithTimeout(0): %v", err)
		}
		defer c.Close()
		if c.http.Timeout != 0 {
			t.Fatalf("SSE http.Client.Timeout = %v, MUST be 0 for long-lived stream", c.http.Timeout)
		}
		if c.effectiveTimeout() != requestTimeout {
			t.Fatalf("SSE effectiveTimeout = %v, want %v", c.effectiveTimeout(), requestTimeout)
		}
		if got, err := c.Call(t.Context(), "fast", nil); err != nil || got != "sse-ok" {
			t.Fatalf("Call(fast) = %q, %v", got, err)
		}
	})

	t.Run("custom timeout aborts slow SSE handshake", func(t *testing.T) {
		srv := newMockSSE(t, 1500*time.Millisecond, 0)
		defer srv.Close()

		start := time.Now()
		c, err := NewSSEWithTimeout(t.Context(), "sse-slow-hs", srv.URL+"/sse", nil, false, 150*time.Millisecond)
		elapsed := time.Since(start)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow SSE handshake err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("slow SSE handshake took %v, expected abort near 150ms", elapsed)
		}
	})

	t.Run("custom timeout bounds single call without killing long-lived SSE stream", func(t *testing.T) {
		srv := newMockSSE(t, 0, 1500*time.Millisecond)
		defer srv.Close()

		c, err := NewSSEWithTimeout(t.Context(), "sse-custom", srv.URL+"/sse", nil, false, 150*time.Millisecond)
		if err != nil {
			t.Fatalf("NewSSEWithTimeout: %v", err)
		}
		defer c.Close()
		if c.http.Timeout != 0 {
			t.Fatalf("SSE http.Client.Timeout = %v, MUST be 0 for long-lived stream", c.http.Timeout)
		}

		// Stay idle longer than the per-call timeout to prove the GET /sse stream stays alive.
		time.Sleep(280 * time.Millisecond)
		if got, err := c.Call(t.Context(), "fast", nil); err != nil || got != "sse-ok" {
			t.Fatalf("fast Call after idle > timeout = %q, %v", got, err)
		}

		// Slow call times out near 150ms.
		start := time.Now()
		_, err = c.Call(t.Context(), "slow", nil)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow SSE Call err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("slow SSE Call took %v, expected abort near 150ms", elapsed)
		}

		// The long-lived SSE stream remains healthy for subsequent fast calls.
		if got, err := c.Call(t.Context(), "fast", nil); err != nil || got != "sse-ok" {
			t.Fatalf("subsequent fast Call after slow call timeout = %q, %v", got, err)
		}
	})

	t.Run("virtual time verifies exact default 120s and custom 300s call budgets", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			timeout time.Duration
			want    time.Duration
		}{
			{name: "zero defaults to 120s", timeout: 0, want: requestTimeout},
			{name: "custom 300s", timeout: 300 * time.Second, want: 300 * time.Second},
		} {
			t.Run(tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := testLegacyClient(t.Context(), func(r *http.Request) (*http.Response, error) {
						return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
					})
					c.timeout = tc.timeout
					defer c.streamCancel()
					start := time.Now()
					_, err := c.call(t.Context(), "ping", nil)
					if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tc.want {
						t.Fatalf("SSE call ended after %v with %v, want %v DeadlineExceeded", time.Since(start), err, tc.want)
					}
				})
			})
		}
	})
}

func TestStdioWithTimeout(t *testing.T) {
	t.Run("custom timeout aborts slow handshake", func(t *testing.T) {
		start := time.Now()
		c, err := startStdioTimeoutHelper(t.Context(), t, "slow-init", 2*time.Second, 150*time.Millisecond)
		elapsed := time.Since(start)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow stdio handshake err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("slow stdio handshake took %v, expected abort near 150ms", elapsed)
		}
	})

	t.Run("custom timeout aborts slow roundTrip and allows fast call", func(t *testing.T) {
		c, err := startStdioTimeoutHelper(t.Context(), t, "slow-by-tool", 2*time.Second, 150*time.Millisecond)
		if err != nil {
			t.Fatalf("NewStdioWithTimeout: %v", err)
		}
		defer c.Close()

		if got, err := c.Call(t.Context(), "fast", nil); err != nil || got != "stdio-ok" {
			t.Fatalf("fast stdio Call = %q, %v", got, err)
		}

		start := time.Now()
		_, err = c.Call(t.Context(), "slow", nil)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("slow stdio Call err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("slow stdio Call took %v, expected abort near 150ms", elapsed)
		}
	})

	t.Run("zero timeout preserves caller ctx with helper subprocess", func(t *testing.T) {
		c, err := startStdioTimeoutHelper(t.Context(), t, "slow-call", 200*time.Millisecond, 0)
		if err != nil {
			t.Fatalf("NewStdioWithTimeout(0): %v", err)
		}
		defer c.Close()
		if c.stdio.timeout != 0 {
			t.Fatalf("stdio.timeout = %v, want 0", c.stdio.timeout)
		}

		// Caller ctx without short deadline waits for the 200ms tool response.
		if got, err := c.Call(t.Context(), "work", nil); err != nil || got != "stdio-ok" {
			t.Fatalf("stdio zero-timeout Call = %q, %v", got, err)
		}

		// Caller ctx with shorter deadline still takes effect.
		shortCtx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if _, err := c.Call(shortCtx, "work", nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stdio zero-timeout short caller ctx err = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("zero timeout does not truncate long-running caller ctx beyond 120s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()

			sCtx, sCancel := context.WithCancel(t.Context())
			defer sCancel()
			s := &stdioTransport{
				ctx:       sCtx,
				cancel:    sCancel,
				stdin:     w,
				closed:    make(chan struct{}),
				timeout:   0,
				writeSlot: make(chan struct{}, 1),
				pending:   make(map[int]chan *rpcResponse),
			}

			type result struct {
				resp *rpcResponse
				err  error
			}
			done := make(chan result, 1)
			go func() {
				resp, err := s.roundTrip(t.Context(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call"}, true)
				done <- result{resp: resp, err: err}
			}()

			synctest.Wait()
			// Advance virtual time well past the 120s HTTP/handshake default;
			// stdio with timeout == 0 must not impose any implicit deadline.
			time.Sleep(requestTimeout + 60*time.Second)
			select {
			case got := <-done:
				t.Fatalf("stdio roundTrip with timeout=0 ended prematurely: %+v", got)
			default:
			}

			s.mu.Lock()
			ch := s.pending[1]
			delete(s.pending, 1)
			s.mu.Unlock()
			if ch == nil {
				t.Fatal("missing pending response channel for stdio request")
			}
			ch <- &rpcResponse{JSONRPC: "2.0", ID: 1, Result: json.RawMessage(`{"ok":true}`)}

			got := <-done
			if got.err != nil || got.resp == nil || !strings.Contains(string(got.resp.Result), `"ok":true`) {
				t.Fatalf("stdio roundTrip result = %+v, want ok response", got)
			}
		})
	})

	t.Run("positive timeout bounds stdio roundTrip in virtual time", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()

			sCtx, sCancel := context.WithCancel(t.Context())
			defer sCancel()
			s := &stdioTransport{
				ctx:       sCtx,
				cancel:    sCancel,
				stdin:     w,
				closed:    make(chan struct{}),
				timeout:   300 * time.Second,
				writeSlot: make(chan struct{}, 1),
				pending:   make(map[int]chan *rpcResponse),
			}

			start := time.Now()
			_, err = s.roundTrip(t.Context(), rpcRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call"}, true)
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 300*time.Second {
				t.Fatalf("stdio roundTrip ended after %v with %v, want 300s DeadlineExceeded", time.Since(start), err)
			}
		})
	})
}
