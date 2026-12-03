package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprint(w, "event: message\ndata: waiting\n\n")
			fmt.Fprintf(w, "event: endpoint\ndata: /message?sessionId=%s\n\n", id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					first, rest, _ := strings.Cut(string(payload), ",")
					fmt.Fprintf(w, "event: message\ndata: %s,\ndata: %s\n\n", first, rest)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel() // Connection lifetime is independent of a successful handshake.
	callCtx, cancelCall := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelCall()
	tools, err := c.Tools(callCtx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(callCtx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestLegacySSEHandshakeHonorsDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, ": keepalive\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if c, err := NewSSE(ctx, "test", srv.URL, nil, false); !errors.Is(err, context.DeadlineExceeded) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("NewSSE error = %v", err)
	}
}

func TestLegacySSEEndpointOrigin(t *testing.T) {
	base, err := url.Parse("https://test.invalid/sse")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		ref  string
		want string
	}{
		{ref: "/message", want: "https://test.invalid/message"},
		{ref: "https://TEST.invalid:443/message", want: "https://TEST.invalid:443/message"},
		{ref: "http://test.invalid/message"},
		{ref: "https://test.invalid:8443/message"},
		{ref: "https://another.invalid/message"},
	} {
		t.Run(tt.ref, func(t *testing.T) {
			scan := bufio.NewScanner(strings.NewReader("event: endpoint\ndata: " + tt.ref + "\n\n"))
			got, err := readSSEEndpoint(scan, base)
			if got != tt.want || (err != nil) != (tt.want == "") {
				t.Fatalf("readSSEEndpoint = %q, %v", got, err)
			}
		})
	}
}

func TestLegacySSEDisconnectReleasesCalls(t *testing.T) {
	streamClosed := make(chan struct{})
	listReceived := make(chan struct{})
	messages := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			flush := w.(http.Flusher)
			flush.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flush.Flush()
				case <-streamClosed:
					return
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if req.Method == "tools/list" {
				close(listReceived)
				<-r.Context().Done() // POST acknowledgement is still pending when SSE ends.
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.Method == "initialize" {
				messages <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, req.ID))
			}
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result := make(chan error, 1)
	go func() {
		_, err := c.Tools(ctx)
		result <- err
	}()
	select {
	case <-listReceived:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(streamClosed)
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "mcp sse stream") {
			t.Fatalf("Tools error = %v", err)
		}
	case <-ctx.Done():
		t.Fatal("pending Tools call remained blocked")
	}
	if _, err := c.Tools(ctx); err == nil || !strings.Contains(err.Error(), "mcp sse stream") {
		t.Fatalf("Tools on closed stream error = %v", err)
	}
}

func TestLegacySSEReturnsBufferedResultWhenStreamEndsBeforePostAck(t *testing.T) {
	t.Run("stream ends after delivering result", func(t *testing.T) {
		messages := make(chan []byte, 4)
		closeAfterNext := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
				flush := w.(http.Flusher)
				flush.Flush()
				for {
					select {
					case payload := <-messages:
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
						flush.Flush()
						select {
						case <-closeAfterNext:
							return
						default:
						}
					case <-r.Context().Done():
						return
					}
				}
			case "/message":
				var req rpcRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				if req.Method == "tools/call" {
					closeAfterNext <- struct{}{}
					messages <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"applied-once"}]}}`, req.ID))
					// Hold the POST response until the SSE close cancels callCtx.
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusAccepted)
				if req.Method == "initialize" {
					messages <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, req.ID))
				}
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		got, err := c.Call(ctx, "echo", map[string]any{"id": 1})
		if err != nil || got != "applied-once" {
			t.Fatalf("Call() = %q, %v; want buffered SSE result", got, err)
		}
	})

	t.Run("caller cancellation still returns context error", func(t *testing.T) {
		messages := make(chan []byte, 4)
		callEntered := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
				flush := w.(http.Flusher)
				flush.Flush()
				for {
					select {
					case payload := <-messages:
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
						flush.Flush()
					case <-r.Context().Done():
						return
					}
				}
			case "/message":
				var req rpcRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				if req.Method == "tools/call" {
					close(callEntered)
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusAccepted)
				if req.Method == "initialize" {
					messages <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, req.ID))
				}
			}
		}))
		defer srv.Close()

		hsCtx, hsCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer hsCancel()
		c, err := NewSSE(hsCtx, "test", srv.URL+"/sse", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		callCtx, cancelCall := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			_, err := c.Call(callCtx, "echo", nil)
			errCh <- err
		}()
		<-callEntered
		cancelCall()
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller cancel err = %v, want context.Canceled", err)
		}
	})

	t.Run("HTTP rejection is preserved", func(t *testing.T) {
		messages := make(chan []byte, 4)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
				flush := w.(http.Flusher)
				flush.Flush()
				for {
					select {
					case payload := <-messages:
						fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
						flush.Flush()
					case <-r.Context().Done():
						return
					}
				}
			case "/message":
				var req rpcRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				if req.Method == "tools/call" {
					http.Error(w, "rejected", http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				if req.Method == "initialize" {
					messages <- []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{}}`, req.ID))
				}
			}
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()

		if _, err := c.Call(ctx, "echo", nil); err == nil || !strings.Contains(err.Error(), "mcp sse http 403") {
			t.Fatalf("HTTP rejection err = %v, want 403", err)
		}
	})
}

func TestLegacySSEInitializeHonorsHandshakeDeadline(t *testing.T) {
	posted := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			w.(http.Flusher).Flush()
		} else {
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			close(posted)
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	if _, err := NewSSE(ctx, "fixture", srv.URL, nil, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("initialize timeout = %v", err)
	}
	select {
	case <-posted:
	default:
		t.Fatal("deadline expired before initialize")
	}
}
