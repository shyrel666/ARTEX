package mcphttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testLegacyClient(ctx context.Context, transport testTransport) *Client {
	streamCtx, stop := context.WithCancel(ctx)
	return &Client{legacySSE: true, http: &http.Client{Transport: transport}, messageURL: "http://fixture.invalid/message",
		streamCtx: streamCtx, streamCancel: stop, streamDone: make(chan struct{}), legacyCall: make(chan struct{}, 1),
		pending: make(map[int]chan *rpcResponse)}
}

func TestLegacySSECallBudget(t *testing.T) {
	for _, stage := range []string{"queue", "post", "response"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var called bool
				c := testLegacyClient(t.Context(), func(r *http.Request) (*http.Response, error) {
					called = true
					if stage == "post" {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					return &http.Response{StatusCode: http.StatusAccepted, Body: http.NoBody}, nil
				})
				defer c.streamCancel()
				if stage == "queue" {
					c.legacyCall <- struct{}{}
				}
				start := time.Now()
				_, err := c.call(t.Context(), "ping", nil)
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != requestTimeout {
					t.Fatalf("call ended after %v with %v", time.Since(start), err)
				}
				if (stage != "queue") != called || len(c.pending) != 0 || stage != "queue" && len(c.legacyCall) != 0 {
					t.Fatal("wrong stage or leaked call slot / pending response")
				}
			})
		})
	}
}

type waitingBody struct{ release chan struct{} }

func (b waitingBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b waitingBody) Close() error             { <-b.release; return nil }

func TestLegacySSECloseJoinsReaderAndPreservesDeliveredResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered := make(chan struct{})
		c := testLegacyClient(t.Context(), func(r *http.Request) (*http.Response, error) {
			close(entered)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		body := waitingBody{make(chan struct{})}
		c.streamBody = body
		callDone := make(chan error, 1)
		go func() {
			result, err := c.call(t.Context(), "ping", nil)
			if err == nil && string(result) != `"recorded"` {
				err = errors.New("lost acknowledged result")
			}
			callDone <- err
		}()
		<-entered
		go c.readLegacySSE(bufio.NewScanner(strings.NewReader("data: {\"id\":1,\"result\":\"recorded\"}\n\n")))
		synctest.Wait() // reader reached EOF and is now closing the body
		closed := make(chan struct{})
		go func() { _ = c.Close(); close(closed) }()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("Close reported completion before the stream body was closed")
		default:
		}
		close(body.release)
		<-closed
		if err := <-callDone; err != nil {
			t.Fatal(err)
		}
	})
}

func TestHTTPOriginPreservesInterfaceNames(t *testing.T) {
	base, err := url.Parse("https://[fe80::abcd%25zoneA]:443/sse")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ref  string
		same bool
	}{
		{"https://[fe80::ABCD%25zoneA]/message", true},
		{"https://[fe80::abcd%25zonea]/message", false},
		{"https://[fe80::abcd]/message", false},
	} {
		u, err := url.Parse(tc.ref)
		if err != nil || SameHTTPOrigin(base, u) != tc.same {
			t.Fatalf("origin %q = %v, want %v", tc.ref, err, tc.same)
		}
	}
}

func TestHTTPOriginUsesIDNADestination(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"bücher.invalid", "xn--bcher-kva.invalid", true},
		{"\u03c2.invalid", "\u03c3.invalid", false},
		{"fixture_internal", "FIXTURE_internal", true},
	} {
		a := &url.URL{Scheme: "https", Host: tc.a}
		b := &url.URL{Scheme: "https", Host: tc.b}
		if got := SameHTTPOrigin(a, b); got != tc.same {
			t.Errorf("origin equality for %q and %q = %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}

func TestLegacySSECloseReportsIncompleteCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testLegacyClient(t.Context(), nil)
		body := waitingBody{make(chan struct{})}
		c.streamBody = body
		go c.readLegacySSE(bufio.NewScanner(body))
		if err := c.Close(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close with a stuck response body = %v", err)
		}
		close(body.release)
		<-c.streamDone
		if err := c.Close(); err != nil {
			t.Fatalf("Close after cleanup = %v", err)
		}
	})
}
