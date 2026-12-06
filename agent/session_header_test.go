package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// fakeRT records the request it saw and returns a minimal 200 response.
type fakeRT struct{ seen *http.Request }

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.seen = req
	return &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("")),
	}, nil
}

func newReq(ctx context.Context) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://api.example.com/v1/messages", strings.NewReader("{}"))
	return req
}

func TestSessionHeaderInjectedFromContext(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	req := newReq(ctx)
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := base.seen.Header.Get("x-session-id"); got != "conv-42" {
		t.Fatalf("x-session-id = %q, want conv-42", got)
	}
	if got := req.Header.Get("x-session-id"); got != "" {
		t.Fatalf("RoundTrip changed the original request header to %q", got)
	}
}

func TestSessionTransportSkipsBodySnapshotWithoutCapture(t *testing.T) {
	req := newReq(t.Context())
	req.GetBody = func() (io.ReadCloser, error) {
		t.Error("capture disabled, request body should remain untouched")
		return nil, errors.New("unexpected snapshot")
	}
	if _, err := (quotaAwareTransport{base: &fakeRT{}}).RoundTrip(req); err != nil {
		t.Fatal(err)
	}
}

func TestLLMRedirectScope(t *testing.T) {
	client, err := quotaAwareHTTPClient("", "x-session-id")
	if err != nil {
		t.Fatal(err)
	}
	first := newReq(t.Context())
	for _, tt := range []struct {
		target string
		allow  bool
	}{
		{target: "https://api.example.com/new", allow: true},
		{target: "https://api.example.com:443/new", allow: true},
		{target: "https://another.invalid/new"},
		{target: "https://api.example.com:8443/new"},
		{target: "http://api.example.com/new"},
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.CheckRedirect(req, []*http.Request{first}); (err == nil) != tt.allow {
			t.Errorf("redirect to %q = %v, allow %t", tt.target, err, tt.allow)
		}
	}
}

func TestLLMRedirectRejectsCrossSchemeUpgradeAndChecksEffectivePort(t *testing.T) {
	cases := []struct {
		name  string
		from  string
		to    string
		allow bool
	}{
		{"http to https default ports rejected", "http://api.example.com/v1/models", "https://api.example.com/v1/models", false},
		{"http:80 to https:443 rejected", "http://api.example.com:80/v1/models", "https://api.example.com:443/v1/models", false},
		{"http:443 to https implicit 443 rejected", "http://api.example.com:443/v1/models", "https://api.example.com/v1/models", false},
		{"http:8443 to https:8443 rejected", "http://api.example.com:8443/v1/models", "https://api.example.com:8443/v1/models", false},
		{"https to http downgrade rejected", "https://api.example.com/v1/models", "http://api.example.com/v1/models", false},
		{"http implicit to explicit 80 allowed", "http://api.example.com/v1/models", "http://api.example.com:80/v2/models", true},
		{"http explicit 80 to implicit allowed", "http://api.example.com:80/v1/models", "http://api.example.com/v2/models", true},
		{"https implicit to explicit 443 allowed", "https://api.example.com/v1/models", "https://api.example.com:443/v2/models", true},
		{"https explicit 443 to implicit allowed", "https://api.example.com:443/v1/models", "https://api.example.com/v2/models", true},
		{"http different port rejected", "http://api.example.com/v1/models", "http://api.example.com:8080/v2/models", false},
		{"http custom to default rejected", "http://api.example.com:8080/v1/models", "http://api.example.com/v2/models", false},
		{"https custom port preserved allowed", "https://api.example.com:8443/v1/models", "https://api.example.com:8443/v2/models", true},
		{"https custom to default rejected", "https://api.example.com:8443/v1/models", "https://api.example.com/v2/models", false},
		{"scheme case normalized allowed", "HTTPS://API.EXAMPLE.COM/v1/models", "https://api.example.com:443/v2/models", true},
		{"non-http scheme rejected", "https://api.example.com/v1/models", "ftp://api.example.com/v2/models", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fromReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.from, nil)
			if err != nil {
				t.Fatal(err)
			}
			toReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.to, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = CheckLLMRedirect(toReq, []*http.Request{fromReq})
			if (err == nil) != tc.allow {
				t.Fatalf("CheckLLMRedirect(%q -> %q) = %v, want allow=%t", tc.from, tc.to, err, tc.allow)
			}
		})
	}
}

func TestLLMRedirectDNSIdentity(t *testing.T) {
	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, from, to string
		allow          bool
	}{
		{"different DNS names with the same Unicode case fold", "σ.invalid", "ς.invalid:443", false},
		{"same DNS name in Unicode and ASCII", "bücher.invalid:443", "xn--bcher-kva.invalid", true},
		{"invalid IDNA joiner", "a\u200db.invalid", "a\u200db.invalid:443", false},
		{"ASCII service name", "model_gateway.invalid", "MODEL_GATEWAY.invalid:443", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			from, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tt.from+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			to, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tt.to+"/new", nil)
			if err != nil {
				t.Fatal(err)
			}
			if allowed := client.CheckRedirect(to, []*http.Request{from}) == nil; allowed != tt.allow {
				t.Fatalf("redirect allowed=%t, want %t", allowed, tt.allow)
			}
		})
	}
}

func TestLLMRedirectFollowsSameOriginDefaultPort(t *testing.T) {
	const host = "gateway.example"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "http://"+host+"/end")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		if r.URL.Path != "/end" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Errorf("unexpected redirected request: %s %s (authorization %q)", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(quotaAwareTransport).base.(*http.Transport)
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+host+":80/start", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer fixture")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("redirect returned status %d", resp.StatusCode)
	}
}

func TestLLMRejectedRedirectOmitsSignedLocation(t *testing.T) {
	var reached atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Store(true) }))
	defer destination.Close()
	const secret = "private-fixture-signature"
	for _, tt := range []struct {
		name, location, reason string
		requests               int32
	}{
		{"other port", destination.URL + "/model?sig=" + secret, "different host", 1},
		{"malformed", "/%zz?sig=" + secret, "invalid redirect", 1},
		{"redirect limit", "/blocked?sig=" + secret, "too many redirects", 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1)%tt.requests != 0 {
					w.Header().Set("Location", "/next")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				w.Header().Set("Location", tt.location)
				w.WriteHeader(http.StatusTemporaryRedirect)
				_, _ = io.WriteString(w, "redirecting to "+tt.location)
			}))
			defer gateway.Close()
			cfg := ConfigFrom("anthropic", "test-model", gateway.URL, "test-key", "")
			cfg.Retry = RetryConfig{ConnectAttempts: 1, ConnectInterval: time.Millisecond}
			provider, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"stream", "complete"} {
				t.Run(mode, func(t *testing.T) {
					ctx, capture := llmrec.NewCapture(t.Context())
					var err error
					if mode == "complete" {
						_, _, _, err = provider.Complete(ctx, llm.CompletionRequest{})
					} else {
						for _, streamErr := range provider.Stream(ctx, llm.CompletionRequest{}) {
							err = streamErr
						}
					}
					var uerr *url.Error
					if reached.Load() || !errors.As(err, &uerr) || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), secret) {
						t.Fatalf("redirect target reached=%t, error=%v", reached.Load(), err)
					}
					// A policy rejection is a transport error, so the configured one retry
					// makes two attempts. A 3xx status error would stop after the first.
					attempts := capture.Attempts()
					if len(attempts) != 2*int(tt.requests) || attempts[len(attempts)-1].Status != 307 || strings.Contains(capture.RawResponse(), secret) {
						t.Fatalf("unexpected redirect recording: %+v", attempts)
					}
				})
			}
		})
	}
}

func TestLLMProxyErrorOmitsCredentials(t *testing.T) {
	for _, raw := range []string{"http://fixture-user:fixture-pass@%", "fixture-user:fixture-pass@proxy.invalid"} {
		_, err := quotaAwareHTTPClient(raw, "")
		if err == nil || strings.Contains(err.Error(), "fixture-user") || strings.Contains(err.Error(), "fixture-pass") {
			t.Fatalf("proxy error = %v", err)
		}
	}
}

func TestLLMRedirectRejectsDifferentIPv6Zone(t *testing.T) {
	client, err := quotaAwareHTTPClient("", "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := http.NewRequest(http.MethodGet, "https://[fe80::1%25Eth0]/", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{"Eth0", "eth0"} {
		req, err := http.NewRequest(http.MethodGet, "https://[FE80::1%25"+zone+"]/new", nil)
		if err != nil {
			t.Fatal(err)
		}
		if allowed := client.CheckRedirect(req, []*http.Request{first}) == nil; allowed != (zone == "Eth0") {
			t.Errorf("redirect to zone %s allowed=%v", zone, allowed)
		}
	}
}

func TestConnectionLogsOnlyAttemptMetadata(t *testing.T) {
	prev := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(prev) })

	config := Config{BaseURL: "https://secret-user:secret-password@example.invalid/?key=secret-query", Model: "secret-model"}
	_, capture := llmrec.NewCapture(t.Context())
	logTestConnection(config, capture)
	for _, status := range []int{429, 401} {
		body := capture.TeeResponse(status, io.NopCloser(strings.NewReader("secret-response")))
		if _, err := io.Copy(io.Discard, body); err != nil {
			t.Fatal(err)
		}
		body.Close()
	}
	logTestConnection(config, capture)
	got := output.String()
	if strings.Contains(got, "secret-") || strings.Contains(got, "example.invalid") ||
		!strings.Contains(got, "1/2 HTTP 429") || !strings.Contains(got, "2/2 HTTP 401") {
		t.Fatalf("unexpected connection log: %s", got)
	}
}

func TestSessionHeaderSkippedWhenKeyEmpty(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base} // no key configured
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	if _, err := rt.RoundTrip(newReq(ctx)); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	// The header name is whatever the user would have set; with no key, nothing
	// session-related is added. Assert the common key stays absent.
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("unexpected session header %q with empty key", got)
	}
}

func TestSessionHeaderSkippedWhenNoSessionID(t *testing.T) {
	base := &fakeRT{}
	rt := quotaAwareTransport{base: base, sessionHeaderKey: "x-session-id"}
	// Context carries no session id (transcript persistence off).
	if _, err := rt.RoundTrip(newReq(context.Background())); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := base.seen.Header.Get("x-session-id"); got != "" {
		t.Fatalf("x-session-id = %q, want empty when no session id on context", got)
	}
}
