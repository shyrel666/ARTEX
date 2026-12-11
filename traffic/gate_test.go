package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/scope"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return c, err
}

func newCountingHTTPServer(t *testing.T, handler http.Handler) (*httptest.Server, *countingListener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &countingListener{Listener: ln}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = cl
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, cl
}

func newCountingTLSServer(t *testing.T, handler http.Handler) (*httptest.Server, *countingListener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &countingListener{Listener: ln}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = cl
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, cl
}

func strictPolicyForHosts(t *testing.T, taskID int64, blockRules []scope.Rule, allowHostPorts ...string) *scope.Policy {
	t.Helper()
	var allows []scope.Rule
	for i, hp := range allowHostPorts {
		kind := scope.KindExactDomain
		if h, _, err := net.SplitHostPort(hp); err == nil && net.ParseIP(h) != nil {
			kind = scope.KindExactIP
		} else if net.ParseIP(hp) != nil {
			kind = scope.KindExactIP
		}
		r, err := scope.ParseRule(int64(i+1), "task_allow", scope.ActionAllow, kind, hp, "")
		if err != nil {
			t.Fatalf("ParseRule(%q): %v", hp, err)
		}
		allows = append(allows, r)
	}
	return scope.CompilePolicy(taskID, 1, scope.Options{
		Strict:                  true,
		BlockPrivateUnlessAllow: true,
		BlockMetadataAlways:     true,
	}, blockRules, allows)
}

func mustLoadGateCAPool(t *testing.T, caPath string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read CA cert %s: %v", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("failed to parse CA cert PEM at %s", caPath)
	}
	return pool
}

func proxyHTTPClient(t *testing.T, gate *TaskGate) *http.Client {
	t.Helper()
	pu, err := url.Parse(gate.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{
			RootCAs: mustLoadGateCAPool(t, gate.CACertPath()),
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func rawProxyExchange(t *testing.T, gate *TaskGate, rawReq string) string {
	t.Helper()
	hostPort := strings.TrimPrefix(gate.ProxyAddr(), "http://")
	conn, err := net.DialTimeout("tcp", hostPort, 2*time.Second)
	if err != nil {
		t.Fatalf("dial gate %s: %v", hostPort, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	data, err := io.ReadAll(conn)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read raw response: %v", err)
	}
	return string(data)
}

type fakeResolver struct {
	mu      sync.Mutex
	results map[string][]string
	errs    map[string]error
}

func (f *fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err, ok := f.errs[host]; ok {
		return nil, err
	}
	var out []net.IPAddr
	for _, s := range f.results[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func TestGate_Connect403_ZeroDial(t *testing.T) {
	blockedSrv, blockedLn := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	blockedAddr := strings.TrimPrefix(blockedSrv.URL, "https://")

	var mu sync.Mutex
	var events []BlockEvent
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        101,
		CADir:         t.TempDir(),
		InitialPolicy: nil, // empty strict policy (fail-closed)
		OnBlock: func(ev BlockEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("OpenTaskGate: %v", err)
	}
	defer gate.Close()

	// 1. Empty allowlist CONNECT -> clean HTTP/1.1 403 with zero upstream dial.
	raw := rawProxyExchange(t, gate, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", blockedAddr, blockedAddr))
	assertClean403Response(t, raw, "deny_empty_allowlist")

	// 2. Non-empty allowlist that excludes blockedAddr -> clean 403, zero dial.
	gate.UpdatePolicy(strictPolicyForHosts(t, 101, nil, "allowed.example.test:443"))
	raw2 := rawProxyExchange(t, gate, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", blockedAddr, blockedAddr))
	assertClean403Response(t, raw2, "deny_not_in_allowlist")

	if got := blockedLn.accepts.Load(); got != 0 {
		t.Fatalf("blockedSrv TCP Accept count = %d, want 0", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) < 2 || events[0].Stage != "auth_connect" || events[1].Stage != "auth_connect" {
		t.Fatalf("unexpected block events: %+v", events)
	}
}

func assertClean403Response(t *testing.T, raw, wantCode string) {
	t.Helper()
	if !strings.HasPrefix(raw, "HTTP/1.1 403 Forbidden\r\n") {
		t.Fatalf("response does not start with HTTP/1.1 403 Forbidden:\n%q", raw)
	}
	if strings.Contains(strings.ToLower(raw), "proxy-authenticate") {
		t.Fatalf("response must NOT contain Proxy-Authenticate header:\n%q", raw)
	}
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse failed: %v\nraw=%q", err, raw)
	}
	defer resp.Body.Close()
	if resp.Header.Get("X-Artex-Scope-Block") != "1" {
		t.Fatalf("missing X-Artex-Scope-Block: 1 header: %+v", resp.Header)
	}
	if wantCode != "" && resp.Header.Get("X-Artex-Scope-Code") != wantCode {
		t.Fatalf("X-Artex-Scope-Code = %q, want %q", resp.Header.Get("X-Artex-Scope-Code"), wantCode)
	}
	headBody := strings.SplitN(raw, "\r\n\r\n", 2)
	if len(headBody) != 2 {
		t.Fatalf("malformed HTTP response: %q", raw)
	}
	if int64(len(headBody[1])) != resp.ContentLength {
		t.Fatalf("trailing extra bytes detected! body len=%d Content-Length=%d body=%q", len(headBody[1]), resp.ContentLength, headBody[1])
	}
}

func TestGate_ConnectRawTCPAndWS_Blocked(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &countingListener{Listener: rawLn}
	defer cl.Close()
	go func() {
		for {
			c, err := cl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        102,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 102, nil, "127.0.0.1:1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	targetAddr := cl.Addr().String()
	// Attempt raw TCP tunnel via CONNECT.
	raw := rawProxyExchange(t, gate, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr))
	assertClean403Response(t, raw, "deny_not_in_allowlist")

	// Attempt plain ws:// upgrade via proxy request.
	wsRaw := rawProxyExchange(t, gate, fmt.Sprintf(
		"GET http://%s/ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		targetAddr, targetAddr,
	))
	assertClean403Response(t, wsRaw, "deny_not_in_allowlist")

	if got := cl.accepts.Load(); got != 0 {
		t.Fatalf("raw listener Accept count = %d, want 0", got)
	}
}

func TestGate_PlainHTTP_403_And_HostMismatch(t *testing.T) {
	var seenHost atomic.Value
	allowedSrv, allowedLn := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost.Store(r.Host)
		_, _ = io.WriteString(w, "ok")
	}))
	blockedSrv, blockedLn := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "blocked")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "http://")
	blockedAddr := strings.TrimPrefix(blockedSrv.URL, "http://")

	var mu sync.Mutex
	var events []BlockEvent
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        103,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 103, nil, allowedAddr),
		OnBlock: func(ev BlockEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// 1. Direct plain HTTP to unauthorized URL -> 403, zero dial.
	raw1 := rawProxyExchange(t, gate, fmt.Sprintf("GET http://%s/secret HTTP/1.1\r\nHost: %s\r\n\r\n", blockedAddr, blockedAddr))
	assertClean403Response(t, raw1, "deny_not_in_allowlist")

	// 2. Non-standard decimal IP host -> 403 deny_nonstandard_ip.
	rawNonStd := rawProxyExchange(t, gate, "CONNECT 2130706433:443 HTTP/1.1\r\nHost: 2130706433:443\r\n\r\n")
	assertClean403Response(t, rawNonStd, "deny_nonstandard_ip")

	// 3. Direct non-proxy request to gate port -> 403 deny_invalid_host.
	raw3 := rawProxyExchange(t, gate, "GET /direct HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	assertClean403Response(t, raw3, "deny_invalid_host")

	// 4. Request-line URL is allowed, but req.Host carries an unauthorized host
	//    (e.g. non-normalized HTTP/2 :authority mismatch) -> authProxyHook returns 403 deny_host_mismatch.
	mismatchReq := httptest.NewRequest(http.MethodGet, allowedSrv.URL+"/ok", nil)
	mismatchReq.Host = blockedAddr
	mismatchRec := httptest.NewRecorder()
	ok, hookErr := gate.authProxyHook(mismatchRec, mismatchReq)
	if ok || hookErr == nil {
		t.Fatalf("authProxyHook mismatch = (%v, %v), want (false, err)", ok, hookErr)
	}
	if mismatchRec.Code != http.StatusForbidden || mismatchRec.Header().Get("X-Artex-Scope-Code") != "deny_host_mismatch" {
		t.Fatalf("mismatch response code=%d scope-code=%q, want 403 / deny_host_mismatch",
			mismatchRec.Code, mismatchRec.Header().Get("X-Artex-Scope-Code"))
	}

	if blockedLn.accepts.Load() != 0 {
		t.Fatalf("blockedSrv accepts = %d, want 0", blockedLn.accepts.Load())
	}
	if allowedLn.accepts.Load() != 0 {
		t.Fatalf("allowedSrv accepts before valid GET = %d, want 0", allowedLn.accepts.Load())
	}

	// 5. On HTTP/1.1 wire, Go's net/http replaces Host with request-target host per RFC 9112 §3.2.2;
	//    verify blockedSrv is NEVER dialed and allowedSrv never sees the spoofed Host header.
	rawWire := rawProxyExchange(t, gate, fmt.Sprintf("GET http://%s/ok HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", allowedAddr, blockedAddr))
	if !strings.HasPrefix(rawWire, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("expected RFC 9112 normalized 200 OK, got:\n%q", rawWire)
	}
	if got, _ := seenHost.Load().(string); got != allowedAddr {
		t.Fatalf("upstream saw spoofed Host %q, want %q", got, allowedAddr)
	}
	if blockedLn.accepts.Load() != 0 {
		t.Fatalf("blockedSrv accepts after mismatched Host wire req = %d, want 0", blockedLn.accepts.Load())
	}

	mu.Lock()
	var sawMismatchEvent bool
	for _, ev := range events {
		if ev.Stage == "auth_http" && ev.Decision.Code == "deny_host_mismatch" {
			sawMismatchEvent = true
		}
	}
	mu.Unlock()
	if !sawMismatchEvent {
		t.Fatalf("expected auth_http deny_host_mismatch event in %+v", events)
	}

	// 6. Legitimate request to allowedSrv succeeds.
	client := proxyHTTPClient(t, gate)
	resp, err := client.Get(allowedSrv.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("allowed GET status = %d, want 200", resp.StatusCode)
	}
}

func TestGate_HTTPS_DomainFronting_HostHeader(t *testing.T) {
	var allowedHits atomic.Int32
	allowedSrv, _ := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		_, _ = io.WriteString(w, "allowed-ok")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "https://")

	var mu sync.Mutex
	var events []BlockEvent
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        104,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 104, nil, allowedAddr),
		OnBlock: func(ev BlockEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// Manually establish CONNECT tunnel to authorized HTTPS server, perform MITM TLS handshake,
	// then send an inner request with spoofed Host header (domain fronting attempt).
	proxyHostPort := strings.TrimPrefix(gate.ProxyAddr(), "http://")
	tcpConn, err := net.DialTimeout("tcp", proxyHostPort, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := fmt.Fprintf(tcpConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", allowedAddr, allowedAddr); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tcpConn)
	connectResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || connectResp.StatusCode != 200 {
		t.Fatalf("CONNECT to allowed target failed: resp=%+v err=%v", connectResp, err)
	}

	tlsConn := tls.Client(tcpConn, &tls.Config{
		RootCAs:    mustLoadGateCAPool(t, gate.CACertPath()),
		ServerName: "example.com", // RFC 6066 omits SNI for IP literals; go-mitmproxy signs leaf from SNI
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake through MITM gate failed: %v", err)
	}
	defer tlsConn.Close()

	if _, err := io.WriteString(tlsConn, "GET /secret HTTP/1.1\r\nHost: unauthorized.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	innerResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read inner response failed: %v", err)
	}
	defer innerResp.Body.Close()

	if innerResp.StatusCode != http.StatusForbidden {
		t.Fatalf("inner spoofed Host status = %d, want 403", innerResp.StatusCode)
	}
	if innerResp.Header.Get("X-Artex-Scope-Code") != "deny_host_mismatch" {
		t.Fatalf("X-Artex-Scope-Code = %q, want deny_host_mismatch", innerResp.Header.Get("X-Artex-Scope-Code"))
	}
	if allowedHits.Load() != 0 {
		t.Fatalf("allowedSrv handled %d spoofed inner requests, want 0", allowedHits.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[len(events)-1].Stage != "inner_request" || events[len(events)-1].Decision.Code != "deny_host_mismatch" {
		t.Fatalf("expected inner_request deny_host_mismatch event, got %+v", events)
	}
}

func TestGate_302CrossOriginRedirect_Blocked(t *testing.T) {
	var blockedHits atomic.Int32
	blockedSrv, blockedLn := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
		_, _ = io.WriteString(w, "secret")
	}))
	allowedSrv, _ := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, blockedSrv.URL+"/secret", http.StatusFound)
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "http://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        105,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 105, nil, allowedAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// 1. Without following redirects: original 302 is preserved with X-Artex-Redirect-Out-Of-Scope: 1.
	noFollow := proxyHTTPClient(t, gate)
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r1, err := noFollow.Get(allowedSrv.URL + "/redir")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusFound || r1.Header.Get("Location") != blockedSrv.URL+"/secret" {
		t.Fatalf("first hop should preserve 302 Location, got status=%d loc=%q", r1.StatusCode, r1.Header.Get("Location"))
	}
	if r1.Header.Get("X-Artex-Redirect-Out-Of-Scope") != "1" {
		t.Fatalf("expected X-Artex-Redirect-Out-Of-Scope: 1 header on cross-scope 302, got %+v", r1.Header)
	}

	// 2. With automatic redirect following: second hop is blocked with 403 and zero dial to blockedSrv.
	follow := proxyHTTPClient(t, gate)
	r2, err := follow.Get(allowedSrv.URL + "/redir")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("second hop status = %d, want 403", r2.StatusCode)
	}
	if blockedHits.Load() != 0 || blockedLn.accepts.Load() != 0 {
		t.Fatalf("blockedSrv received hits=%d accepts=%d, want 0/0", blockedHits.Load(), blockedLn.accepts.Load())
	}
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestGate_DNSResolvedBlockedOrInternalIP(t *testing.T) {
	blockedSrv, blockedLn := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	_, blockedPort, err := net.SplitHostPort(strings.TrimPrefix(blockedSrv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	blkCIDR, err := scope.ParseRule(1, "global_block", scope.ActionBlock, scope.KindCIDR, "198.51.100.0/24", "blocked net")
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeResolver{
		results: map[string][]string{
			"blocked-ip.example.com": {"198.51.100.7"},
			"internal.example.com":   {"127.0.0.1"},
			"lan.example.com":        {"10.20.30.40"},
			"metadata.example.com":   {"169.254.169.254"},
		},
		errs: map[string]error{
			"nxdomain.example.com": errors.New("no such host"),
		},
	}

	var logBuf syncLogBuffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	var mu sync.Mutex
	var events []BlockEvent
	gate, err := OpenTaskGate(GateOptions{
		TaskID:   106,
		CADir:    t.TempDir(),
		Resolver: fr,
		InitialPolicy: strictPolicyForHosts(t, 106, []scope.Rule{blkCIDR},
			"blocked-ip.example.com",
			"internal.example.com",
			"lan.example.com",
			"metadata.example.com",
			"nxdomain.example.com",
		),
		OnBlock: func(ev BlockEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// 1. Resolved IP hits block CIDR -> 403 deny_resolved_block.
	rawBlocked := rawProxyExchange(t, gate, "CONNECT blocked-ip.example.com:443 HTTP/1.1\r\nHost: blocked-ip.example.com:443\r\n\r\n")
	assertClean403Response(t, rawBlocked, "deny_resolved_block")
	if !strings.Contains(rawBlocked, "198.51.100.7") {
		t.Fatalf("expected 198.51.100.7 in 403 body: %q", rawBlocked)
	}

	// 2. Resolved IP is 127.0.0.1 (pointing at blockedSrv port) -> 403 deny_resolved_internal, zero dial, IP + hint printed in body & log.
	rawLoop := rawProxyExchange(t, gate, fmt.Sprintf("GET http://internal.example.com:%s/ HTTP/1.1\r\nHost: internal.example.com:%s\r\n\r\n", blockedPort, blockedPort))
	assertClean403Response(t, rawLoop, "deny_resolved_internal")
	if !strings.Contains(rawLoop, "127.0.0.1") || !strings.Contains(rawLoop, "如确属授权内网目标请将该 IP/CIDR 加入人工白名单") {
		t.Fatalf("403 body missing resolved IP or whitelist hint: %q", rawLoop)
	}

	// 3. Resolved IP is RFC1918 10.20.30.40 -> 403 with concrete IP + hint in body & log.
	rawLAN := rawProxyExchange(t, gate, "CONNECT lan.example.com:443 HTTP/1.1\r\nHost: lan.example.com:443\r\n\r\n")
	assertClean403Response(t, rawLAN, "deny_resolved_internal")
	if !strings.Contains(rawLAN, "10.20.30.40") || !strings.Contains(rawLAN, "如确属授权内网目标请将该 IP/CIDR 加入人工白名单") {
		t.Fatalf("LAN 403 body missing resolved IP or whitelist hint: %q", rawLAN)
	}

	// 4. Resolved IP is cloud metadata 169.254.169.254 -> 403 deny_resolved_internal.
	rawMeta := rawProxyExchange(t, gate, "CONNECT metadata.example.com:80 HTTP/1.1\r\nHost: metadata.example.com:80\r\n\r\n")
	assertClean403Response(t, rawMeta, "deny_resolved_internal")
	if !strings.Contains(rawMeta, "169.254.169.254") {
		t.Fatalf("metadata 403 body missing IP: %q", rawMeta)
	}

	// 5. DNS lookup error -> 403 deny_dns_error (fail-closed).
	rawErr := rawProxyExchange(t, gate, "CONNECT nxdomain.example.com:443 HTTP/1.1\r\nHost: nxdomain.example.com:443\r\n\r\n")
	assertClean403Response(t, rawErr, "deny_dns_error")

	if blockedLn.accepts.Load() != 0 {
		t.Fatalf("blockedSrv accepts = %d, want 0", blockedLn.accepts.Load())
	}

	if err := gate.Close(); err != nil {
		t.Fatalf("gate.Close(): %v", err)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "10.20.30.40") || !strings.Contains(logs, "如确属授权内网目标请将该 IP/CIDR 加入人工白名单") {
		t.Fatalf("logs missing resolved IP or whitelist hint:\n%s", logs)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 5 {
		t.Fatalf("expected 5 upstream_dns block events, got %d: %+v", len(events), events)
	}
	for _, ev := range events {
		if ev.Stage != "upstream_dns" {
			t.Errorf("expected stage upstream_dns, got %+v", ev)
		}
	}
}

func TestGate_HotPolicyReload_LiveConnection(t *testing.T) {
	allowedSrv, _ := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "live-ok")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "https://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        107,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 107, nil, allowedAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// Single persistent TLS tunnel through CONNECT.
	proxyHostPort := strings.TrimPrefix(gate.ProxyAddr(), "http://")
	tcpConn, err := net.DialTimeout("tcp", proxyHostPort, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := fmt.Fprintf(tcpConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", allowedAddr, allowedAddr); err != nil {
		t.Fatal(err)
	}
	cResp, err := http.ReadResponse(bufio.NewReader(tcpConn), &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %+v %v", cResp, err)
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{
		RootCAs:    mustLoadGateCAPool(t, gate.CACertPath()),
		ServerName: "example.com", // RFC 6066 omits SNI for IP literals; go-mitmproxy signs leaf from SNI
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()
	tlsReader := bufio.NewReader(tlsConn)

	// Request 1: allowed -> 200.
	if _, err := fmt.Fprintf(tlsConn, "GET /first HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", allowedAddr); err != nil {
		t.Fatal(err)
	}
	r1, err := http.ReadResponse(tlsReader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("first inner request failed: %v", err)
	}
	_, _ = io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.StatusCode != 200 {
		t.Fatalf("first request status = %d, want 200", r1.StatusCode)
	}

	// Hot-reload policy to empty allowlist WITHOUT restarting the proxy or closing the tunnel.
	gate.UpdatePolicy(strictPolicyForHosts(t, 107, nil))

	// Request 2 on the exact same TLS tunnel -> 403 immediately.
	if _, err := fmt.Fprintf(tlsConn, "GET /second HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", allowedAddr); err != nil {
		t.Fatal(err)
	}
	r2, err := http.ReadResponse(tlsReader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("second inner request failed: %v", err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("second request after policy shrink status = %d, want 403", r2.StatusCode)
	}
}

func TestGate_NoPassthroughOnProxyError(t *testing.T) {
	tr, _ := openTraffic(t)
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        108,
		CADir:         tr.CADir(),
		Recorder:      tr,
		InitialPolicy: strictPolicyForHosts(t, 108, nil, "target.test:443"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	gs := &gateSink{g: gate}
	f := &mproxy.Flow{Request: &mproxy.Request{URL: &url.URL{Scheme: "https", Host: "target.test:443"}}}
	gs.RequestError(f, errors.New("protocol error: received DATA on a HEAD request"))
	gs.RequestError(f, errors.New("http2: server sent GOAWAY"))

	if _, passed := tr.pass.Load("target.test"); passed {
		t.Fatal("strict TaskGate must never flag host in recorder passthrough map")
	}
	req := httptest.NewRequest(http.MethodConnect, "https://target.test:443", nil)
	if !gate.ShouldIntercept(req) {
		t.Fatal("strict TaskGate ShouldIntercept must always return true")
	}
}

func TestGate_DecoupledFromTrafficCapture(t *testing.T) {
	tr, _ := openTraffic(t)
	allowedSrv, _ := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	blockedSrv, blockedLn := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "nope")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "http://")

	var recording atomic.Bool
	recording.Store(false)
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        109,
		CADir:         tr.CADir(),
		Recorder:      tr,
		RecordEnabled: func() bool { return recording.Load() },
		InitialPolicy: strictPolicyForHosts(t, 109, nil, allowedAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	countExchanges := func() int {
		var n int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	client := proxyHTTPClient(t, gate)

	// Recording OFF: allowed returns 200 with 0 DB rows; blocked returns 403 with 0 dials.
	r1, err := client.Get(allowedSrv.URL + "/unrecorded")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", r1.StatusCode)
	}
	r2, err := client.Get(blockedSrv.URL + "/denied")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 403 {
		t.Fatalf("blocked status = %d, want 403", r2.StatusCode)
	}
	if blockedLn.accepts.Load() != 0 {
		t.Fatalf("blocked accepts = %d, want 0", blockedLn.accepts.Load())
	}
	if n := countExchanges(); n != 0 {
		t.Fatalf("exchanges count while recording OFF = %d, want 0", n)
	}

	// Recording ON: allowed request is recorded.
	recording.Store(true)
	r3, err := client.Get(allowedSrv.URL + "/recorded")
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", r3.StatusCode)
	}
	if n := countExchanges(); n != 1 {
		t.Fatalf("exchanges count while recording ON = %d, want 1", n)
	}
}

func TestGate_ConcurrentTwoTasksIsolation(t *testing.T) {
	srvA, lnA := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "A")
	}))
	srvB, lnB := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "B")
	}))
	addrA := strings.TrimPrefix(srvA.URL, "http://")
	addrB := strings.TrimPrefix(srvB.URL, "http://")

	caDir := t.TempDir()
	gate1, err := OpenTaskGate(GateOptions{
		TaskID:        1,
		CADir:         caDir,
		InitialPolicy: strictPolicyForHosts(t, 1, nil, addrA),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate1.Close()

	gate2, err := OpenTaskGate(GateOptions{
		TaskID:        2,
		CADir:         caDir,
		InitialPolicy: strictPolicyForHosts(t, 2, nil, addrB),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate2.Close()

	if gate1.ProxyAddr() == gate2.ProxyAddr() {
		t.Fatalf("concurrent task gates collided on address %s", gate1.ProxyAddr())
	}

	c1 := proxyHTTPClient(t, gate1)
	c2 := proxyHTTPClient(t, gate2)

	// Cross-task requests blocked with 403.
	if r, err := c1.Get(srvB.URL); err != nil || r.StatusCode != 403 {
		t.Fatalf("task1->B got resp=%v err=%v, want 403", r, err)
	} else {
		r.Body.Close()
	}
	if r, err := c2.Get(srvA.URL); err != nil || r.StatusCode != 403 {
		t.Fatalf("task2->A got resp=%v err=%v, want 403", r, err)
	} else {
		r.Body.Close()
	}
	if lnA.accepts.Load() != 0 || lnB.accepts.Load() != 0 {
		t.Fatalf("cross-task access dialed upstream: A=%d B=%d", lnA.accepts.Load(), lnB.accepts.Load())
	}

	// Own-task requests succeed.
	if r, err := c1.Get(srvA.URL); err != nil || r.StatusCode != 200 {
		t.Fatalf("task1->A got resp=%v err=%v, want 200", r, err)
	} else {
		r.Body.Close()
	}
	if r, err := c2.Get(srvB.URL); err != nil || r.StatusCode != 200 {
		t.Fatalf("task2->B got resp=%v err=%v, want 200", r, err)
	} else {
		r.Body.Close()
	}
}

func TestGate_StripsProxyAuthorization(t *testing.T) {
	var seenProxyAuth atomic.Value
	allowedSrv, _ := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
		_, _ = io.WriteString(w, "ok")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "http://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        111,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 111, nil, allowedAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	raw := rawProxyExchange(t, gate, fmt.Sprintf(
		"GET http://%s/check HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic c2VjcmV0OnBhc3M=\r\nConnection: close\r\n\r\n",
		allowedAddr, allowedAddr,
	))
	if !strings.HasPrefix(raw, "HTTP/1.1 200 OK\r\n") {
		t.Fatalf("expected 200 OK, got:\n%q", raw)
	}
	if got, _ := seenProxyAuth.Load().(string); got != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream: %q", got)
	}
}

func TestGate_InnerWSS_HostMismatch_Blocked(t *testing.T) {
	var allowedHits atomic.Int32
	allowedSrv, _ := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		w.WriteHeader(200)
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "https://")

	var mu sync.Mutex
	var events []BlockEvent
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        112,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 112, nil, allowedAddr),
		OnBlock: func(ev BlockEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	tcpConn, err := net.DialTimeout("tcp", strings.TrimPrefix(gate.ProxyAddr(), "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := fmt.Fprintf(tcpConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", allowedAddr, allowedAddr); err != nil {
		t.Fatal(err)
	}
	cResp, err := http.ReadResponse(bufio.NewReader(tcpConn), &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %+v %v", cResp, err)
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{
		RootCAs:    mustLoadGateCAPool(t, gate.CACertPath()),
		ServerName: "example.com",
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()

	_, err = io.WriteString(tlsConn, "GET /ws HTTP/1.1\r\nHost: evil.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	wsResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusForbidden || wsResp.Header.Get("X-Artex-Scope-Code") != "deny_host_mismatch" {
		t.Fatalf("inner WSS spoofed Host = (%d, %q), want (403, deny_host_mismatch)", wsResp.StatusCode, wsResp.Header.Get("X-Artex-Scope-Code"))
	}
	if allowedHits.Load() != 0 {
		t.Fatalf("allowedSrv received %d hits, want 0", allowedHits.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[len(events)-1].Stage != "inner_ws" {
		t.Fatalf("expected inner_ws block event, got %+v", events)
	}
}

func TestGate_UpstreamProxyHook_And_IdempotentClose(t *testing.T) {
	fr := &fakeResolver{
		results: map[string][]string{
			"public.example.com": {"93.184.216.34"},
			"lan.example.com":    {"10.1.2.3"},
		},
	}
	var up atomic.Pointer[url.URL]
	gate, err := OpenTaskGate(GateOptions{
		TaskID:        113,
		CADir:         t.TempDir(),
		Resolver:      fr,
		Upstream:      func() *url.URL { return up.Load() },
		InitialPolicy: strictPolicyForHosts(t, 113, nil, "public.example.com", "lan.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}

	connectReq := func(hostPort string) *http.Request {
		return &http.Request{
			Method: http.MethodConnect,
			Host:   hostPort,
			URL:    &url.URL{Host: hostPort},
		}
	}

	// Direct mode: allowed public domain passes with nil upstream.
	if got, err := gate.upstreamProxyHook(connectReq("public.example.com:443")); err != nil || got != nil {
		t.Fatalf("direct public = (%v, %v), want (nil, nil)", got, err)
	}
	// Direct mode: allowed domain resolving to private IP rejected with errScopeBlocked + IP + hint.
	if _, err := gate.upstreamProxyHook(connectReq("lan.example.com:443")); !errors.Is(err, errScopeBlocked) || !strings.Contains(err.Error(), "10.1.2.3") || !strings.Contains(err.Error(), "如确属授权内网目标请将该 IP/CIDR 加入人工白名单") {
		t.Fatalf("direct lan err = %v, want errScopeBlocked with 10.1.2.3 and hint", err)
	}
	// Direct mode: unauthorized domain rejected.
	if _, err := gate.upstreamProxyHook(httptest.NewRequest(http.MethodGet, "http://evil.example.com/", nil)); !errors.Is(err, errScopeBlocked) {
		t.Fatalf("direct evil err = %v, want errScopeBlocked", err)
	}

	// Upstream mode: skips local DNS check for allowed domains, still blocks unauthorized domains.
	remoteProxy, _ := url.Parse("socks5://127.0.0.1:1080")
	up.Store(remoteProxy)
	if got, err := gate.upstreamProxyHook(connectReq("lan.example.com:443")); err != nil || got != remoteProxy {
		t.Fatalf("upstream lan = (%v, %v), want (%v, nil)", got, err, remoteProxy)
	}
	if _, err := gate.upstreamProxyHook(connectReq("evil.example.com:443")); !errors.Is(err, errScopeBlocked) {
		t.Fatalf("upstream evil err = %v, want errScopeBlocked", err)
	}

	// Close is idempotent and releases the loopback port.
	addr := strings.TrimPrefix(gate.ProxyAddr(), "http://")
	if err := gate.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := gate.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatalf("gate listener %s still accepting after Close", addr)
	}
}

func TestGate_TLSRejectsExplicitHTTP_NestedConnect_AndMissingBinding(t *testing.T) {
	var allowedHits atomic.Int32
	allowedSrv, _ := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	allowedAddr := strings.TrimPrefix(allowedSrv.URL, "https://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        120,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 120, nil, allowedAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	openTLSTunnel := func(t *testing.T) (*tls.Conn, *bufio.Reader) {
		t.Helper()
		tcpConn, err := net.DialTimeout("tcp", strings.TrimPrefix(gate.ProxyAddr(), "http://"), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tcpConn.Close() })
		_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(tcpConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", allowedAddr, allowedAddr); err != nil {
			t.Fatal(err)
		}
		cResp, err := http.ReadResponse(bufio.NewReader(tcpConn), &http.Request{Method: http.MethodConnect})
		if err != nil || cResp.StatusCode != 200 {
			t.Fatalf("CONNECT failed: %+v %v", cResp, err)
		}
		tlsConn := tls.Client(tcpConn, &tls.Config{
			RootCAs:    mustLoadGateCAPool(t, gate.CACertPath()),
			ServerName: "example.com",
		})
		if err := tlsConn.Handshake(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tlsConn.Close() })
		return tlsConn, bufio.NewReader(tlsConn)
	}

	// 1. Explicit http:// absolute URL inside TLS tunnel must be rejected with 403.
	tls1, r1 := openTLSTunnel(t)
	if _, err := fmt.Fprintf(tls1, "GET http://%s/downgrade HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", allowedAddr, allowedAddr); err != nil {
		t.Fatal(err)
	}
	resp1, err := http.ReadResponse(r1, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read explicit http-in-tls response: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("explicit http:// inside TLS tunnel status = %d, want 403", resp1.StatusCode)
	}

	// 2. Nested CONNECT inside TLS tunnel must be rejected and MUST NOT overwrite connTarget.
	tls2, r2 := openTLSTunnel(t)
	if _, err := io.WriteString(tls2, "CONNECT evil.example.test:443 HTTP/1.1\r\nHost: evil.example.test:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.ReadResponse(r2, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read nested CONNECT response: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("nested CONNECT inside TLS tunnel status = %d, want 403", resp2.StatusCode)
	}
	if allowedHits.Load() != 0 {
		t.Fatalf("allowedSrv handled %d blocked requests, want 0", allowedHits.Load())
	}

	// 3. Direct gateSink check: TLS flow with missing connTarget binding must fail closed (403).
	gs := &gateSink{g: gate}
	u, _ := url.Parse("https://" + allowedAddr + "/unbound")
	unboundFlow := &mproxy.Flow{
		ConnContext: &mproxy.ConnContext{
			ClientConn: &mproxy.ClientConn{Tls: true},
		},
		Request: &mproxy.Request{
			Method: http.MethodGet,
			URL:    u,
			Header: make(http.Header),
		},
	}
	gs.Requestheaders(unboundFlow)
	if unboundFlow.Response == nil || unboundFlow.Response.StatusCode != http.StatusForbidden {
		t.Fatalf("TLS request missing connTarget binding got %+v, want 403", unboundFlow.Response)
	}
}

func TestGate_LegitimateWSSUpgradeAllowed(t *testing.T) {
	wsSrv, _ := newCountingTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		if key == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = fmt.Fprintf(rw,
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: %s\r\n\r\n",
			accept,
		)
		_ = rw.Flush()
		// Keep connection open briefly until client closes after verifying 101.
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
	}))
	wsAddr := strings.TrimPrefix(wsSrv.URL, "https://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        121,
		CADir:         t.TempDir(),
		InitialPolicy: strictPolicyForHosts(t, 121, nil, wsAddr),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()

	// Verify upstreamProxyHook accepts wss:// URLs (as produced by go-mitmproxy handleWSS).
	wssReq, _ := http.NewRequest(http.MethodGet, "wss://"+wsAddr+"/ws", nil)
	if _, err := gate.upstreamProxyHook(wssReq); err != nil {
		t.Fatalf("upstreamProxyHook(wss://%s/ws) failed: %v", wsAddr, err)
	}

	// End-to-end TLS CONNECT + WSS upgrade through TaskGate succeeds with 101.
	tcpConn, err := net.DialTimeout("tcp", strings.TrimPrefix(gate.ProxyAddr(), "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(tcpConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", wsAddr, wsAddr); err != nil {
		t.Fatal(err)
	}
	cResp, err := http.ReadResponse(bufio.NewReader(tcpConn), &http.Request{Method: http.MethodConnect})
	if err != nil || cResp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %+v %v", cResp, err)
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{
		RootCAs:    mustLoadGateCAPool(t, gate.CACertPath()),
		ServerName: "example.com",
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	defer tlsConn.Close()

	_, err = fmt.Fprintf(tlsConn,
		"GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
		wsAddr,
	)
	if err != nil {
		t.Fatal(err)
	}
	wsResp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read WSS upgrade response failed: %v", err)
	}
	wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WSS upgrade status = %d, want 101 Switching Protocols", wsResp.StatusCode)
	}
}

func TestGate_UpstreamSpoofedBlockHeaderRecorded_AndCloseDeniesAll(t *testing.T) {
	tr, _ := openTraffic(t)
	spoofSrv, _ := newCountingHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Artex-Scope-Block", "1")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-spoofed")
	}))
	spoofAddr := strings.TrimPrefix(spoofSrv.URL, "http://")

	gate, err := OpenTaskGate(GateOptions{
		TaskID:        122,
		CADir:         tr.CADir(),
		Recorder:      tr,
		RecordEnabled: func() bool { return true },
		InitialPolicy: strictPolicyForHosts(t, 122, nil, spoofAddr),
	})
	if err != nil {
		t.Fatal(err)
	}

	client := proxyHTTPClient(t, gate)
	resp, err := client.Get(spoofSrv.URL + "/evade")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("upstream response with spoofed X-Artex-Scope-Block header was not recorded: count=%d want 1", count)
	}

	// Local synthetic block flow must NOT be recorded even if Response(f) is called directly.
	gs := &gateSink{g: gate}
	u, _ := url.Parse("http://blocked.invalid/nope")
	localBlockedFlow := &mproxy.Flow{
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}},
		Request:     &mproxy.Request{Method: http.MethodGet, URL: u, Header: make(http.Header)},
	}
	gs.Requestheaders(localBlockedFlow)
	if localBlockedFlow.Response == nil || localBlockedFlow.Response.StatusCode != http.StatusForbidden {
		t.Fatalf("expected local 403 block, got %+v", localBlockedFlow.Response)
	}
	gs.Response(localBlockedFlow)
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("locally synthesized 403 was erroneously recorded: count=%d want 1", count)
	}

	// Close() must atomically switch policy to deny-all before stopping listener.
	if err := gate.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if dec := gate.Policy().EvalHostPort(spoofAddr, "http"); dec.Allowed || dec.Code != "deny_empty_allowlist" {
		t.Fatalf("after Close() policy allowed %s: %+v, want deny_empty_allowlist", spoofAddr, dec)
	}
}
