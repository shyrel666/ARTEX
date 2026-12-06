package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/scope"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	gateBindMaxAttempts   = 5
	gateReadyTimeout      = 2 * time.Second
	gateReadyPollWait     = 15 * time.Millisecond
	gateDefaultDNSTimeout = 4 * time.Second
)

var (
	errScopeBlocked = errors.New("blocked by strict task scope")
	// caInitMu serializes go-mitmproxy CA file initialization when multiple
	// TaskGate instances start concurrently against the same shared _ca directory.
	caInitMu sync.Mutex
)

// BlockEvent records a single outbound attempt blocked by TaskGate (for audit
// logging and task activity streams).
type BlockEvent struct {
	TS       time.Time
	TaskID   int64
	Stage    string // "auth_connect" | "auth_http" | "inner_request" | "inner_ws" | "upstream_dns"
	Method   string
	Target   string // host:port or URL
	RawHost  string // HTTP Host header (when different from URL.Host)
	Resolved []string
	Decision scope.Decision
}

// Resolver abstracts DNS resolution for deterministic unit/integration testing.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// GateOptions configures a dedicated per-task strict scope gate proxy.
type GateOptions struct {
	TaskID        int64
	CADir         string              // shared _ca directory (required unless Recorder is provided)
	Recorder      *Traffic            // optional shared SQLite/blob recorder (nil = gate-only, no capture)
	RecordEnabled func() bool         // dynamically queries capture flag; false skips recording
	Upstream      func() *url.URL     // dynamically queries global egress proxy; nil = direct (or Recorder.UpstreamURL)
	Resolver      Resolver            // nil defaults to net.DefaultResolver
	DNSTimeout    time.Duration       // defaults to 4s
	OnBlock       func(ev BlockEvent) // optional callback for audit logs / activity stream / metrics
	InitialPolicy *scope.Policy       // nil defaults to empty strict fail-closed policy
}

// TaskGate is an isolated loopback MITM gate proxy owned by one active
// strict-scope task. It enforces three-point defense (SetAuthProxy,
// gateSink.Requestheaders, SetUpstreamProxy) and never degrades to transparent
// passthrough.
type TaskGate struct {
	taskID        int64
	addr          string // e.g. "127.0.0.1:54321"
	caCertPath    string
	proxy         *mproxy.Proxy
	recorder      *Traffic
	recordEnabled func() bool
	upstream      func() *url.URL
	resolver      Resolver
	dnsTimeout    time.Duration
	onBlock       func(BlockEvent)

	policy atomic.Pointer[scope.Policy]

	// connTarget tracks each ClientConn's authorized CONNECT target so inner
	// TLS requests can detect domain fronting / Host header drift.
	connTarget sync.Map // connID(string) -> scope.Target

	// localBlocked marks flows whose 403 response was synthesized locally by
	// this TaskGate so Response() skips recording them without trusting any
	// attacker-controlled upstream response header.
	localBlocked sync.Map // *mproxy.Flow -> struct{}

	closeOnce sync.Once
	done      chan struct{}
}

func emptyStrictPolicy(taskID int64) *scope.Policy {
	return scope.CompilePolicy(taskID, 0, scope.Options{
		Strict:                  true,
		BlockPrivateUnlessAllow: true,
		BlockMetadataAlways:     true,
	}, nil, nil)
}

// reserveLoopbackAddr requests an ephemeral loopback TCP port from the kernel
// and releases it immediately for go-mitmproxy.Proxy.Start() to bind. Callers
// retry on the rare race where another process claims the port first.
func reserveLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func isAddrInUseErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "address already in use") ||
		strings.Contains(s, "only one usage of each socket address")
}

// OpenTaskGate creates and starts a strict scope gate proxy bound to
// 127.0.0.1:<ephemeral>, returning only once the socket is accepting traffic.
func OpenTaskGate(opts GateOptions) (*TaskGate, error) {
	caDir := strings.TrimSpace(opts.CADir)
	if caDir == "" && opts.Recorder != nil {
		caDir = opts.Recorder.CADir()
	}
	if caDir == "" {
		return nil, fmt.Errorf("TaskGate requires CADir")
	}
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		return nil, fmt.Errorf("create TaskGate CA dir %s: %w", caDir, err)
	}
	absCADir, err := filepath.Abs(caDir)
	if err == nil {
		caDir = absCADir
	}

	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	dnsTimeout := opts.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = gateDefaultDNSTimeout
	}
	upstreamFn := opts.Upstream
	if upstreamFn == nil && opts.Recorder != nil {
		upstreamFn = opts.Recorder.UpstreamURL
	}

	g := &TaskGate{
		taskID:        opts.TaskID,
		caCertPath:    filepath.Join(caDir, "mitmproxy-ca-cert.pem"),
		recorder:      opts.Recorder,
		recordEnabled: opts.RecordEnabled,
		upstream:      upstreamFn,
		resolver:      resolver,
		dnsTimeout:    dnsTimeout,
		onBlock:       opts.OnBlock,
	}
	g.UpdatePolicy(opts.InitialPolicy)

	var lastErr error
	for attempt := 0; attempt < gateBindMaxAttempts; attempt++ {
		addr, err := reserveLoopbackAddr()
		if err != nil {
			lastErr = err
			continue
		}
		caInitMu.Lock()
		p, err := mproxy.NewProxy(&mproxy.Options{
			Addr:        addr,
			SslInsecure: true,
			CaRootPath:  caDir,
		})
		caInitMu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("init TaskGate proxy: %w", err)
		}
		p.SetAuthProxy(g.authProxyHook)
		// Always MITM in strict mode; never degrade to transparent passthrough.
		p.SetShouldInterceptRule(g.ShouldIntercept)
		p.SetUpstreamProxy(g.upstreamProxyHook)
		p.AddAddon(&gateSink{g: g})

		done := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			defer close(done)
			errCh <- p.Start()
		}()

		ready, startErr := waitForLoopbackReady(addr, errCh, gateReadyTimeout)
		if ready {
			g.addr = addr
			g.proxy = p
			g.done = done
			return g, nil
		}
		_ = p.Close()
		<-done
		if startErr != nil && !isAddrInUseErr(startErr) {
			return nil, fmt.Errorf("start TaskGate on %s: %w", addr, startErr)
		}
		if startErr != nil {
			lastErr = startErr
		} else {
			lastErr = fmt.Errorf("TaskGate on %s did not become ready within %s", addr, gateReadyTimeout)
		}
	}
	return nil, fmt.Errorf("start TaskGate after %d attempts: %w", gateBindMaxAttempts, lastErr)
}

func waitForLoopbackReady(addr string, errCh <-chan error, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case err := <-errCh:
			return false, err
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true, nil
		}
		if time.Now().After(deadline) {
			select {
			case err := <-errCh:
				return false, err
			default:
				return false, nil
			}
		}
		time.Sleep(gateReadyPollWait)
	}
}

// ShouldIntercept reports whether req should be MITM-intercepted. Strict
// TaskGate always returns true and never allows fail-open passthrough.
func (g *TaskGate) ShouldIntercept(_ *http.Request) bool {
	return true
}

// UpdatePolicy atomically replaces the active compiled policy snapshot.
// Passing nil installs an empty fail-closed strict policy.
func (g *TaskGate) UpdatePolicy(p *scope.Policy) {
	if p == nil {
		p = emptyStrictPolicy(g.taskID)
	}
	g.policy.Store(p)
}

// Policy returns the current effective policy snapshot (never nil).
func (g *TaskGate) Policy() *scope.Policy {
	if p := g.policy.Load(); p != nil {
		return p
	}
	return emptyStrictPolicy(g.taskID)
}

// ProxyAddr returns the loopback HTTP proxy URL ("http://127.0.0.1:<port>").
func (g *TaskGate) ProxyAddr() string {
	return "http://" + g.addr
}

// CACertPath returns the absolute path to the shared MITM CA certificate PEM.
func (g *TaskGate) CACertPath() string {
	return g.caCertPath
}

// Close atomically switches the active policy to deny-all before shutting
// down the listener, then waits for the background serve goroutine to exit.
// Safe to call multiple times.
func (g *TaskGate) Close() error {
	var closeErr error
	g.closeOnce.Do(func() {
		g.UpdatePolicy(nil)
		if g.proxy != nil {
			closeErr = g.proxy.Close()
		}
		if g.done != nil {
			<-g.done
		}
		g.localBlocked.Range(func(key, _ any) bool {
			g.localBlocked.Delete(key)
			return true
		})
	})
	return closeErr
}

func (g *TaskGate) markLocalBlock(f *mproxy.Flow) {
	if f == nil {
		return
	}
	g.localBlocked.Store(f, struct{}{})
	if done := f.Done(); done != nil {
		gateDone := g.done
		go func() {
			if gateDone != nil {
				select {
				case <-done:
				case <-gateDone:
				}
			} else {
				<-done
			}
			g.localBlocked.Delete(f)
		}()
	}
}

func (g *TaskGate) consumeLocalBlock(f *mproxy.Flow) bool {
	if f == nil {
		return false
	}
	_, ok := g.localBlocked.LoadAndDelete(f)
	return ok
}

func (g *TaskGate) upstreamURL() *url.URL {
	if g.upstream == nil {
		return nil
	}
	return g.upstream()
}

func (g *TaskGate) emitBlock(stage, method, target, rawHost string, resolved []string, dec scope.Decision) {
	if len(resolved) > 0 {
		log.Printf("[traffic/gate] 拦截出站 task=%d stage=%s method=%s target=%s host=%s resolved=[%s] code=%s reason=%s",
			g.taskID, stage, method, target, rawHost, strings.Join(resolved, ","), dec.Code, dec.Reason)
	} else {
		log.Printf("[traffic/gate] 拦截出站 task=%d stage=%s method=%s target=%s host=%s code=%s reason=%s",
			g.taskID, stage, method, target, rawHost, dec.Code, dec.Reason)
	}
	if g.onBlock != nil {
		g.onBlock(BlockEvent{
			TS:       time.Now(),
			TaskID:   g.taskID,
			Stage:    stage,
			Method:   method,
			Target:   target,
			RawHost:  rawHost,
			Resolved: append([]string(nil), resolved...),
			Decision: dec,
		})
	}
}

func (g *TaskGate) checkDNS(ctx context.Context, pol *scope.Policy, target scope.Target) (scope.Decision, []string) {
	dnsCtx, cancel := context.WithTimeout(ctx, g.dnsTimeout)
	defer cancel()
	ipAddrs, err := g.resolver.LookupIPAddr(dnsCtx, target.Host)
	if err != nil {
		return scope.Decision{
			Allowed: false,
			Code:    "deny_dns_error",
			Reason:  fmt.Sprintf("域名 %s DNS 解析失败（%v），严格模式下拒绝放行", target.Host, err),
		}, nil
	}
	addrs := make([]netip.Addr, 0, len(ipAddrs))
	resolved := make([]string, 0, len(ipAddrs))
	for _, ia := range ipAddrs {
		if ia.IP == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ia.IP); ok {
			u := addr.WithZone("").Unmap()
			addrs = append(addrs, u)
			resolved = append(resolved, u.String())
		}
	}
	return pol.EvalResolvedIPs(target.Host, target.Port, addrs), resolved
}

func hostErrorCode(err error) string {
	if errors.Is(err, scope.ErrNonStandardIP) {
		return "deny_nonstandard_ip"
	}
	return "deny_invalid_host"
}

func reqTargetString(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.Method == http.MethodConnect {
		if req.Host != "" {
			return req.Host
		}
	}
	if req.URL != nil {
		if s := req.URL.String(); s != "" {
			return s
		}
	}
	return req.Host
}

func hasExplicitPort(hostport string) bool {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return false
	}
	if s[0] == '[' {
		closeIdx := strings.IndexByte(s, ']')
		return closeIdx > 0 && closeIdx+1 < len(s) && s[closeIdx+1] == ':'
	}
	return strings.Count(s, ":") == 1
}

// Defense point 1: SetAuthProxy intercepts CONNECT, plain HTTP, and WS proxy
// requests before any upstream TCP dial or TLS handshake occurs.
func (g *TaskGate) authProxyHook(res http.ResponseWriter, req *http.Request) (bool, error) {
	// Strip Proxy-Authorization immediately so credentials can never leak upstream.
	req.Header.Del("Proxy-Authorization")

	pol := g.Policy()
	isConnect := req.Method == http.MethodConnect

	// Reject direct non-proxy HTTP requests targeting the gate port itself.
	if !isConnect && (req.URL == nil || !req.URL.IsAbs() || req.URL.Host == "") {
		dec := scope.Decision{
			Allowed: false,
			Code:    "deny_invalid_host",
			Reason:  "此端口为任务范围门禁代理，禁止直接访问",
		}
		g.emitBlock("auth_http", req.Method, reqTargetString(req), req.Host, nil, dec)
		writeClean403(res, dec.Code, dec.Reason)
		return false, errScopeBlocked
	}

	var (
		target scope.Target
		err    error
		stage  = "auth_http"
	)
	if isConnect {
		stage = "auth_connect"
		connectHost := req.Host
		if strings.TrimSpace(connectHost) == "" && req.URL != nil {
			connectHost = req.URL.Host
		}
		target, err = scope.NormalizeHostPort(connectHost, "https")
	} else {
		target, err = scope.NormalizeURL(req.URL.String())
		if err == nil && strings.TrimSpace(req.Host) != "" {
			hdrTarget, herr := scope.NormalizeHostPort(req.Host, target.Scheme)
			if herr != nil || hdrTarget.Host != target.Host || hdrTarget.Port != target.Port {
				dec := scope.Decision{
					Allowed: false,
					Code:    "deny_host_mismatch",
					Reason:  fmt.Sprintf("请求行主机(%s:%d)与 Host 头(%s)不一致，已拒绝", target.Host, target.Port, req.Host),
				}
				g.emitBlock(stage, req.Method, req.URL.String(), req.Host, nil, dec)
				writeClean403(res, dec.Code, dec.Reason)
				return false, errScopeBlocked
			}
		}
	}
	if err != nil {
		dec := scope.Decision{Allowed: false, Code: hostErrorCode(err), Reason: err.Error()}
		g.emitBlock(stage, req.Method, reqTargetString(req), req.Host, nil, dec)
		writeClean403(res, dec.Code, dec.Reason)
		return false, errScopeBlocked
	}

	if dec := pol.EvalTarget(target); !dec.Allowed {
		g.emitBlock(stage, req.Method, reqTargetString(req), req.Host, nil, dec)
		writeClean403(res, dec.Code, dec.Reason)
		return false, errScopeBlocked
	}

	// Pre-resolve DNS before dialing when going direct so blocked/internal IPs
	// produce a clean 403 at CONNECT/request entry rather than a 502 later.
	if !target.IP.IsValid() && g.upstreamURL() == nil {
		if dec, ips := g.checkDNS(req.Context(), pol, target); !dec.Allowed {
			g.emitBlock("upstream_dns", req.Method, reqTargetString(req), req.Host, ips, dec)
			writeClean403(res, dec.Code, dec.Reason)
			return false, errScopeBlocked
		}
	}

	return true, nil
}

// Defense point 3: SetUpstreamProxy validates target host and DNS resolution
// right before go-mitmproxy opens any upstream socket (including UseSeparateClient).
func (g *TaskGate) upstreamProxyHook(req *http.Request) (*url.URL, error) {
	pol := g.Policy()
	target, err := targetFromProxyReq(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errScopeBlocked, err)
	}
	if dec := pol.EvalTarget(target); !dec.Allowed {
		g.emitBlock("upstream_dns", req.Method, reqTargetString(req), req.Host, nil, dec)
		return nil, fmt.Errorf("%w: %s", errScopeBlocked, dec.Reason)
	}
	up := g.upstreamURL()
	if !target.IP.IsValid() && up == nil {
		if dec, ips := g.checkDNS(req.Context(), pol, target); !dec.Allowed {
			g.emitBlock("upstream_dns", req.Method, reqTargetString(req), req.Host, ips, dec)
			return nil, fmt.Errorf("%w: %s", errScopeBlocked, dec.Reason)
		}
	}
	return up, nil
}

func targetFromProxyReq(req *http.Request) (scope.Target, error) {
	if req == nil {
		return scope.Target{}, fmt.Errorf("empty proxy request")
	}
	if req.Method == http.MethodConnect {
		host := req.Host
		if strings.TrimSpace(host) == "" && req.URL != nil {
			host = req.URL.Host
		}
		return scope.NormalizeHostPort(host, "https")
	}
	if req.URL != nil && req.URL.Scheme != "" && req.URL.Host != "" {
		return scope.NormalizeURL(req.URL.String())
	}
	scheme := "http"
	if req.URL != nil && strings.TrimSpace(req.URL.Scheme) != "" {
		scheme = strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	} else if req.TLS != nil {
		scheme = "https"
	}
	host := req.Host
	if strings.TrimSpace(host) == "" && req.URL != nil {
		host = req.URL.Host
	}
	return scope.NormalizeHostPort(host, scheme)
}

func formatBlockBody(code, reason string) string {
	return fmt.Sprintf("【ARTEX 严格范围门禁】禁止访问未授权目标 (%s): %s\n", code, reason)
}

func sanitizeHeaderToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "deny"
	}
	return b.String()
}

// writeClean403 hijacks the client socket to emit an exact HTTP/1.1 403
// Forbidden response without go-mitmproxy's subsequent 407 Proxy-Authenticate
// write (entry.go:191). Falls back to standard ResponseWriter when Hijack is
// unavailable.
func writeClean403(res http.ResponseWriter, code, reason string) {
	body := formatBlockBody(code, reason)
	tok := sanitizeHeaderToken(code)
	if hj, ok := res.(http.Hijacker); ok {
		if conn, rw, err := hj.Hijack(); err == nil {
			_, _ = fmt.Fprintf(rw,
				"HTTP/1.1 403 Forbidden\r\n"+
					"Content-Type: text/plain; charset=utf-8\r\n"+
					"X-Artex-Scope-Block: 1\r\n"+
					"X-Artex-Scope-Code: %s\r\n"+
					"Content-Length: %d\r\n"+
					"Connection: close\r\n\r\n%s",
				tok, len(body), body,
			)
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
	}
	res.Header().Set("Content-Type", "text/plain; charset=utf-8")
	res.Header().Set("X-Artex-Scope-Block", "1")
	res.Header().Set("X-Artex-Scope-Code", tok)
	res.Header().Set("Connection", "close")
	res.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(res, body)
}

func scopeBlockedFlowResponse(dec scope.Decision) *mproxy.Response {
	body := []byte(formatBlockBody(dec.Code, dec.Reason))
	hdr := make(http.Header)
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("X-Artex-Scope-Block", "1")
	hdr.Set("X-Artex-Scope-Code", sanitizeHeaderToken(dec.Code))
	hdr.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	hdr.Set("Connection", "close")
	return &mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     hdr,
		Body:       body,
	}
}

func isWebSocketUpgrade(h http.Header) bool {
	if h == nil {
		return false
	}
	return strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade") &&
		strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

// gateSink implements go-mitmproxy.Addon for defense point 2 (inner tunnel
// request & WSS checks, domain fronting prevention, live hot-reload enforcement,
// cross-scope 3xx tagging, and decoupled traffic recording).
type gateSink struct {
	mproxy.BaseAddon
	g *TaskGate
}

func (s *gateSink) ClientDisconnected(cc *mproxy.ClientConn) {
	if cc == nil {
		return
	}
	s.g.connTarget.Delete(cc.Id.String())
}

func (s *gateSink) Requestheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return
	}
	if f.Request.Header != nil {
		f.Request.Header.Del("Proxy-Authorization")
	}
	rawReq := f.Request.Raw()
	if rawReq != nil && rawReq.Header != nil {
		rawReq.Header.Del("Proxy-Authorization")
	}

	connID := f.ConnContext.ClientConn.Id.String()
	stage := "inner_request"
	if isWebSocketUpgrade(f.Request.Header) {
		stage = "inner_ws"
	}
	rawHost := ""
	if rawReq != nil {
		rawHost = strings.TrimSpace(rawReq.Host)
	}
	block := func(dec scope.Decision) {
		targetStr := ""
		if f.Request.URL != nil {
			targetStr = f.Request.URL.String()
		}
		s.g.emitBlock(stage, f.Request.Method, targetStr, rawHost, nil, dec)
		s.g.markLocalBlock(f)
		f.Response = scopeBlockedFlowResponse(dec)
	}

	if f.Request.Method == http.MethodConnect {
		// Only register connTarget on the first outer CONNECT. Reject nested
		// CONNECT requests inside an established TLS tunnel or repeated CONNECT
		// attempts on the same client connection.
		if f.ConnContext.ClientConn.Tls {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_invalid_host",
				Reason:  "TLS 隧道内禁止嵌套 CONNECT 请求",
			})
			return
		}
		connectHost := rawHost
		if connectHost == "" && f.Request.URL != nil {
			connectHost = f.Request.URL.Host
		}
		ct, err := scope.NormalizeHostPort(connectHost, "https")
		if err != nil {
			block(scope.Decision{Allowed: false, Code: hostErrorCode(err), Reason: err.Error()})
			return
		}
		if _, existed := s.g.connTarget.LoadOrStore(connID, ct); existed {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_host_mismatch",
				Reason:  "同一连接禁止重复或嵌套 CONNECT 请求",
			})
			return
		}
		return
	}

	// Preserve plain-HTTP keep-alive socket isolation across distinct hosts.
	if f.Request.URL != nil && otherUpstream(f) {
		f.UseSeparateClient = true
	}

	if f.Request.URL == nil {
		block(scope.Decision{Allowed: false, Code: "deny_invalid_host", Reason: "请求缺少 URL"})
		return
	}

	origScheme := strings.ToLower(strings.TrimSpace(f.Request.URL.Scheme))
	scheme := origScheme
	if f.ConnContext.ClientConn.Tls {
		switch scheme {
		case "":
			scheme = "https"
		case "https", "wss":
		default:
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_invalid_host",
				Reason:  fmt.Sprintf("TLS 隧道内禁止显式非 HTTPS 协议 %q", origScheme),
			})
			return
		}
	} else if scheme == "" {
		scheme = "http"
	}
	uCopy := *f.Request.URL
	uCopy.Scheme = scheme
	if uCopy.Host == "" {
		uCopy.Host = rawHost
	}
	urlExplicitPort := hasExplicitPort(uCopy.Host)
	urlTarget, err := scope.NormalizeURL(uCopy.String())
	if err != nil {
		block(scope.Decision{Allowed: false, Code: hostErrorCode(err), Reason: err.Error()})
		return
	}

	var hdrTarget scope.Target
	hdrExplicitPort := false
	if rawHost != "" {
		hdrExplicitPort = hasExplicitPort(rawHost)
		hdrTarget, err = scope.NormalizeHostPort(rawHost, scheme)
		if err != nil {
			block(scope.Decision{Allowed: false, Code: hostErrorCode(err), Reason: err.Error()})
			return
		}
		if hdrTarget.Host != urlTarget.Host || (hdrExplicitPort && urlExplicitPort && hdrTarget.Port != urlTarget.Port) {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_host_mismatch",
				Reason:  fmt.Sprintf("请求 URL 主机(%s:%d)与 Host 头(%s)不一致，已拒绝", urlTarget.Host, urlTarget.Port, rawHost),
			})
			return
		}
	}

	// Enforce inner Host == CONNECT target inside TLS tunnels to block domain
	// fronting and virtual-host pivots across CDNs. Fail closed if connTarget
	// binding is missing.
	if f.ConnContext.ClientConn.Tls {
		v, ok := s.g.connTarget.Load(connID)
		if !ok {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_host_mismatch",
				Reason:  "TLS 隧道缺少 CONNECT 目标绑定，已拒绝（fail-closed）",
			})
			return
		}
		ct := v.(scope.Target)
		if urlTarget.Host != ct.Host || (urlExplicitPort && urlTarget.Port != ct.Port) {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_host_mismatch",
				Reason:  fmt.Sprintf("TLS 隧道内层主机(%s)与 CONNECT 目标(%s:%d)不一致，已拒绝（防止域前置越界）", uCopy.Host, ct.Host, ct.Port),
			})
			return
		}
		if rawHost != "" && (hdrTarget.Host != ct.Host || (hdrExplicitPort && hdrTarget.Port != ct.Port)) {
			block(scope.Decision{
				Allowed: false,
				Code:    "deny_host_mismatch",
				Reason:  fmt.Sprintf("TLS 隧道内层 Host 头(%s)与 CONNECT 目标(%s:%d)不一致，已拒绝（防止域前置越界）", rawHost, ct.Host, ct.Port),
			})
			return
		}
		// If the inner request omitted an explicit port on a non-default CONNECT
		// port, re-normalize with the actual connected tunnel port so both Port
		// and NormURL reflect the real destination (e.g. exact_url block rules).
		if !urlExplicitPort && ct.Port > 0 && urlTarget.Port != ct.Port {
			hostPart := ct.Host
			if ct.IP.IsValid() && ct.IP.Is6() {
				hostPart = "[" + ct.Host + "]"
			}
			uCopy.Host = fmt.Sprintf("%s:%d", hostPart, ct.Port)
			if reNorm, rerr := scope.NormalizeURL(uCopy.String()); rerr == nil {
				urlTarget = reNorm
			} else {
				urlTarget.Port = ct.Port
			}
		}
	}

	// Re-evaluate against the latest hot-reloaded policy on every request.
	pol := s.g.Policy()
	if dec := pol.EvalTarget(urlTarget); !dec.Allowed {
		block(dec)
		return
	}
}

func (s *gateSink) Responseheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil || f.Request.Method == http.MethodConnect {
		return
	}
	switch f.Response.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return
	}
	loc := strings.TrimSpace(f.Response.Header.Get("Location"))
	if loc == "" || f.Request.URL == nil {
		return
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return
	}
	resolved := f.Request.URL.ResolveReference(ref)
	if dec := s.g.Policy().EvalURL(resolved.String()); !dec.Allowed {
		f.Response.Header.Set("X-Artex-Redirect-Out-Of-Scope", "1")
		log.Printf("[traffic/gate] task=%d 检测到跨范围重定向 %s -> %s (%s: %s)",
			s.g.taskID, f.Request.URL.String(), resolved.String(), dec.Code, dec.Reason)
	}
}

func (s *gateSink) Response(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil {
		return
	}
	if s.g.consumeLocalBlock(f) {
		return
	}
	if s.g.recorder != nil && s.g.recordEnabled != nil && s.g.recordEnabled() {
		s.g.recorder.record(f)
	}
}

// RequestError deliberately does NOT call maybePassthrough: strict TaskGate
// never degrades a host to uninspected transparent tunneling.
func (s *gateSink) RequestError(f *mproxy.Flow, _ error) {
	if f != nil {
		s.g.localBlocked.Delete(f)
	}
}
