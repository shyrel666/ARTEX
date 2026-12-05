package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	defaultJadxMCPPort          = 18650
	jadxMCPPortEnv              = "ARTEX_JADX_MCP_PORT"
	jadxMCPHost                 = "127.0.0.1"
	jadxMCPPath                 = "/mcp"
	jadxMCPName                 = "jadx"
	jadxMCPTransport            = "http"
	jadxMCPTimeoutSeconds       = 300
	jadxMCPSeedFlag             = "jadx_mcp_seed_v1"
	jadxMCPSeedLockID     int64 = 7337741012

	jadxMCPReadyTimeout = 30 * time.Second
	jadxMCPPollInterval = 250 * time.Millisecond
	jadxMCPProbeTimeout = 2 * time.Second
)

const jadxMCPProbeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"artex-probe","version":"1.0"}}}`

var processPathMu sync.Mutex

// mobileToolchain describes optional locally installed mobile decompilation
// binaries under <dataDir>/tools/mobile/ (or <cwd>/data/tools/mobile/).
type mobileToolchain struct {
	RootDir       string
	JadxBinDir    string
	JREBinDir     string
	JadxMCPJar    string
	JadxMCPLibDir string
}

func (tc mobileToolchain) HasAny() bool {
	return tc.JadxBinDir != "" || tc.JREBinDir != "" || tc.HasJadxMCP()
}

func (tc mobileToolchain) HasJadxMCP() bool {
	return tc.JadxMCPJar != "" || tc.JadxMCPLibDir != ""
}

// discoverMobileToolchain inspects <dataDir>/tools/mobile and
// <cwd>/data/tools/mobile in priority order. When neither directory contains
// installed tools, it returns the zero value with no side effects.
func discoverMobileToolchain(dataDir, cwd string) mobileToolchain {
	candidates := candidateMobileToolDirs(dataDir, cwd)
	var tc mobileToolchain
	for _, dir := range candidates {
		if !isExistingDir(dir) {
			continue
		}
		foundHere := false
		if tc.JadxBinDir == "" {
			if p := filepath.Join(dir, "jadx", "bin"); isExistingDir(p) {
				tc.JadxBinDir = p
				foundHere = true
			}
		}
		if tc.JREBinDir == "" {
			if p := filepath.Join(dir, "jre", "bin"); isExistingDir(p) {
				tc.JREBinDir = p
				foundHere = true
			}
		}
		if !tc.HasJadxMCP() {
			jar, libDir := findJadxMCPArtifact(filepath.Join(dir, "jadx-headless-mcp"))
			if jar != "" || libDir != "" {
				tc.JadxMCPJar = jar
				tc.JadxMCPLibDir = libDir
				foundHere = true
			}
		}
		if foundHere && tc.RootDir == "" {
			tc.RootDir = dir
		}
	}
	return tc
}

func candidateMobileToolDirs(dataDir, cwd string) []string {
	var raw []string
	if d := strings.TrimSpace(dataDir); d != "" {
		raw = append(raw, filepath.Join(d, "tools", "mobile"))
	}
	if c := strings.TrimSpace(cwd); c != "" {
		raw = append(raw, filepath.Join(c, "data", "tools", "mobile"))
	}
	var out []string
	for _, r := range raw {
		abs, err := filepath.Abs(r)
		if err != nil {
			abs = filepath.Clean(r)
		}
		dup := false
		for _, existing := range out {
			if samePathEntry(existing, abs, runtime.GOOS == "windows") {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, abs)
		}
	}
	return out
}

func findJadxMCPArtifact(mcpDir string) (jarPath, libDir string) {
	if !isExistingDir(mcpDir) {
		return "", ""
	}
	entries, err := os.ReadDir(mcpDir)
	if err != nil {
		return "", ""
	}
	var allJars, namedJars, otherJars []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".jar") {
			continue
		}
		full := filepath.Join(mcpDir, name)
		switch {
		case strings.HasPrefix(lower, "jadx-headless-mcp") && strings.HasSuffix(lower, "-all.jar"):
			allJars = append(allJars, full)
		case strings.HasPrefix(lower, "jadx-headless-mcp"):
			namedJars = append(namedJars, full)
		default:
			otherJars = append(otherJars, full)
		}
	}
	for _, bucket := range [][]string{allJars, namedJars, otherJars} {
		if len(bucket) > 0 {
			sort.Sort(sort.Reverse(sort.StringSlice(bucket)))
			return bucket[0], ""
		}
	}

	// Fallback for Gradle installDist ZIP layout (<mcpDir>/lib/*.jar).
	candLib := filepath.Join(mcpDir, "lib")
	if isExistingDir(candLib) {
		libEntries, err := os.ReadDir(candLib)
		if err == nil {
			for _, entry := range libEntries {
				if entry.IsDir() {
					continue
				}
				lower := strings.ToLower(entry.Name())
				if strings.HasPrefix(lower, "jadx-headless-mcp") && strings.HasSuffix(lower, ".jar") {
					return "", candLib
				}
			}
		}
	}
	return "", ""
}

func isExistingDir(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isExistingFile(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func samePathEntry(a, b string, caseInsensitive bool) bool {
	na := normalizePathEntry(a)
	nb := normalizePathEntry(b)
	if caseInsensitive {
		return strings.EqualFold(na, nb)
	}
	return na == nb
}

func normalizePathEntry(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	clean := filepath.Clean(p)
	// Preserve volume root (single separator or drive root), strip trailing slash otherwise.
	if len(clean) > 1 && clean[len(clean)-1] == filepath.Separator {
		if !(len(clean) == 3 && clean[1] == ':') {
			clean = strings.TrimRight(clean, string(filepath.Separator))
		}
	}
	return clean
}

// mergePrependPath returns a PATH string with prepend directories placed ahead
// of existing entries, deduplicating any later occurrences.
func mergePrependPath(current string, prepend []string, sep rune, caseInsensitive bool) string {
	var head []string
	for _, dir := range prepend {
		d := normalizePathEntry(dir)
		if d == "" {
			continue
		}
		dup := false
		for _, h := range head {
			if samePathEntry(h, d, caseInsensitive) {
				dup = true
				break
			}
		}
		if !dup {
			head = append(head, d)
		}
	}
	if len(head) == 0 {
		return current
	}

	var existing []string
	if current != "" {
		existing = strings.Split(current, string(sep))
	}
	out := make([]string, 0, len(head)+len(existing))
	out = append(out, head...)
	for _, entry := range existing {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		dup := false
		for _, h := range head {
			if samePathEntry(h, entry, caseInsensitive) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, entry)
		}
	}
	return strings.Join(out, string(sep))
}

// prependProcessPath safely prepends existing tool directories to the current
// process PATH (never mutating system/user registry environment variables).
func prependProcessPath(dirs ...string) []string {
	var valid []string
	for _, dir := range dirs {
		if !isExistingDir(dir) {
			continue
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			abs = filepath.Clean(dir)
		}
		valid = append(valid, abs)
	}
	if len(valid) == 0 {
		return nil
	}
	processPathMu.Lock()
	defer processPathMu.Unlock()
	cur := os.Getenv("PATH")
	next := mergePrependPath(cur, valid, os.PathListSeparator, runtime.GOOS == "windows")
	if next != cur {
		_ = os.Setenv("PATH", next)
	}
	return valid
}

func resolveManagedJadxPort() int {
	raw := strings.TrimSpace(os.Getenv(jadxMCPPortEnv))
	if raw == "" {
		return defaultJadxMCPPort
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		log.Printf("[jadx-mcp] 忽略无效端口环境变量 %s=%q，回退默认端口 %d", jadxMCPPortEnv, raw, defaultJadxMCPPort)
		return defaultJadxMCPPort
	}
	return p
}

func jadxMCPEndpointURL(port int) string {
	return fmt.Sprintf("http://%s:%d%s", jadxMCPHost, port, jadxMCPPath)
}

func javaExecutableName() string {
	if runtime.GOOS == "windows" {
		return "java.exe"
	}
	return "java"
}

// resolveJavaExecutable locates java strictly in order:
//  1. data/tools/mobile/jre
//  2. JAVA_HOME
//  3. PATH
func resolveJavaExecutable(tc mobileToolchain, javaHome string, lookPath func(string) (string, error)) (exePath, source string, err error) {
	exeName := javaExecutableName()

	if tc.JREBinDir != "" {
		cand := filepath.Join(tc.JREBinDir, exeName)
		if isExistingFile(cand) {
			return cand, "portable-jre", nil
		}
	}

	if h := strings.TrimSpace(javaHome); h != "" {
		cand := filepath.Join(h, "bin", exeName)
		if isExistingFile(cand) {
			return cand, "JAVA_HOME", nil
		}
	}

	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if p, lpErr := lookPath(exeName); lpErr == nil && p != "" {
		return p, "PATH", nil
	}
	if runtime.GOOS == "windows" {
		if p, lpErr := lookPath("java"); lpErr == nil && p != "" {
			return p, "PATH", nil
		}
	}

	return "", "", errors.New("未找到可用 java 可执行文件（已依次检查 portable JRE、JAVA_HOME、PATH）")
}

func buildJadxMCPCommand(javaPath string, tc mobileToolchain, port int) (*exec.Cmd, error) {
	if strings.TrimSpace(javaPath) == "" {
		return nil, errors.New("java path is empty")
	}
	args := []string{
		"-Xms128M",
		"-XX:MaxRAMPercentage=60.0",
		"-Dorg.slf4j.simpleLogger.logFile=System.err",
		"-Dorg.slf4j.simpleLogger.defaultLogLevel=warn",
		"-Dorg.slf4j.simpleLogger.showDateTime=false",
		"-Dorg.slf4j.simpleLogger.showThreadName=false",
		"-Dorg.slf4j.simpleLogger.levelInBrackets=true",
	}
	switch {
	case tc.JadxMCPJar != "":
		args = append(args, "-jar", tc.JadxMCPJar)
	case tc.JadxMCPLibDir != "":
		args = append(args, "-cp", filepath.Join(tc.JadxMCPLibDir, "*"), "com.atxx.jhmcp.MainKt")
	default:
		return nil, errors.New("jadx-headless-mcp artifact missing")
	}
	args = append(args,
		"--transport", "http",
		"--host", jadxMCPHost,
		"--port", strconv.Itoa(port),
		"--path", jadxMCPPath,
	)
	return exec.Command(javaPath, args...), nil
}

// probeJadxMCPEndpoint checks whether a live Streamable HTTP MCP server is
// serving endpointURL on loopback, bypassing any configured HTTP_PROXY.
func probeJadxMCPEndpoint(ctx context.Context, endpointURL string) bool {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout: 1 * time.Second,
		}).DialContext,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   jadxMCPProbeTimeout,
	}
	probeCtx, cancel := context.WithTimeout(ctx, jadxMCPProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodPost, endpointURL, strings.NewReader(jadxMCPProbeBody))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}

	// Best-effort close of the probe session so repeated probes never leak state.
	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		delCtx, delCancel := context.WithTimeout(context.Background(), time.Second)
		defer delCancel()
		if delReq, err := http.NewRequestWithContext(delCtx, http.MethodDelete, endpointURL, nil); err == nil {
			delReq.Header.Set("Mcp-Session-Id", sid)
			if delResp, err := client.Do(delReq); err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(delResp.Body, 4<<10))
				_ = delResp.Body.Close()
			}
		}
	}
	return true
}

// startManagedJadx conditionally enables the local mobile toolchain when
// installed under <dataDir>/tools/mobile or <cwd>/data/tools/mobile.
// When no tools are present, it returns immediately with zero overhead.
func (s *Server) startManagedJadx(dataDir string) {
	if s == nil || (s.ctx != nil && s.ctx.Err() != nil) {
		return
	}
	if dataDir == "" && s.m != nil {
		dataDir = s.m.dir
	}
	cwd, _ := os.Getwd()
	tc := discoverMobileToolchain(dataDir, cwd)
	if !tc.HasAny() {
		return
	}

	if added := prependProcessPath(tc.JadxBinDir, tc.JREBinDir); len(added) > 0 {
		log.Printf("[mobile-tools] 已前置加入进程 PATH: %s", strings.Join(added, string(os.PathListSeparator)))
	}

	if !tc.HasJadxMCP() {
		return
	}

	port := resolveManagedJadxPort()
	s.startBackground(func() {
		s.runManagedJadx(s.ctx, tc, port)
	})
}

func (s *Server) runManagedJadx(ctx context.Context, tc mobileToolchain, port int) {
	runManagedJadxLoop(ctx, managedJadxOptions{
		Port:         port,
		ReadyTimeout: jadxMCPReadyTimeout,
		PollInterval: jadxMCPPollInterval,
		BuildCmd: func(p int) (*exec.Cmd, string, error) {
			javaPath, source, err := resolveJavaExecutable(tc, os.Getenv("JAVA_HOME"), exec.LookPath)
			if err != nil {
				return nil, "", err
			}
			cmd, err := buildJadxMCPCommand(javaPath, tc, p)
			if err != nil {
				return nil, "", err
			}
			return cmd, fmt.Sprintf("%s (%s)", source, javaPath), nil
		},
		Probe: probeJadxMCPEndpoint,
		OnReady: func(readyCtx context.Context, endpointURL string, _ int) {
			seeded, err := s.seedJadxMCP(endpointURL)
			if err != nil {
				log.Printf("[jadx-mcp] 自动播种 MCP 配置失败: %v", err)
				return
			}
			if seeded != nil {
				log.Printf("[jadx-mcp] 已一次性自动播种 MCP: name=%s transport=%s url=%s timeout_seconds=%d",
					seeded.Name, seeded.Transport, seeded.URL, seeded.TimeoutSeconds)
				discoverCtx, cancel := context.WithTimeout(readyCtx, 30*time.Second)
				defer cancel()
				if err := s.discoverAndCacheMCP(discoverCtx, seeded); err != nil {
					log.Printf("[jadx-mcp] 首次工具发现失败: %v", err)
				}
			}
		},
	})
}

type managedJadxOptions struct {
	Port         int
	ReadyTimeout time.Duration
	PollInterval time.Duration
	BuildCmd     func(port int) (*exec.Cmd, string, error)
	Probe        func(ctx context.Context, endpointURL string) bool
	OnReady      func(ctx context.Context, endpointURL string, pid int)
}

type boundedTailBuffer struct {
	mu  sync.Mutex
	max int
	buf bytes.Buffer
}

func newBoundedTailBuffer(maxBytes int) *boundedTailBuffer {
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	return &boundedTailBuffer{max: maxBytes}
}

func (b *boundedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.max {
		b.buf.Reset()
		_, _ = b.buf.Write(p[len(p)-b.max:])
		return len(p), nil
	}
	if overflow := b.buf.Len() + len(p) - b.max; overflow > 0 {
		b.buf.Next(overflow)
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// runManagedJadxLoop probes endpointURL, spawns and supervises the child
// process when not already alive, invokes OnReady once responsive, and tears
// down the child process (waiting for full exit) when ctx is cancelled.
func runManagedJadxLoop(ctx context.Context, opts managedJadxOptions) {
	if ctx.Err() != nil {
		return
	}
	port := opts.Port
	if port <= 0 {
		port = defaultJadxMCPPort
	}
	readyTimeout := opts.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = jadxMCPReadyTimeout
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = jadxMCPPollInterval
	}
	probe := opts.Probe
	if probe == nil {
		probe = probeJadxMCPEndpoint
	}

	endpointURL := jadxMCPEndpointURL(port)

	// 1. Reuse an already-running local jadx-headless-mcp server if responsive.
	if probe(ctx, endpointURL) {
		log.Printf("[jadx-mcp] 检测到本机服务已存活，直接复用: %s", endpointURL)
		if opts.OnReady != nil && ctx.Err() == nil {
			opts.OnReady(ctx, endpointURL, 0)
		}
		return
	}
	if ctx.Err() != nil {
		return
	}

	if opts.BuildCmd == nil {
		return
	}
	cmd, launcherDesc, err := opts.BuildCmd(port)
	if err != nil {
		log.Printf("[jadx-mcp] 跳过托管启动: %v", err)
		return
	}

	stderrTail := newBoundedTailBuffer(4096)
	cmd.Stdout = io.Discard
	cmd.Stderr = stderrTail

	proc, err := startManagedProcess(cmd)
	if err != nil {
		log.Printf("[jadx-mcp] 启动托管进程失败: %v", err)
		return
	}

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}

	var waitErr error
	waitCh := make(chan struct{})
	go func() {
		waitErr = cmd.Wait()
		close(waitCh)
	}()

	stopped := false
	stopChild := func() {
		if stopped {
			return
		}
		stopped = true
		select {
		case <-waitCh:
			_ = proc.Close()
			return
		default:
		}
		_ = proc.Terminate(waitCh)
		<-waitCh
		_ = proc.Close()
	}
	defer stopChild()

	if launcherDesc != "" {
		log.Printf("[jadx-mcp] 正在启动托管服务: %s (pid=%d, %s)", endpointURL, pid, launcherDesc)
	} else {
		log.Printf("[jadx-mcp] 正在启动托管服务: %s (pid=%d)", endpointURL, pid)
	}

	// 2. Wait until the HTTP /mcp endpoint becomes ready, the child exits, or ctx cancels.
	deadline := time.NewTimer(readyTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	ready := false
	for !ready {
		select {
		case <-ctx.Done():
			return
		case <-waitCh:
			detail := stderrTail.String()
			if detail != "" {
				log.Printf("[jadx-mcp] 托管进程就绪前提前退出 (pid=%d, err=%v): %s", pid, waitErr, detail)
			} else {
				log.Printf("[jadx-mcp] 托管进程就绪前提前退出 (pid=%d, err=%v)", pid, waitErr)
			}
			return
		case <-deadline.C:
			detail := stderrTail.String()
			if detail != "" {
				log.Printf("[jadx-mcp] 托管服务在 %s 内未就绪 (pid=%d)，已终止: %s", readyTimeout, pid, detail)
			} else {
				log.Printf("[jadx-mcp] 托管服务在 %s 内未就绪 (pid=%d)，已终止", readyTimeout, pid)
			}
			return
		case <-ticker.C:
			if probe(ctx, endpointURL) {
				ready = true
			}
		}
	}

	log.Printf("[jadx-mcp] 托管服务已就绪: %s (pid=%d)", endpointURL, pid)
	if opts.OnReady != nil && ctx.Err() == nil {
		opts.OnReady(ctx, endpointURL, pid)
	}

	// 3. Supervise until server shutdown or unexpected child exit.
	select {
	case <-ctx.Done():
		log.Printf("[jadx-mcp] 正在停止托管服务 (pid=%d)...", pid)
		stopChild()
		log.Printf("[jadx-mcp] 托管服务已退出 (pid=%d)", pid)
	case <-waitCh:
		_ = proc.Close()
		detail := stderrTail.String()
		if detail != "" {
			log.Printf("[jadx-mcp] 托管服务意外退出 (pid=%d, err=%v): %s", pid, waitErr, detail)
		} else {
			log.Printf("[jadx-mcp] 托管服务意外退出 (pid=%d, err=%v)", pid, waitErr)
		}
	}
}

// seedJadxMCP seeds the managed `jadx` Streamable HTTP MCP server once in an
// atomic transaction guarded by an advisory lock and settings flag
// (`jadx_mcp_seed_v1`). User edits or deletion survive restarts; a pre-existing
// `jadx` row is kept untouched while recording the one-shot seed flag.
func (s *Server) seedJadxMCP(endpointURL string) (*db.MCPServer, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	endpointURL = strings.TrimSpace(endpointURL)
	if endpointURL == "" {
		return nil, nil
	}

	tx, err := s.m.pg.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock($1)`, jadxMCPSeedLockID); err != nil {
		return nil, err
	}

	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, jadxMCPSeedFlag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if done == "true" {
		return nil, nil
	}

	var id int64
	err = tx.QueryRow(`INSERT INTO mcp_servers(name, transport, args, env, url, enabled, insecure, timeout_seconds)
	VALUES ($1, $2, '[]', '{}', $3, true, false, $4)
	ON CONFLICT (name) DO NOTHING
	RETURNING id`,
		jadxMCPName, jadxMCPTransport, endpointURL, jadxMCPTimeoutSeconds).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	if _, err = tx.Exec(`INSERT INTO settings(key, value) VALUES ($1, 'true')
	ON CONFLICT(key) DO UPDATE SET value='true'`, jadxMCPSeedFlag); err != nil {
		return nil, err
	}

	if err = tx.Commit(); err != nil {
		return nil, err
	}

	if id == 0 {
		return nil, nil
	}
	return &db.MCPServer{
		ID:             id,
		Name:           jadxMCPName,
		Transport:      jadxMCPTransport,
		Args:           json.RawMessage("[]"),
		Env:            json.RawMessage("{}"),
		URL:            endpointURL,
		Enabled:        true,
		Insecure:       false,
		TimeoutSeconds: jadxMCPTimeoutSeconds,
	}, nil
}
