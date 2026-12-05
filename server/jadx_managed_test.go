package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	managedJadxHelperEnv      = "ARTEX_TEST_MANAGED_JADX_HELPER"
	managedJadxHelperPortEnv  = "ARTEX_TEST_MANAGED_JADX_PORT"
	managedJadxHelperModeEnv  = "ARTEX_TEST_MANAGED_JADX_MODE"
	managedJadxHelperDelayEnv = "ARTEX_TEST_MANAGED_JADX_DELAY_MS"
)

// TestManagedJadxHelperProcess serves a real loopback Streamable HTTP /mcp
// endpoint when invoked as a subprocess by lifecycle tests.
func TestManagedJadxHelperProcess(t *testing.T) {
	if os.Getenv(managedJadxHelperEnv) == "" {
		return
	}
	mode := os.Getenv(managedJadxHelperModeEnv)
	if mode == "exit-early" {
		fmt.Fprintln(os.Stderr, "simulated early startup failure")
		os.Exit(1)
	}
	if delayStr := os.Getenv(managedJadxHelperDelayEnv); delayStr != "" {
		if ms, err := strconv.Atoi(delayStr); err == nil && ms > 0 {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
	}
	port := os.Getenv(managedJadxHelperPortEnv)
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(2)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", fakeJadxMCPHandler)
	srv := &http.Server{Handler: mux}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "serve failed: %v\n", err)
		os.Exit(3)
	}
	os.Exit(0)
}

func fakeJadxMCPHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	var result any
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "fake-jadx-session")
		result = map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "jadx-headless-mcp-fake", "version": "0.8.0"},
		}
	case "tools/list":
		result = map[string]any{
			"tools": []any{
				map[string]any{"name": "load_apk", "description": "load apk", "inputSchema": map[string]any{"type": "object"}},
				map[string]any{"name": "get_app_info", "description": "app info", "inputSchema": map[string]any{"type": "object"}},
			},
		}
	default:
		result = map[string]any{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      req.ID,
		"result":  result,
	})
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func buildManagedJadxHelperCmd(t *testing.T, port int, mode string, delayMS int) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestManagedJadxHelperProcess$")
	// Override ARTEX_PG_DSN so the child test binary skips TestMain's PG
	// advisory lock (already held by the parent test process) immediately.
	env := append([]string(nil), os.Environ()...)
	env = append(env,
		managedJadxHelperEnv+"=1",
		managedJadxHelperPortEnv+"="+strconv.Itoa(port),
		managedJadxHelperModeEnv+"="+mode,
		managedJadxHelperDelayEnv+"="+strconv.Itoa(delayMS),
		"ARTEX_PG_DSN=invalid",
	)
	cmd.Env = env
	return cmd
}

func assertPortAvailable(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			_ = ln.Close()
			return
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("port 127.0.0.1:%d still occupied after child termination: %v", port, lastErr)
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestManagedJadxToolchainDiscovery(t *testing.T) {
	t.Run("missing_dirs_return_zero", func(t *testing.T) {
		tc := discoverMobileToolchain(t.TempDir(), t.TempDir())
		if tc.HasAny() || tc.HasJadxMCP() {
			t.Fatalf("expected zero toolchain for empty dirs, got %+v", tc)
		}
	})

	t.Run("dataDir_takes_precedence_over_cwd_and_prefers_all_jar", func(t *testing.T) {
		dataDir := t.TempDir()
		cwd := t.TempDir()

		dataJadxBin := filepath.Join(dataDir, "tools", "mobile", "jadx", "bin")
		dataJREBin := filepath.Join(dataDir, "tools", "mobile", "jre", "bin")
		dataMCPAll := filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", "jadx-headless-mcp-0.8.0-all.jar")
		dataMCPOther := filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", "helper.jar")
		mustWriteFile(t, filepath.Join(dataJadxBin, "jadx.bat"), "@echo off")
		mustWriteFile(t, filepath.Join(dataJREBin, javaExecutableName()), "jre")
		mustWriteFile(t, dataMCPAll, "fatjar")
		mustWriteFile(t, dataMCPOther, "other")

		cwdJadxBin := filepath.Join(cwd, "data", "tools", "mobile", "jadx", "bin")
		cwdMCPJar := filepath.Join(cwd, "data", "tools", "mobile", "jadx-headless-mcp", "jadx-headless-mcp-0.7.0-all.jar")
		mustWriteFile(t, filepath.Join(cwdJadxBin, "jadx.bat"), "@echo off")
		mustWriteFile(t, cwdMCPJar, "oldjar")

		tc := discoverMobileToolchain(dataDir, cwd)
		if !tc.HasAny() || !tc.HasJadxMCP() {
			t.Fatalf("expected full toolchain, got %+v", tc)
		}
		if !samePathEntry(tc.JadxBinDir, dataJadxBin, runtime.GOOS == "windows") {
			t.Fatalf("JadxBinDir = %q, want %q", tc.JadxBinDir, dataJadxBin)
		}
		if !samePathEntry(tc.JREBinDir, dataJREBin, runtime.GOOS == "windows") {
			t.Fatalf("JREBinDir = %q, want %q", tc.JREBinDir, dataJREBin)
		}
		if !samePathEntry(tc.JadxMCPJar, dataMCPAll, runtime.GOOS == "windows") {
			t.Fatalf("JadxMCPJar = %q, want %q", tc.JadxMCPJar, dataMCPAll)
		}
	})

	t.Run("cwd_fallback_and_installDist_lib_layout", func(t *testing.T) {
		dataDir := t.TempDir()
		cwd := t.TempDir()
		libJar := filepath.Join(cwd, "data", "tools", "mobile", "jadx-headless-mcp", "lib", "jadx-headless-mcp-0.8.0.jar")
		mustWriteFile(t, libJar, "libjar")

		tc := discoverMobileToolchain(dataDir, cwd)
		if !tc.HasJadxMCP() || tc.JadxMCPJar != "" {
			t.Fatalf("expected lib layout fallback, got %+v", tc)
		}
		wantLib := filepath.Dir(libJar)
		if !samePathEntry(tc.JadxMCPLibDir, wantLib, runtime.GOOS == "windows") {
			t.Fatalf("JadxMCPLibDir = %q, want %q", tc.JadxMCPLibDir, wantLib)
		}

		cmd, err := buildJadxMCPCommand("/fake/java", tc, 18650)
		if err != nil {
			t.Fatalf("buildJadxMCPCommand lib layout: %v", err)
		}
		if !slices.Contains(cmd.Args, "-cp") || !slices.Contains(cmd.Args, "com.atxx.jhmcp.MainKt") {
			t.Fatalf("unexpected lib layout args: %v", cmd.Args)
		}
	})

	t.Run("java_resolution_order_portable_then_java_home_then_path", func(t *testing.T) {
		root := t.TempDir()
		portableBin := filepath.Join(root, "portable", "bin")
		portableJava := filepath.Join(portableBin, javaExecutableName())
		homeDir := filepath.Join(root, "javahome")
		homeJava := filepath.Join(homeDir, "bin", javaExecutableName())
		pathJava := filepath.Join(root, "pathbin", javaExecutableName())

		mustWriteFile(t, portableJava, "p")
		mustWriteFile(t, homeJava, "h")
		mustWriteFile(t, pathJava, "x")

		lookPath := func(string) (string, error) { return pathJava, nil }

		// 1. Portable JRE wins over JAVA_HOME and PATH.
		got, src, err := resolveJavaExecutable(mobileToolchain{JREBinDir: portableBin}, homeDir, lookPath)
		if err != nil || src != "portable-jre" || !samePathEntry(got, portableJava, runtime.GOOS == "windows") {
			t.Fatalf("portable priority = (%q, %q, %v), want (%q, portable-jre, nil)", got, src, err, portableJava)
		}

		// 2. JAVA_HOME wins over PATH when portable JRE is absent.
		got, src, err = resolveJavaExecutable(mobileToolchain{}, homeDir, lookPath)
		if err != nil || src != "JAVA_HOME" || !samePathEntry(got, homeJava, runtime.GOOS == "windows") {
			t.Fatalf("JAVA_HOME priority = (%q, %q, %v), want (%q, JAVA_HOME, nil)", got, src, err, homeJava)
		}

		// 3. PATH fallback when neither portable JRE nor JAVA_HOME is present.
		got, src, err = resolveJavaExecutable(mobileToolchain{}, "", lookPath)
		if err != nil || src != "PATH" || !samePathEntry(got, pathJava, runtime.GOOS == "windows") {
			t.Fatalf("PATH fallback = (%q, %q, %v), want (%q, PATH, nil)", got, src, err, pathJava)
		}

		// 4. Error when none found.
		_, _, err = resolveJavaExecutable(mobileToolchain{}, filepath.Join(root, "missing"), func(string) (string, error) {
			return "", errors.New("not found")
		})
		if err == nil {
			t.Fatal("expected error when no java exists")
		}
	})

	t.Run("build_fat_jar_command_flags", func(t *testing.T) {
		tc := mobileToolchain{JadxMCPJar: filepath.Join(t.TempDir(), "jadx-headless-mcp-0.8.0-all.jar")}
		cmd, err := buildJadxMCPCommand("java.exe", tc, 19123)
		if err != nil {
			t.Fatalf("buildJadxMCPCommand: %v", err)
		}
		for _, want := range []string{"-jar", tc.JadxMCPJar, "--transport", "http", "--host", "127.0.0.1", "--port", "19123", "--path", "/mcp"} {
			if !slices.Contains(cmd.Args, want) {
				t.Fatalf("cmd.Args missing %q: %v", want, cmd.Args)
			}
		}
	})
}

func TestManagedJadxPathPrependAndPortEnv(t *testing.T) {
	t.Run("mergePrependPath_deduplicates_and_preserves_order", func(t *testing.T) {
		root := t.TempDir()
		sysBin := filepath.Join(root, "sys", "bin")
		jadxBin := filepath.Join(root, "tools", "jadx", "bin")
		jreBin := filepath.Join(root, "tools", "jre", "bin")
		otherBin := filepath.Join(root, "other", "bin")
		sep := os.PathListSeparator
		sepStr := string(sep)
		cur := sysBin + sepStr + jadxBin + sepStr + otherBin
		// Flip case + add trailing separator to test case-insensitive dedup.
		altJadx := strings.ToUpper(jadxBin) + string(filepath.Separator)
		got := mergePrependPath(cur, []string{altJadx, jreBin}, sep, true)
		want := strings.ToUpper(jadxBin) + sepStr + jreBin + sepStr + sysBin + sepStr + otherBin
		if got != want {
			t.Fatalf("mergePrependPath = %q, want %q", got, want)
		}
	})

	t.Run("prependProcessPath_is_idempotent", func(t *testing.T) {
		base := t.TempDir()
		jadxBin := filepath.Join(base, "jadx", "bin")
		jreBin := filepath.Join(base, "jre", "bin")
		if err := os.MkdirAll(jadxBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(jreBin, 0o755); err != nil {
			t.Fatal(err)
		}
		origPath := os.Getenv("PATH")
		t.Setenv("PATH", origPath)

		prependProcessPath(jadxBin, jreBin)
		afterFirst := os.Getenv("PATH")
		parts := filepath.SplitList(afterFirst)
		if len(parts) < 2 || !samePathEntry(parts[0], jadxBin, runtime.GOOS == "windows") || !samePathEntry(parts[1], jreBin, runtime.GOOS == "windows") {
			t.Fatalf("PATH not prepended cleanly: first two=%v", parts[:min(2, len(parts))])
		}

		prependProcessPath(jadxBin, jreBin)
		if got := os.Getenv("PATH"); got != afterFirst {
			t.Fatalf("second prepend mutated PATH:\n first=%q\nsecond=%q", afterFirst, got)
		}
	})

	t.Run("port_env_override_and_fallback", func(t *testing.T) {
		t.Setenv(jadxMCPPortEnv, "")
		if p := resolveManagedJadxPort(); p != defaultJadxMCPPort {
			t.Fatalf("empty env port = %d, want %d", p, defaultJadxMCPPort)
		}
		t.Setenv(jadxMCPPortEnv, "19876")
		if p := resolveManagedJadxPort(); p != 19876 {
			t.Fatalf("override env port = %d, want 19876", p)
		}
		for _, bad := range []string{"0", "-5", "70000", "notaport"} {
			t.Setenv(jadxMCPPortEnv, bad)
			if p := resolveManagedJadxPort(); p != defaultJadxMCPPort {
				t.Fatalf("invalid env %q port = %d, want fallback %d", bad, p, defaultJadxMCPPort)
			}
		}
	})
}

func TestManagedJadxLifecycleCancelReleasesPort(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	port := reserveLoopbackPort(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	readyCh := make(chan struct{})
	var readyURL string
	var readyPID int
	var seededTools []string
	var seedErr error
	var discoverErr error

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		runManagedJadxLoop(ctx, managedJadxOptions{
			Port:         port,
			ReadyTimeout: 10 * time.Second,
			PollInterval: 50 * time.Millisecond,
			BuildCmd: func(p int) (*exec.Cmd, string, error) {
				return buildManagedJadxHelperCmd(t, p, "mcp", 80), "test-helper", nil
			},
			Probe: probeJadxMCPEndpoint,
			OnReady: func(readyCtx context.Context, endpointURL string, pid int) {
				readyURL = endpointURL
				readyPID = pid
				var row *db.MCPServer
				row, seedErr = s.seedJadxMCP(endpointURL)
				if seedErr == nil && row != nil {
					discoverErr = s.discoverAndCacheMCP(readyCtx, row)
					if discoverErr == nil {
						seededTools, _ = m.pg.MCPToolNames(row.ID)
					}
				}
				close(readyCh)
			},
		})
	}()

	select {
	case <-readyCh:
	case <-loopDone:
		t.Fatal("managed jadx loop exited before becoming ready")
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for managed jadx helper to become ready")
	}

	wantURL := jadxMCPEndpointURL(port)
	if readyURL != wantURL {
		t.Fatalf("readyURL = %q, want %q", readyURL, wantURL)
	}
	if readyPID <= 0 {
		t.Fatalf("expected positive child pid, got %d", readyPID)
	}
	if seedErr != nil {
		t.Fatalf("seedJadxMCP failed: %v", seedErr)
	}
	if discoverErr != nil {
		t.Fatalf("discoverAndCacheMCP failed: %v", discoverErr)
	}
	if !slices.Equal(seededTools, []string{"mcp__jadx__get_app_info", "mcp__jadx__load_apk"}) {
		t.Fatalf("discovered tools = %v, want [mcp__jadx__get_app_info mcp__jadx__load_apk]", seededTools)
	}
	if !probeJadxMCPEndpoint(t.Context(), wantURL) {
		t.Fatal("probeJadxMCPEndpoint returned false while child was live")
	}

	// Cancel context: child must be terminated and port released before loop returns.
	cancel()
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("runManagedJadxLoop did not exit after ctx cancellation")
	}

	if probeJadxMCPEndpoint(t.Context(), wantURL) {
		t.Fatal("endpoint still responsive after ctx cancellation")
	}
	assertPortAvailable(t, port)
}

func TestManagedJadxReusesExistingEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fakeJadxMCPHandler))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest URL: %v", err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatalf("parse httptest port: %v", err)
	}

	var buildCalled atomic.Bool
	var readyCalled atomic.Bool
	var gotPID int
	var gotURL string

	runManagedJadxLoop(t.Context(), managedJadxOptions{
		Port:         port,
		ReadyTimeout: 3 * time.Second,
		PollInterval: 50 * time.Millisecond,
		BuildCmd: func(int) (*exec.Cmd, string, error) {
			buildCalled.Store(true)
			return nil, "", errors.New("should not spawn duplicate process")
		},
		Probe: probeJadxMCPEndpoint,
		OnReady: func(_ context.Context, endpointURL string, pid int) {
			readyCalled.Store(true)
			gotURL = endpointURL
			gotPID = pid
		},
	})

	if buildCalled.Load() {
		t.Fatal("BuildCmd was called even though endpoint was already alive")
	}
	if !readyCalled.Load() {
		t.Fatal("OnReady was not called for already-alive endpoint")
	}
	if gotPID != 0 {
		t.Fatalf("reused endpoint pid = %d, want 0", gotPID)
	}
	if gotURL != jadxMCPEndpointURL(port) {
		t.Fatalf("reused endpoint url = %q, want %q", gotURL, jadxMCPEndpointURL(port))
	}
}

func TestManagedJadxEarlyExitDoesNotSeed(t *testing.T) {
	port := reserveLoopbackPort(t)
	var readyCalled atomic.Bool

	done := make(chan struct{})
	go func() {
		defer close(done)
		runManagedJadxLoop(t.Context(), managedJadxOptions{
			Port:         port,
			ReadyTimeout: 5 * time.Second,
			PollInterval: 50 * time.Millisecond,
			BuildCmd: func(p int) (*exec.Cmd, string, error) {
				return buildManagedJadxHelperCmd(t, p, "exit-early", 0), "exit-early", nil
			},
			Probe: probeJadxMCPEndpoint,
			OnReady: func(context.Context, string, int) {
				readyCalled.Store(true)
			},
		})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runManagedJadxLoop hung after child exited early")
	}
	if readyCalled.Load() {
		t.Fatal("OnReady must not be invoked when child exits before becoming ready")
	}
}

func findMCPByName(t *testing.T, pg *db.DB, name string) *db.MCPServer {
	t.Helper()
	list, err := pg.ListMCP()
	if err != nil {
		t.Fatalf("ListMCP: %v", err)
	}
	for _, item := range list {
		if item.Name == name {
			return item
		}
	}
	return nil
}

func TestManagedJadxSeedFirstRunAndIdempotentRestart(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	const endpoint = "http://127.0.0.1:18650/mcp"
	seeded, err := s.seedJadxMCP(endpoint)
	if err != nil {
		t.Fatalf("first seedJadxMCP: %v", err)
	}
	if seeded == nil {
		t.Fatal("first seedJadxMCP returned nil row")
	}
	if seeded.Name != jadxMCPName || seeded.Transport != "http" || seeded.URL != endpoint || !seeded.Enabled || seeded.TimeoutSeconds != 300 {
		t.Fatalf("unexpected seeded row: %+v", seeded)
	}

	got := findMCPByName(t, m.pg, jadxMCPName)
	if got == nil || got.ID != seeded.ID || got.Transport != "http" || got.URL != endpoint || !got.Enabled || got.TimeoutSeconds != 300 {
		t.Fatalf("stored MCP row mismatch: %+v", got)
	}

	flagVal, ok, err := m.pg.GetSetting(jadxMCPSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag = (%q, %v, %v), want (true, true, nil)", flagVal, ok, err)
	}

	// Simulate restart with a different port: must be a no-op.
	s2 := newRouteTestServer(t, m)
	again, err := s2.seedJadxMCP("http://127.0.0.1:19999/mcp")
	if err != nil {
		t.Fatalf("repeat seedJadxMCP: %v", err)
	}
	if again != nil {
		t.Fatalf("expected nil on repeat seed, got %+v", again)
	}
	after := findMCPByName(t, m.pg, jadxMCPName)
	if after == nil || after.ID != seeded.ID || after.URL != endpoint || after.TimeoutSeconds != 300 {
		t.Fatalf("repeat seed mutated existing row: %+v", after)
	}
}

func TestManagedJadxSeedPreservesUserEditsAcrossRestart(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	seeded, err := s.seedJadxMCP("http://127.0.0.1:18650/mcp")
	if err != nil || seeded == nil {
		t.Fatalf("initial seedJadxMCP: row=%v err=%v", seeded, err)
	}

	edited := &db.MCPServer{
		ID:             seeded.ID,
		Name:           jadxMCPName,
		Transport:      "sse",
		URL:            "http://127.0.0.1:8650/sse",
		Enabled:        false,
		TimeoutSeconds: 600,
	}
	if _, err := m.pg.SaveMCP(edited); err != nil {
		t.Fatalf("SaveMCP edit: %v", err)
	}

	// Simulate server restart.
	s2 := newRouteTestServer(t, m)
	if row, err := s2.seedJadxMCP("http://127.0.0.1:18650/mcp"); err != nil || row != nil {
		t.Fatalf("seedJadxMCP after edit = (%+v, %v), want (nil, nil)", row, err)
	}

	after := findMCPByName(t, m.pg, jadxMCPName)
	if after == nil {
		t.Fatal("edited jadx row vanished")
	}
	if after.Transport != "sse" || after.URL != "http://127.0.0.1:8650/sse" || after.Enabled || after.TimeoutSeconds != 600 {
		t.Fatalf("user edits overwritten after restart: %+v", after)
	}
}

func TestManagedJadxSeedDoesNotResurrectAfterDeletion(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	seeded, err := s.seedJadxMCP("http://127.0.0.1:18650/mcp")
	if err != nil || seeded == nil {
		t.Fatalf("initial seedJadxMCP: row=%v err=%v", seeded, err)
	}

	if err := m.pg.DeleteMCP(seeded.ID); err != nil {
		t.Fatalf("DeleteMCP: %v", err)
	}
	if got := findMCPByName(t, m.pg, jadxMCPName); got != nil {
		t.Fatalf("jadx still present after delete: %+v", got)
	}

	// Simulate server restart.
	s2 := newRouteTestServer(t, m)
	if row, err := s2.seedJadxMCP("http://127.0.0.1:18650/mcp"); err != nil || row != nil {
		t.Fatalf("seedJadxMCP after delete = (%+v, %v), want (nil, nil)", row, err)
	}

	if got := findMCPByName(t, m.pg, jadxMCPName); got != nil {
		t.Fatalf("deleted jadx resurrected after restart: %+v", got)
	}
	flagVal, ok, err := m.pg.GetSetting(jadxMCPSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag after deletion = (%q, %v, %v), want (true, true, nil)", flagVal, ok, err)
	}
}

func TestManagedJadxSeedProtectsPreexistingMCP(t *testing.T) {
	m := openRouteTestManager(t)

	if v, ok, err := m.pg.GetSetting(jadxMCPSeedFlag); err != nil || ok || v != "" {
		t.Fatalf("unexpected pre-existing seed flag: (%q, %v, %v)", v, ok, err)
	}

	preID, err := m.pg.SaveMCP(&db.MCPServer{
		Name:           jadxMCPName,
		Transport:      "sse",
		URL:            "http://127.0.0.1:9999/sse",
		Enabled:        false,
		TimeoutSeconds: 450,
	})
	if err != nil {
		t.Fatalf("SaveMCP pre-existing: %v", err)
	}

	s := newRouteTestServer(t, m)
	seeded, err := s.seedJadxMCP("http://127.0.0.1:18650/mcp")
	if err != nil {
		t.Fatalf("seedJadxMCP with pre-existing row: %v", err)
	}
	if seeded != nil {
		t.Fatalf("expected nil when pre-existing jadx exists, got %+v", seeded)
	}

	after := findMCPByName(t, m.pg, jadxMCPName)
	if after == nil || after.ID != preID || after.Transport != "sse" || after.URL != "http://127.0.0.1:9999/sse" || after.Enabled || after.TimeoutSeconds != 450 {
		t.Fatalf("pre-existing jadx row mutated: %+v", after)
	}
	flagVal, ok, err := m.pg.GetSetting(jadxMCPSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag not recorded for pre-existing jadx: (%q, %v, %v)", flagVal, ok, err)
	}
}

func TestManagedJadxSeedConcurrentInitializations(t *testing.T) {
	m := openRouteTestManager(t)
	s := &Server{m: m}

	const workers = 6
	start := make(chan struct{})
	type outcome struct {
		row *db.MCPServer
		err error
	}
	results := make(chan outcome, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			row, err := s.seedJadxMCP("http://127.0.0.1:18650/mcp")
			results <- outcome{row: row, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	inserted := 0
	for res := range results {
		if res.err != nil {
			t.Fatalf("concurrent seedJadxMCP failed: %v", res.err)
		}
		if res.row != nil {
			inserted++
		}
	}
	if inserted != 1 {
		t.Fatalf("concurrent seedJadxMCP inserted %d times, want 1", inserted)
	}

	var count int
	if err := m.pg.QueryRow(`SELECT count(*) FROM mcp_servers WHERE name=$1`, jadxMCPName).Scan(&count); err != nil {
		t.Fatalf("count mcp_servers: %v", err)
	}
	if count != 1 {
		t.Fatalf("jadx row count = %d, want 1", count)
	}
}

func TestManagedJadxZeroOverheadWhenMissing(t *testing.T) {
	m := openRouteTestManager(t)
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET enabled=false`); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ARTEX_LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		t.Setenv(key, "")
	}
	t.Chdir(t.TempDir())
	beforePath := os.Getenv("PATH")
	t.Setenv("PATH", beforePath)
	preserveTestAgentHooks(t)

	s := New(t.Context(), m, m.dir, m.dir, m.dir)
	s.Close()

	if gotPath := os.Getenv("PATH"); gotPath != beforePath {
		t.Fatalf("PATH mutated when data/tools/mobile does not exist:\nbefore=%q\n after=%q", beforePath, gotPath)
	}
	if got := findMCPByName(t, m.pg, jadxMCPName); got != nil {
		t.Fatalf("unexpected jadx MCP seeded when tools absent: %+v", got)
	}
	if v, ok, err := m.pg.GetSetting(jadxMCPSeedFlag); err != nil || ok || v != "" {
		t.Fatalf("unexpected seed flag written when tools absent: (%q, %v, %v)", v, ok, err)
	}
}

func TestManagedJadxServerStartupPrependAndReuseSeed(t *testing.T) {
	m := openRouteTestManager(t)
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET enabled=false`); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ARTEX_LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		t.Setenv(key, "")
	}

	// Stage fake installed mobile tools under <dataDir>/tools/mobile.
	jadxBin := filepath.Join(m.dir, "tools", "mobile", "jadx", "bin")
	jreBin := filepath.Join(m.dir, "tools", "mobile", "jre", "bin")
	mcpJar := filepath.Join(m.dir, "tools", "mobile", "jadx-headless-mcp", "jadx-headless-mcp-0.8.0-all.jar")
	mustWriteFile(t, filepath.Join(jadxBin, "jadx.bat"), "@echo off")
	mustWriteFile(t, filepath.Join(jreBin, javaExecutableName()), "fake-jre")
	mustWriteFile(t, mcpJar, "fake-jar")

	// Start a live local /mcp endpoint and point ARTEX_JADX_MCP_PORT at it.
	srv := httptest.NewServer(http.HandlerFunc(fakeJadxMCPHandler))
	defer srv.Close()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse srv URL: %v", err)
	}
	t.Setenv(jadxMCPPortEnv, parsed.Port())
	origPath := os.Getenv("PATH")
	t.Setenv("PATH", origPath)
	preserveTestAgentHooks(t)

	s := New(t.Context(), m, m.dir, m.dir, m.dir)
	defer s.Close()

	// PATH must have jadx/bin and jre/bin prepended immediately on startup.
	parts := filepath.SplitList(os.Getenv("PATH"))
	if len(parts) < 2 || !samePathEntry(parts[0], jadxBin, runtime.GOOS == "windows") || !samePathEntry(parts[1], jreBin, runtime.GOOS == "windows") {
		t.Fatalf("startup did not prepend jadx/bin and jre/bin to PATH: %v", parts[:min(4, len(parts))])
	}

	// Background managed jadx goroutine detects the live endpoint and seeds jadx once.
	wantURL := fmt.Sprintf("http://127.0.0.1:%s/mcp", parsed.Port())
	deadline := time.Now().Add(5 * time.Second)
	var got *db.MCPServer
	for time.Now().Before(deadline) {
		got = findMCPByName(t, m.pg, jadxMCPName)
		if got != nil && len(got.Tools) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got == nil {
		t.Fatal("background startup did not seed jadx MCP")
	}
	if got.Transport != "http" || got.URL != wantURL || !got.Enabled || got.TimeoutSeconds != 300 {
		t.Fatalf("seeded jadx MCP mismatch: %+v (want url=%q)", got, wantURL)
	}
	if !slices.Equal(got.Tools, []string{"mcp__jadx__get_app_info", "mcp__jadx__load_apk"}) {
		t.Fatalf("cached tools = %v, want [mcp__jadx__get_app_info mcp__jadx__load_apk]", got.Tools)
	}
}
