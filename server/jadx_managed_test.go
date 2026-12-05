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

func TestManagedJadxManifestAlignment(t *testing.T) {
	manifestPath := filepath.Join("..", "tools", "mobile", "manifest.json")
	loaded, err := loadMobileToolchainManifest(manifestPath)
	if err != nil {
		t.Fatalf("loadMobileToolchainManifest(%s): %v", manifestPath, err)
	}
	def := defaultMobileToolchainManifest()
	if loaded != def {
		t.Fatalf("defaultMobileToolchainManifest() = %+v, want manifest.json %+v", def, loaded)
	}
}

func TestManagedJadxToolchainDiscovery(t *testing.T) {
	t.Run("missing_dirs_return_zero", func(t *testing.T) {
		tc := discoverMobileToolchain(t.TempDir())
		if tc.HasAny() || tc.HasJadxMCP() {
			t.Fatalf("expected zero toolchain for empty dirs, got %+v", tc)
		}
	})

	t.Run("loads_pinned_jar_strictly_from_dataDir_and_ignores_cwd_and_arbitrary_jars", func(t *testing.T) {
		dataDir := t.TempDir()
		cwd := t.TempDir()
		t.Chdir(cwd)

		// Populate <cwd>/data/tools/mobile — must NEVER be scanned.
		cwdJadxBin := filepath.Join(cwd, "data", "tools", "mobile", "jadx", "bin")
		cwdMCPJar := filepath.Join(cwd, "data", "tools", "mobile", "jadx-headless-mcp", pinnedJadxMCPJarFilename)
		mustWriteFile(t, filepath.Join(cwdJadxBin, "jadx.bat"), "@echo off")
		mustWriteFile(t, cwdMCPJar, "cwdjar")

		// Empty dataDir must ignore cwd completely.
		if tcEmpty := discoverMobileToolchain(dataDir); tcEmpty.HasAny() || tcEmpty.HasJadxMCP() {
			t.Fatalf("expected cwd tools to be ignored when dataDir is empty, got %+v", tcEmpty)
		}

		// Populate dataDir with arbitrary/wrong-version jars and lib/ layout — must NOT be loaded.
		mustWriteFile(t, filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", "evil.jar"), "evil")
		mustWriteFile(t, filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", "jadx-headless-mcp-0.7.0-all.jar"), "old")
		mustWriteFile(t, filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", "lib", "jadx-headless-mcp-0.8.0.jar"), "libjar")
		if tcWrong := discoverMobileToolchain(dataDir); tcWrong.HasJadxMCP() {
			t.Fatalf("unexpectedly loaded unpinned jar: %+v", tcWrong)
		}

		// Stage pinned files under <dataDir>/tools/mobile.
		dataJadxBin := filepath.Join(dataDir, "tools", "mobile", "jadx", "bin")
		dataJREBin := filepath.Join(dataDir, "tools", "mobile", "jre", "bin")
		dataMCPPinned := filepath.Join(dataDir, "tools", "mobile", "jadx-headless-mcp", pinnedJadxMCPJarFilename)
		mustWriteFile(t, filepath.Join(dataJadxBin, "jadx.bat"), "@echo off")
		mustWriteFile(t, filepath.Join(dataJREBin, javaExecutableName()), "jre")
		mustWriteFile(t, dataMCPPinned, "pinnedjar")

		tc := discoverMobileToolchain(dataDir)
		if !tc.HasAny() || !tc.HasJadxMCP() {
			t.Fatalf("expected full toolchain, got %+v", tc)
		}
		if !samePathEntry(tc.JadxBinDir, dataJadxBin, runtime.GOOS == "windows") {
			t.Fatalf("JadxBinDir = %q, want %q", tc.JadxBinDir, dataJadxBin)
		}
		if !samePathEntry(tc.JREBinDir, dataJREBin, runtime.GOOS == "windows") {
			t.Fatalf("JREBinDir = %q, want %q", tc.JREBinDir, dataJREBin)
		}
		if !samePathEntry(tc.JadxMCPJar, dataMCPPinned, runtime.GOOS == "windows") {
			t.Fatalf("JadxMCPJar = %q, want %q", tc.JadxMCPJar, dataMCPPinned)
		}
		if tc.MinJavaMajor != jadxMCPMinJavaMajor {
			t.Fatalf("MinJavaMajor = %d, want %d", tc.MinJavaMajor, jadxMCPMinJavaMajor)
		}
	})

	t.Run("explicit_root_respects_custom_manifest_and_rejects_escaping_links", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		mustWriteFile(t, filepath.Join(outside, "bin", "jadx.bat"), "@echo off")
		mustWriteFile(t, filepath.Join(outside, "custom-mcp.jar"), "outside-jar")

		customManifest := mobileToolchainManifest{
			MinJavaMajor:    21,
			JadxSubdir:      "jadx",
			JRESubdir:       "jre",
			JadxMCPSubdir:   "jadx-headless-mcp",
			JadxMCPFilename: "custom-mcp.jar",
		}
		if err := os.MkdirAll(filepath.Join(root, "jadx-headless-mcp"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Link jadx directory to outside target (symlink or Windows junction).
		if tryCreateDirLink(t, outside, filepath.Join(root, "jadx")) {
			t.Cleanup(func() { _ = os.Remove(filepath.Join(root, "jadx")) })
			tc := discoverMobileToolchainAtRoot(root, customManifest)
			if tc.JadxBinDir != "" {
				t.Fatalf("escaping jadx link must be rejected, got %+v", tc)
			}
		}

		// File symlink escaping root for the pinned jar must also be rejected when OS supports symlinks.
		jarLink := filepath.Join(root, "jadx-headless-mcp", "custom-mcp.jar")
		if err := os.Symlink(filepath.Join(outside, "custom-mcp.jar"), jarLink); err == nil {
			t.Cleanup(func() { _ = os.Remove(jarLink) })
			tc := discoverMobileToolchainAtRoot(root, customManifest)
			if tc.HasJadxMCP() {
				t.Fatalf("escaping jar symlink must be rejected, got %+v", tc)
			}
			_ = os.Remove(jarLink)
		}

		// Real regular file matching custom manifest succeeds.
		realJar := filepath.Join(root, "jadx-headless-mcp", "custom-mcp.jar")
		mustWriteFile(t, realJar, "pinned-custom")
		tc := discoverMobileToolchainAtRoot(root, customManifest)
		if !samePathEntry(tc.JadxMCPJar, realJar, runtime.GOOS == "windows") || tc.MinJavaMajor != 21 {
			t.Fatalf("explicit root discovery = %+v, want jar=%q minJava=21", tc, realJar)
		}
	})

	t.Run("java_version_parsing_and_min_17_resolution_order", func(t *testing.T) {
		parseCases := []struct {
			out   string
			major int
			ok    bool
		}{
			{`java version "1.8.0_391"`, 8, true},
			{`openjdk version "11.0.22" 2024-01-16`, 11, true},
			{`openjdk version "17.0.10" 2024-01-16`, 17, true},
			{`openjdk version "21.0.13.1" 2026-01-20 LTS`, 21, true},
			{`java version "17-ea"`, 17, true},
			{`openjdk 21.0.2 2024-01-16`, 21, true},
			{`not java output`, 0, false},
		}
		for _, tc := range parseCases {
			major, _, ok := parseJavaMajorVersion(tc.out)
			if ok != tc.ok || major != tc.major {
				t.Fatalf("parseJavaMajorVersion(%q) = (%d, %v), want (%d, %v)", tc.out, major, ok, tc.major, tc.ok)
			}
		}

		root := t.TempDir()
		portableBin := filepath.Join(root, "portable", "bin")
		portableJava := filepath.Join(portableBin, javaExecutableName())
		homeDir := filepath.Join(root, "javahome")
		homeJava := filepath.Join(homeDir, "bin", javaExecutableName())
		pathDirOld := filepath.Join(root, "path_old")
		pathJavaOld := filepath.Join(pathDirOld, javaExecutableName())
		pathDirNew := filepath.Join(root, "path_new")
		pathJavaNew := filepath.Join(pathDirNew, javaExecutableName())

		for _, f := range []string{portableJava, homeJava, pathJavaOld, pathJavaNew} {
			mustWriteFile(t, f, "fake")
			if runtime.GOOS != "windows" {
				_ = os.Chmod(f, 0o755)
			}
		}
		pathEnv := pathDirOld + string(os.PathListSeparator) + pathDirNew

		versions := map[string]int{
			portableJava: 21,
			homeJava:     17,
			pathJavaOld:  11,
			pathJavaNew:  21,
		}
		probe := func(_ context.Context, exe string) (int, string, error) {
			for p, v := range versions {
				if samePathEntry(p, exe, runtime.GOOS == "windows") {
					return v, strconv.Itoa(v) + ".0.0", nil
				}
			}
			return 0, "", errors.New("unknown java")
		}

		// 1. Portable JRE >= 17 wins over JAVA_HOME and PATH.
		got, src, major, err := resolveJavaExecutable(t.Context(), mobileToolchain{JREBinDir: portableBin}, homeDir, pathEnv, probe)
		if err != nil || src != "portable-jre" || major != 21 || !samePathEntry(got, portableJava, runtime.GOOS == "windows") {
			t.Fatalf("portable priority = (%q, %q, %d, %v), want (%q, portable-jre, 21, nil)", got, src, major, err, portableJava)
		}

		// 2. JAVA_HOME >= 17 wins over PATH when portable JRE is absent.
		got, src, major, err = resolveJavaExecutable(t.Context(), mobileToolchain{}, homeDir, pathEnv, probe)
		if err != nil || src != "JAVA_HOME" || major != 17 || !samePathEntry(got, homeJava, runtime.GOOS == "windows") {
			t.Fatalf("JAVA_HOME priority = (%q, %q, %d, %v), want (%q, JAVA_HOME, 17, nil)", got, src, major, err, homeJava)
		}

		// 3. Old JAVA_HOME (Java 8) + old PATH[0] (Java 11) are skipped; PATH[1] (Java 21) is selected.
		versions[homeJava] = 8
		got, src, major, err = resolveJavaExecutable(t.Context(), mobileToolchain{}, homeDir, pathEnv, probe)
		if err != nil || src != "PATH" || major != 21 || !samePathEntry(got, pathJavaNew, runtime.GOOS == "windows") {
			t.Fatalf("skip Java 8/11 fallback = (%q, %q, %d, %v), want (%q, PATH, 21, nil)", got, src, major, err, pathJavaNew)
		}

		// 4. Error when only Java < 17 exists.
		versions[pathJavaNew] = 8
		if _, _, _, err = resolveJavaExecutable(t.Context(), mobileToolchain{}, homeDir, pathEnv, probe); err == nil {
			t.Fatal("expected error when all available Java runtimes are < 17")
		}
	})

	t.Run("resolve_java_skips_relative_path_entries", func(t *testing.T) {
		cwd := t.TempDir()
		t.Chdir(cwd)

		cwdJava := filepath.Join(cwd, javaExecutableName())
		relSubdir := filepath.Join("reljdk", "bin")
		relJava := filepath.Join(cwd, relSubdir, javaExecutableName())
		absBin := filepath.Join(t.TempDir(), "absjdk", "bin")
		absJava := filepath.Join(absBin, javaExecutableName())

		for _, f := range []string{cwdJava, relJava, absJava} {
			mustWriteFile(t, f, "fake")
			if runtime.GOOS != "windows" {
				_ = os.Chmod(f, 0o755)
			}
		}

		var probed []string
		probe := func(_ context.Context, exe string) (int, string, error) {
			probed = append(probed, exe)
			return 21, "21.0.1", nil
		}

		sep := string(os.PathListSeparator)
		relOnlyPath := strings.Join([]string{".", relSubdir, "." + string(filepath.Separator) + relSubdir}, sep)
		if got, src, major, err := resolveJavaExecutable(t.Context(), mobileToolchain{}, "", relOnlyPath, probe); err == nil {
			t.Fatalf("expected relative PATH entries to be skipped, got (%q, %q, %d)", got, src, major)
		}
		if len(probed) != 0 {
			t.Fatalf("relative PATH entries must never be probed, probed=%v", probed)
		}

		mixedPath := relOnlyPath + sep + absBin
		got, src, major, err := resolveJavaExecutable(t.Context(), mobileToolchain{}, "", mixedPath, probe)
		if err != nil || src != "PATH" || major != 21 || !samePathEntry(got, absJava, runtime.GOOS == "windows") {
			t.Fatalf("mixed PATH resolution = (%q, %q, %d, %v), want (%q, PATH, 21, nil)", got, src, major, err, absJava)
		}
		if len(probed) != 1 || !samePathEntry(probed[0], absJava, runtime.GOOS == "windows") {
			t.Fatalf("probed = %v, want only [%q]", probed, absJava)
		}
	})

	t.Run("build_fat_jar_command_flags", func(t *testing.T) {
		tc := mobileToolchain{JadxMCPJar: filepath.Join(t.TempDir(), pinnedJadxMCPJarFilename)}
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
				row, seedErr = s.seedJadxMCP(readyCtx, endpointURL)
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
	seeded, err := s.seedJadxMCP(t.Context(), endpoint)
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
	again, err := s2.seedJadxMCP(t.Context(), "http://127.0.0.1:19999/mcp")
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

	seeded, err := s.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp")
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
	if row, err := s2.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp"); err != nil || row != nil {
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

	seeded, err := s.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp")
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
	if row, err := s2.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp"); err != nil || row != nil {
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
	seeded, err := s.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp")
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
			row, err := s.seedJadxMCP(t.Context(), "http://127.0.0.1:18650/mcp")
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

func TestManagedJadxProbeRejectsRedirectsAndNonMCP2xx(t *testing.T) {
	realMCP := httptest.NewServer(http.HandlerFunc(fakeJadxMCPHandler))
	defer realMCP.Close()

	// 1. Valid Streamable HTTP JSON MCP endpoint -> true
	if !probeJadxMCPEndpoint(t.Context(), realMCP.URL+"/mcp") {
		t.Fatal("probeJadxMCPEndpoint rejected valid application/json MCP endpoint")
	}

	// 2. Valid Streamable HTTP text/event-stream MCP endpoint -> true
	sseMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "sse-probe-session")
		fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"jadx-headless-mcp\",\"version\":\"0.8.0\"}}}\n\n")
	}))
	defer sseMCP.Close()
	if !probeJadxMCPEndpoint(t.Context(), sseMCP.URL+"/mcp") {
		t.Fatal("probeJadxMCPEndpoint rejected valid text/event-stream MCP endpoint")
	}

	// 3. HTTP 302 redirect to a real MCP endpoint -> MUST return false
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, realMCP.URL+"/mcp", http.StatusFound)
	}))
	defer redirectSrv.Close()
	if probeJadxMCPEndpoint(t.Context(), redirectSrv.URL+"/mcp") {
		t.Fatal("probeJadxMCPEndpoint followed HTTP redirect instead of rejecting it")
	}

	// 4. Plain 200 HTML service -> MUST return false
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>unrelated local app</body></html>"))
	}))
	defer htmlSrv.Close()
	if probeJadxMCPEndpoint(t.Context(), htmlSrv.URL+"/mcp") {
		t.Fatal("probeJadxMCPEndpoint accepted unrelated 200 HTML server")
	}

	// 5. Plain 200 JSON (non-MCP), JSON-RPC error, wrong id, or empty result -> MUST return false
	for _, tc := range []struct {
		name string
		body string
	}{
		{"plain_json", `{"ok":true}`},
		{"rpc_error", `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`},
		{"wrong_id", `{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"x"}}}`},
		{"empty_result", `{"jsonrpc":"2.0","id":1,"result":{}}`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(tc.body))
		}))
		if probeJadxMCPEndpoint(t.Context(), srv.URL+"/mcp") {
			srv.Close()
			t.Fatalf("probeJadxMCPEndpoint accepted invalid MCP body (%s): %s", tc.name, tc.body)
		}
		srv.Close()
	}

	// 6. Loop against an unrelated 200 HTML service must NOT treat it as reusable or invoke OnReady.
	parsed, err := url.Parse(htmlSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil {
		t.Fatal(err)
	}
	var readyCalled atomic.Bool
	runManagedJadxLoop(t.Context(), managedJadxOptions{
		Port:         port,
		ReadyTimeout: 2 * time.Second,
		PollInterval: 50 * time.Millisecond,
		BuildCmd: func(int) (*exec.Cmd, string, error) {
			return nil, "", errors.New("simulated skip")
		},
		Probe: probeJadxMCPEndpoint,
		OnReady: func(context.Context, string, int) {
			readyCalled.Store(true)
		},
	})
	if readyCalled.Load() {
		t.Fatal("OnReady must not be called for unrelated 2xx HTTP server")
	}
}

func TestManagedJadxCancelTerminatesDuringBlockedOnReadyAndSetsWaitDelay(t *testing.T) {
	port := reserveLoopbackPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var observedCmd *exec.Cmd
	inOnReady := make(chan struct{})
	releaseOnReady := make(chan struct{})
	loopDone := make(chan struct{})

	go func() {
		defer close(loopDone)
		runManagedJadxLoop(ctx, managedJadxOptions{
			Port:         port,
			ReadyTimeout: 10 * time.Second,
			PollInterval: 50 * time.Millisecond,
			BuildCmd: func(p int) (*exec.Cmd, string, error) {
				cmd := buildManagedJadxHelperCmd(t, p, "mcp", 0)
				observedCmd = cmd
				return cmd, "test-helper", nil
			},
			Probe: probeJadxMCPEndpoint,
			OnReady: func(_ context.Context, _ string, _ int) {
				close(inOnReady)
				<-releaseOnReady
			},
		})
	}()

	select {
	case <-inOnReady:
	case <-loopDone:
		t.Fatal("loop exited before OnReady")
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for OnReady")
	}

	if observedCmd == nil || observedCmd.WaitDelay <= 0 {
		close(releaseOnReady)
		t.Fatalf("expected Cmd.WaitDelay > 0, got %v", observedCmd)
	}

	// Cancel ctx WHILE OnReady is still blocked: the independent ctx.Done() watcher
	// must immediately terminate the child and release its port before OnReady returns.
	cancel()
	assertPortAvailable(t, port)

	close(releaseOnReady)
	select {
	case <-loopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("runManagedJadxLoop did not exit after OnReady unblocked")
	}
}

func TestManagedJadxSeedHonorsContextTimeoutOnAdvisoryLock(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	// Hold jadxMCPSeedLockID on a separate session-pinned connection so seedJadxMCP blocks on pg_advisory_xact_lock.
	lockConn, err := m.pg.Conn(t.Context())
	if err != nil {
		t.Fatalf("acquire lock conn: %v", err)
	}
	defer lockConn.Close()
	if _, err := lockConn.ExecContext(t.Context(), `SELECT pg_advisory_lock($1)`, jadxMCPSeedLockID); err != nil {
		t.Fatalf("pg_advisory_lock: %v", err)
	}
	defer func() {
		_, _ = lockConn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, jadxMCPSeedLockID)
	}()

	shortCtx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	row, err := s.seedJadxMCP(shortCtx, "http://127.0.0.1:18650/mcp")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error while advisory lock is held, got row=%+v", row)
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(strings.ToLower(err.Error()), "cancel") && !strings.Contains(strings.ToLower(err.Error()), "deadline") {
		t.Fatalf("unexpected error from blocked seedJadxMCP: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("seedJadxMCP took %v to cancel on held advisory lock", elapsed)
	}
}
