package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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

	jadxMCPMinJavaMajor      = 17
	pinnedJadxSubdir         = "jadx"
	pinnedJRESubdir          = "jre"
	pinnedJadxMCPSubdir      = "jadx-headless-mcp"
	pinnedJadxMCPJarFilename = "jadx-headless-mcp-0.8.0-all.jar"

	jadxMCPReadyTimeout     = 30 * time.Second
	jadxMCPPollInterval     = 250 * time.Millisecond
	jadxMCPProbeTimeout     = 2 * time.Second
	jadxMCPSeedTimeout      = 10 * time.Second
	jadxMCPDiscoverTimeout  = 10 * time.Second
	jadxMCPWaitDelay        = 3 * time.Second
	jadxMCPJavaProbeTimeout = 10 * time.Second
	jadxMCPMaxProbeBody     = 64 << 10
)

const jadxMCPProbeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"artex-probe","version":"1.0"}}}`

var (
	processPathMu       sync.Mutex
	javaQuotedVersionRe = regexp.MustCompile(`version\s+"(\d+)(?:\.(\d+))?([^"]*)"`)
	javaBareVersionRe   = regexp.MustCompile(`(?i)(?:openjdk|java)\s+(\d+)(?:\.(\d+))?`)
)

// mobileToolchainManifest pins the exact subdirectories, JAR filename, and
// minimum Java major version accepted under <dataDir>/tools/mobile/.
type mobileToolchainManifest struct {
	MinJavaMajor    int
	DefaultPort     int
	JadxSubdir      string
	JRESubdir       string
	JadxMCPSubdir   string
	JadxMCPFilename string
}

func defaultMobileToolchainManifest() mobileToolchainManifest {
	return mobileToolchainManifest{
		MinJavaMajor:    jadxMCPMinJavaMajor,
		DefaultPort:     defaultJadxMCPPort,
		JadxSubdir:      pinnedJadxSubdir,
		JRESubdir:       pinnedJRESubdir,
		JadxMCPSubdir:   pinnedJadxMCPSubdir,
		JadxMCPFilename: pinnedJadxMCPJarFilename,
	}
}

func (m mobileToolchainManifest) normalized() (mobileToolchainManifest, error) {
	if m.MinJavaMajor <= 0 {
		m.MinJavaMajor = jadxMCPMinJavaMajor
	}
	if m.DefaultPort <= 0 || m.DefaultPort > 65535 {
		m.DefaultPort = defaultJadxMCPPort
	}
	if m.JadxSubdir == "" {
		m.JadxSubdir = pinnedJadxSubdir
	}
	if m.JRESubdir == "" {
		m.JRESubdir = pinnedJRESubdir
	}
	if m.JadxMCPSubdir == "" {
		m.JadxMCPSubdir = pinnedJadxMCPSubdir
	}
	if m.JadxMCPFilename == "" {
		m.JadxMCPFilename = pinnedJadxMCPJarFilename
	}
	for _, seg := range []string{m.JadxSubdir, m.JRESubdir, m.JadxMCPSubdir, m.JadxMCPFilename} {
		if !isSafeSinglePathSegment(seg) {
			return mobileToolchainManifest{}, fmt.Errorf("invalid mobile manifest path segment: %q", seg)
		}
	}
	if !strings.HasSuffix(strings.ToLower(m.JadxMCPFilename), ".jar") {
		return mobileToolchainManifest{}, fmt.Errorf("invalid mobile manifest jadx-headless-mcp filename: %q", m.JadxMCPFilename)
	}
	return m, nil
}

func loadMobileToolchainManifest(manifestPath string) (mobileToolchainManifest, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return mobileToolchainManifest{}, err
	}
	var doc struct {
		MinJavaMajor   int `json:"min_java_major"`
		DefaultMCPPort int `json:"default_mcp_port"`
		Tools          struct {
			Jadx struct {
				InstallSubdir string `json:"install_subdir"`
			} `json:"jadx"`
			JadxHeadlessMCP struct {
				Filename      string `json:"filename"`
				InstallSubdir string `json:"install_subdir"`
			} `json:"jadx_headless_mcp"`
			JREWindowsX64 struct {
				InstallSubdir string `json:"install_subdir"`
			} `json:"jre_windows_x64"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return mobileToolchainManifest{}, err
	}
	m := mobileToolchainManifest{
		MinJavaMajor:    doc.MinJavaMajor,
		DefaultPort:     doc.DefaultMCPPort,
		JadxSubdir:      strings.TrimSpace(doc.Tools.Jadx.InstallSubdir),
		JRESubdir:       strings.TrimSpace(doc.Tools.JREWindowsX64.InstallSubdir),
		JadxMCPSubdir:   strings.TrimSpace(doc.Tools.JadxHeadlessMCP.InstallSubdir),
		JadxMCPFilename: strings.TrimSpace(doc.Tools.JadxHeadlessMCP.Filename),
	}
	return m.normalized()
}

func loadMobileManifestNearDataDir(absDataDir string) mobileToolchainManifest {
	def := defaultMobileToolchainManifest()
	parentDir := filepath.Dir(absDataDir)
	if parentDir == "" || parentDir == absDataDir {
		return def
	}
	evalParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return def
	}
	manifestPath, info, ok := containedPathUnderRoot(parentDir, evalParent, "tools", "mobile", "manifest.json")
	if !ok || !info.Mode().IsRegular() {
		return def
	}
	loaded, err := loadMobileToolchainManifest(manifestPath)
	if err != nil {
		log.Printf("[mobile-tools] 忽略无效清单 %s，使用内置固定清单: %v", manifestPath, err)
		return def
	}
	return loaded
}

// mobileToolchain describes optional locally installed mobile decompilation
// binaries strictly under <dataDir>/tools/mobile/ (or an explicit root).
type mobileToolchain struct {
	RootDir      string
	JadxBinDir   string
	JREBinDir    string
	JadxMCPJar   string
	MinJavaMajor int
}

func (tc mobileToolchain) HasAny() bool {
	return tc.JadxBinDir != "" || tc.JREBinDir != "" || tc.HasJadxMCP()
}

func (tc mobileToolchain) HasJadxMCP() bool {
	return tc.JadxMCPJar != ""
}

// discoverMobileToolchain inspects ONLY <dataDir>/tools/mobile using pinned
// manifest filenames and strict non-symlink containment checks. It never scans
// unknown working directories, never follows escaping links, and never picks
// arbitrary .jar files.
func discoverMobileToolchain(dataDir string) mobileToolchain {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return mobileToolchain{}
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return mobileToolchain{}
	}
	evalDataDir, err := filepath.EvalSymlinks(absDataDir)
	if err != nil {
		return mobileToolchain{}
	}
	mobileRoot, info, ok := containedPathUnderRoot(absDataDir, evalDataDir, "tools", "mobile")
	if !ok || !info.IsDir() {
		return mobileToolchain{}
	}
	manifest := loadMobileManifestNearDataDir(absDataDir)
	return discoverMobileToolchainAtRoot(mobileRoot, manifest)
}

// discoverMobileToolchainAtRoot discovers pinned mobile tools strictly within
// an explicit mobileRoot directory without following symlinks/junctions or
// globbing arbitrary JAR files.
func discoverMobileToolchainAtRoot(mobileRoot string, manifest mobileToolchainManifest) mobileToolchain {
	mobileRoot = strings.TrimSpace(mobileRoot)
	if mobileRoot == "" {
		return mobileToolchain{}
	}
	normManifest, err := manifest.normalized()
	if err != nil {
		return mobileToolchain{}
	}
	absRoot, err := filepath.Abs(mobileRoot)
	if err != nil {
		return mobileToolchain{}
	}
	rootInfo, err := os.Lstat(absRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return mobileToolchain{}
	}
	evalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return mobileToolchain{}
	}

	var tc mobileToolchain
	if jadxBin, info, ok := containedPathUnderRoot(absRoot, evalRoot, normManifest.JadxSubdir, "bin"); ok && info.IsDir() {
		tc.JadxBinDir = jadxBin
	}
	if jreBin, binInfo, ok := containedPathUnderRoot(absRoot, evalRoot, normManifest.JRESubdir, "bin"); ok && binInfo.IsDir() {
		if _, exeInfo, exeOK := containedPathUnderRoot(absRoot, evalRoot, normManifest.JRESubdir, "bin", javaExecutableName()); exeOK && exeInfo.Mode().IsRegular() {
			tc.JREBinDir = jreBin
		}
	}
	if jarPath, jarInfo, ok := containedPathUnderRoot(absRoot, evalRoot, normManifest.JadxMCPSubdir, normManifest.JadxMCPFilename); ok && jarInfo.Mode().IsRegular() {
		tc.JadxMCPJar = jarPath
	}

	if tc.HasAny() {
		tc.RootDir = absRoot
		tc.MinJavaMajor = normManifest.MinJavaMajor
	}
	return tc
}

func isSafeSinglePathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if strings.ContainsAny(seg, `/\:`) {
		return false
	}
	return true
}

// containedPathUnderRoot validates every path segment under absRoot using
// os.Lstat (rejecting symlinks and Windows junctions/reparse points) and
// confirms via filepath.EvalSymlinks that the resolved target stays inside
// evalRoot at the exact expected relative path.
func containedPathUnderRoot(absRoot, evalRoot string, segments ...string) (string, os.FileInfo, bool) {
	if absRoot == "" || evalRoot == "" || len(segments) == 0 {
		return "", nil, false
	}
	cur := absRoot
	var lastInfo os.FileInfo
	for _, seg := range segments {
		if !isSafeSinglePathSegment(seg) {
			return "", nil, false
		}
		next := filepath.Join(cur, seg)
		rel, err := filepath.Rel(cur, filepath.Clean(next))
		if err != nil || rel != seg {
			return "", nil, false
		}
		linfo, err := os.Lstat(next)
		if err != nil {
			return "", nil, false
		}
		if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", nil, false
		}
		cur = next
		lastInfo = linfo
	}
	evalTarget, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", nil, false
	}
	expectedRel := filepath.Join(segments...)
	evalRel, err := filepath.Rel(evalRoot, evalTarget)
	if err != nil || evalRel == "." || evalRel == ".." ||
		strings.HasPrefix(evalRel, ".."+string(filepath.Separator)) ||
		!samePathEntry(evalRel, expectedRel, runtime.GOOS == "windows") {
		return "", nil, false
	}
	return cur, lastInfo, true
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

func isExecutableCandidate(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return false
	}
	return true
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

// parseJavaMajorVersion mirrors local-bash/setup-mobile.ps1's version parsing:
// "1.8.0_391" -> 8, "17.0.10" -> 17, "21.0.13.1" -> 21.
func parseJavaMajorVersion(output string) (major int, rawVersion string, ok bool) {
	if m := javaQuotedVersionRe.FindStringSubmatch(output); m != nil {
		first, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, "", false
		}
		second := 0
		if m[2] != "" {
			second, _ = strconv.Atoi(m[2])
		}
		major = first
		if first == 1 {
			major = second
		}
		raw := m[1]
		if m[2] != "" {
			raw += "." + m[2]
		}
		raw += m[3]
		return major, raw, major > 0
	}
	if m := javaBareVersionRe.FindStringSubmatch(output); m != nil {
		first, err := strconv.Atoi(m[1])
		if err != nil {
			return 0, "", false
		}
		second := 0
		if m[2] != "" {
			second, _ = strconv.Atoi(m[2])
		}
		major = first
		if first == 1 {
			major = second
		}
		raw := m[1]
		if m[2] != "" {
			raw += "." + m[2]
		}
		return major, raw, major > 0
	}
	return 0, "", false
}

type javaVersionProbe func(ctx context.Context, exePath string) (major int, rawVersion string, err error)

func probeJavaVersion(ctx context.Context, exePath string) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, jadxMCPJavaProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, exePath, "-version")
	hideConsoleWindow(cmd)
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, "", fmt.Errorf("run %s -version: %w", exePath, err)
	}
	major, rawVer, ok := parseJavaMajorVersion(string(out))
	if !ok {
		return 0, "", fmt.Errorf("unrecognized java -version output from %s", exePath)
	}
	return major, rawVer, nil
}

// resolveJavaExecutable locates a Java >= minMajor (default 17) executable
// strictly in order, aligned with local-bash/setup-mobile.ps1:
//  1. <dataDir>/tools/mobile/jre
//  2. JAVA_HOME
//  3. PATH (checking every matching entry in order)
func resolveJavaExecutable(
	ctx context.Context,
	tc mobileToolchain,
	javaHome string,
	pathEnv string,
	probe javaVersionProbe,
) (exePath, source string, major int, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if probe == nil {
		probe = probeJavaVersion
	}
	minMajor := tc.MinJavaMajor
	if minMajor <= 0 {
		minMajor = jadxMCPMinJavaMajor
	}

	exeName := javaExecutableName()
	caseInsensitive := runtime.GOOS == "windows"

	type candidate struct {
		path   string
		source string
	}
	var candidates []candidate
	var seen []string
	addCandidate := func(p, src string) {
		p = normalizePathEntry(p)
		if p == "" {
			return
		}
		if abs, absErr := filepath.Abs(p); absErr == nil {
			p = abs
		}
		for _, prev := range seen {
			if samePathEntry(prev, p, caseInsensitive) {
				return
			}
		}
		seen = append(seen, p)
		candidates = append(candidates, candidate{path: p, source: src})
	}

	// 1. Portable JRE under <dataDir>/tools/mobile/jre (preferring contained non-symlink binary).
	if tc.JREBinDir != "" {
		cand := filepath.Join(tc.JREBinDir, exeName)
		if linfo, statErr := os.Lstat(cand); statErr == nil &&
			linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 &&
			linfo.Mode().IsRegular() &&
			(runtime.GOOS == "windows" || linfo.Mode()&0o111 != 0) {
			addCandidate(cand, "portable-jre")
		}
	}

	// 2. JAVA_HOME
	if h := strings.TrimSpace(javaHome); h != "" {
		cand := filepath.Join(h, "bin", exeName)
		if isExecutableCandidate(cand) {
			addCandidate(cand, "JAVA_HOME")
		}
	}

	// 3. PATH (inspect all absolute entries in order so an older Java early in PATH
	// does not mask Java 17+, and skip relative entries to prevent CWD hijacking)
	for _, dir := range filepath.SplitList(pathEnv) {
		dir = strings.TrimSpace(dir)
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		cand := filepath.Join(dir, exeName)
		if isExecutableCandidate(cand) {
			addCandidate(cand, "PATH")
		}
	}

	var rejected []string
	for _, cand := range candidates {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", "", 0, ctxErr
		}
		verMajor, rawVer, probeErr := probe(ctx, cand.path)
		if probeErr != nil {
			rejected = append(rejected, fmt.Sprintf("%s(%s: %v)", cand.source, cand.path, probeErr))
			continue
		}
		if verMajor < minMajor {
			log.Printf("[jadx-mcp] 跳过低于 Java %d 的运行时: %s (%s, version=%s)", minMajor, cand.source, cand.path, rawVer)
			rejected = append(rejected, fmt.Sprintf("%s(%s: version %s < %d)", cand.source, cand.path, rawVer, minMajor))
			continue
		}
		return cand.path, cand.source, verMajor, nil
	}

	if len(rejected) > 0 {
		return "", "", 0, fmt.Errorf("未找到满足 Java %d+ 的运行时（已跳过: %s）", minMajor, strings.Join(rejected, "; "))
	}
	return "", "", 0, fmt.Errorf("未找到满足 Java %d+ 的 java 可执行文件（已依次检查 portable JRE、JAVA_HOME、PATH）", minMajor)
}

func buildJadxMCPCommand(javaPath string, tc mobileToolchain, port int) (*exec.Cmd, error) {
	if strings.TrimSpace(javaPath) == "" {
		return nil, errors.New("java path is empty")
	}
	if strings.TrimSpace(tc.JadxMCPJar) == "" {
		return nil, errors.New("jadx-headless-mcp pinned jar artifact missing")
	}
	args := []string{
		"-Xms128M",
		"-XX:MaxRAMPercentage=60.0",
		"-Dorg.slf4j.simpleLogger.logFile=System.err",
		"-Dorg.slf4j.simpleLogger.defaultLogLevel=warn",
		"-Dorg.slf4j.simpleLogger.showDateTime=false",
		"-Dorg.slf4j.simpleLogger.showThreadName=false",
		"-Dorg.slf4j.simpleLogger.levelInBrackets=true",
		"-jar", tc.JadxMCPJar,
		"--transport", "http",
		"--host", jadxMCPHost,
		"--port", strconv.Itoa(port),
		"--path", jadxMCPPath,
	}
	return exec.Command(javaPath, args...), nil
}

// isValidMCPInitializeJSON checks that raw is a JSON-RPC 2.0 success response
// to our id=1 MCP initialize probe, carrying protocolVersion, capabilities, and
// serverInfo.name so unrelated 2xx HTTP services are rejected.
func isValidMCPInitializeJSON(raw []byte) bool {
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return false
	}
	if env.JSONRPC != "2.0" {
		return false
	}
	if errTrim := bytes.TrimSpace(env.Error); len(errTrim) > 0 && !bytes.Equal(errTrim, []byte("null")) {
		return false
	}
	if !bytes.Equal(bytes.TrimSpace(env.ID), []byte("1")) {
		return false
	}
	var res struct {
		ProtocolVersion string          `json:"protocolVersion"`
		Capabilities    json.RawMessage `json:"capabilities"`
		ServerInfo      *struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		return false
	}
	if strings.TrimSpace(res.ProtocolVersion) == "" {
		return false
	}
	capTrim := bytes.TrimSpace(res.Capabilities)
	if len(capTrim) == 0 || capTrim[0] != '{' {
		return false
	}
	if res.ServerInfo == nil || strings.TrimSpace(res.ServerInfo.Name) == "" {
		return false
	}
	return true
}

func validMCPInitializeResponse(contentType string, body io.Reader) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	limited := io.LimitReader(body, jadxMCPMaxProbeBody)
	switch strings.ToLower(mediaType) {
	case "application/json":
		raw, err := io.ReadAll(limited)
		if err != nil {
			return false
		}
		return isValidMCPInitializeJSON(raw)
	case "text/event-stream":
		scanner := bufio.NewScanner(limited)
		scanner.Buffer(make([]byte, 0, 8*1024), jadxMCPMaxProbeBody)
		var event string
		var data strings.Builder
		checkFrame := func() bool {
			if data.Len() == 0 {
				return false
			}
			if event != "" && event != "message" {
				return false
			}
			return isValidMCPInitializeJSON([]byte(strings.TrimSuffix(data.String(), "\n")))
		}
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if checkFrame() {
					return true
				}
				event = ""
				data.Reset()
				continue
			}
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				event = value
			case "data":
				data.WriteString(value)
				data.WriteByte('\n')
			}
		}
		return checkFrame()
	default:
		return false
	}
}

// probeJadxMCPEndpoint checks whether a live Streamable HTTP MCP server is
// serving endpointURL on loopback, bypassing any configured HTTP_PROXY,
// forbidding HTTP redirects, and verifying the response body is a genuine
// MCP initialize result (not an unrelated 2xx service).
func probeJadxMCPEndpoint(ctx context.Context, endpointURL string) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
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
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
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
	valid := false
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		valid = validMCPInitializeResponse(resp.Header.Get("Content-Type"), resp.Body)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	if !valid {
		return false
	}

	// Best-effort close of the probe session so repeated probes never leak state.
	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" && ctx.Err() == nil {
		delCtx, delCancel := context.WithTimeout(ctx, time.Second)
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
// installed under <dataDir>/tools/mobile. Called outside m.serversMu; uses
// beginWork/workWG so concurrent Close() always drains it cleanly.
func (s *Server) startManagedJadx(dataDir string) {
	if s == nil || !s.beginWork() {
		return
	}
	if dataDir == "" && s.m != nil {
		dataDir = s.m.dir
	}
	tc := discoverMobileToolchain(dataDir)
	if !tc.HasAny() {
		s.workWG.Done()
		return
	}

	if added := prependProcessPath(tc.JadxBinDir, tc.JREBinDir); len(added) > 0 {
		log.Printf("[mobile-tools] 已前置加入进程 PATH: %s", strings.Join(added, string(os.PathListSeparator)))
	}

	if !tc.HasJadxMCP() {
		s.workWG.Done()
		return
	}

	port := resolveManagedJadxPort()
	go func() {
		defer s.workWG.Done()
		s.runManagedJadx(s.ctx, tc, port)
	}()
}

func (s *Server) runManagedJadx(ctx context.Context, tc mobileToolchain, port int) {
	runManagedJadxLoop(ctx, managedJadxOptions{
		Port:         port,
		ReadyTimeout: jadxMCPReadyTimeout,
		PollInterval: jadxMCPPollInterval,
		BuildCmd: func(p int) (*exec.Cmd, string, error) {
			javaPath, source, major, err := resolveJavaExecutable(ctx, tc, os.Getenv("JAVA_HOME"), os.Getenv("PATH"), probeJavaVersion)
			if err != nil {
				return nil, "", err
			}
			cmd, err := buildJadxMCPCommand(javaPath, tc, p)
			if err != nil {
				return nil, "", err
			}
			return cmd, fmt.Sprintf("%s Java %d (%s)", source, major, javaPath), nil
		},
		Probe: probeJadxMCPEndpoint,
		OnReady: func(readyCtx context.Context, endpointURL string, _ int) {
			seeded, err := s.seedJadxMCP(readyCtx, endpointURL)
			if err != nil {
				if readyCtx.Err() == nil {
					log.Printf("[jadx-mcp] 自动播种 MCP 配置失败: %v", err)
				}
				return
			}
			if seeded != nil {
				log.Printf("[jadx-mcp] 已一次性自动播种 MCP: name=%s transport=%s url=%s timeout_seconds=%d",
					seeded.Name, seeded.Transport, seeded.URL, seeded.TimeoutSeconds)
				discoverCtx, cancel := context.WithTimeout(readyCtx, jadxMCPDiscoverTimeout)
				defer cancel()
				if err := s.discoverAndCacheMCP(discoverCtx, seeded); err != nil {
					if readyCtx.Err() == nil {
						log.Printf("[jadx-mcp] 首次工具发现失败: %v", err)
					}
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
// down the child process (reacting independently to ctx.Done() and bounding
// pipe teardown via Cmd.WaitDelay) when ctx is cancelled.
func runManagedJadxLoop(ctx context.Context, opts managedJadxOptions) {
	if ctx == nil {
		ctx = context.Background()
	}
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

	// 1. Reuse an already-running local jadx-headless-mcp server if verified as a genuine MCP endpoint.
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
	if ctx.Err() != nil {
		return
	}

	stderrTail := newBoundedTailBuffer(4096)
	cmd.Stdout = io.Discard
	cmd.Stderr = stderrTail
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = jadxMCPWaitDelay
	}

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

	// Independently react to ctx.Done() so the Windows Job Object / Unix process
	// group is terminated immediately even if probe() or OnReady() is in flight.
	stopCtxWatch := context.AfterFunc(ctx, func() {
		_ = proc.Terminate(waitCh)
	})

	var stopOnce sync.Once
	stopChild := func() {
		stopOnce.Do(func() {
			stopCtxWatch()
			select {
			case <-waitCh:
				_ = proc.Close()
				return
			default:
			}
			_ = proc.Terminate(waitCh)
			<-waitCh
			_ = proc.Close()
		})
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
		stopChild()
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
// (`jadx_mcp_seed_v1`). Uses a short-timeout derived context so shutdown never
// blocks on DB or advisory lock contention. User edits or deletion survive
// restarts; a pre-existing `jadx` row is kept untouched while recording the
// one-shot seed flag.
func (s *Server) seedJadxMCP(ctx context.Context, endpointURL string) (*db.MCPServer, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	endpointURL = strings.TrimSpace(endpointURL)
	if endpointURL == "" {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	seedCtx, cancel := context.WithTimeout(ctx, jadxMCPSeedTimeout)
	defer cancel()

	tx, err := s.m.pg.BeginTx(seedCtx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err = tx.ExecContext(seedCtx, `SELECT pg_advisory_xact_lock($1)`, jadxMCPSeedLockID); err != nil {
		return nil, err
	}

	var done string
	err = tx.QueryRowContext(seedCtx, `SELECT value FROM settings WHERE key=$1`, jadxMCPSeedFlag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if done == "true" {
		return nil, nil
	}

	var id int64
	err = tx.QueryRowContext(seedCtx, `INSERT INTO mcp_servers(name, transport, args, env, url, enabled, insecure, timeout_seconds)
	VALUES ($1, $2, '[]', '{}', $3, true, false, $4)
	ON CONFLICT (name) DO NOTHING
	RETURNING id`,
		jadxMCPName, jadxMCPTransport, endpointURL, jadxMCPTimeoutSeconds).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	if _, err = tx.ExecContext(seedCtx, `INSERT INTO settings(key, value) VALUES ($1, 'true')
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
