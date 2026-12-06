package server

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// mcpDialPolicy controls per-run MCP proxy injection and strict-scope exemptions.
type mcpDialPolicy struct {
	ProxyAddr  string
	CACertPath string
	Strict     bool
	JadxURL    string // managed local loopback jadx-mcp URL (exempted from TaskGate)
}

func isManagedJadxLoopback(m *db.MCPServer, managedURL string) bool {
	if m == nil || m.Transport != "http" || m.Name != jadxMCPName {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(m.URL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.WithZone("").Unmap().IsLoopback() {
		return false
	}
	if strings.TrimSpace(managedURL) == "" {
		managedURL = jadxMCPEndpointURL(resolveManagedJadxPort())
	}
	mu, err := url.Parse(strings.TrimSpace(managedURL))
	if err != nil {
		return false
	}
	return mcphttp.SameHTTPOrigin(u, mu)
}

func isBrowserMCP(m *db.MCPServer) bool {
	if m == nil {
		return false
	}
	if m.Name == browserMCPName {
		return true
	}
	check := func(s string) bool {
		low := strings.ToLower(s)
		return strings.Contains(low, "@playwright/mcp") ||
			strings.Contains(low, "playwright-mcp") ||
			strings.Contains(low, "puppeteer") ||
			strings.Contains(low, "chrome-devtools-mcp")
	}
	if check(m.Command) {
		return true
	}
	for _, a := range jsonStrSlice(m.Args) {
		if check(a) {
			return true
		}
	}
	return false
}

func isPlaywrightMCP(m *db.MCPServer) bool {
	if m == nil {
		return false
	}
	if m.Name == browserMCPName {
		return true
	}
	if strings.Contains(strings.ToLower(m.Command), "playwright") {
		return true
	}
	for _, a := range jsonStrSlice(m.Args) {
		if strings.Contains(strings.ToLower(a), "playwright") {
			return true
		}
	}
	return false
}

func hasIgnoreHTTPSErrorsFlag(args []string) bool {
	for _, a := range args {
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "--ignore-https-errors" ||
			low == "--no-ignore-https-errors" ||
			strings.HasPrefix(low, "--ignore-https-errors=") {
			return true
		}
	}
	return false
}

// prepareStrictStdioMCP builds an in-memory copy of args, user env, and forced
// proxy env for a strict-scope stdio MCP without mutating m or the database.
func prepareStrictStdioMCP(m *db.MCPServer, dp mcpDialPolicy) (args []string, userEnv map[string]string, forceEnv []string) {
	args = append([]string(nil), jsonStrSlice(m.Args)...)
	userEnv = map[string]string{}
	for k, v := range jsonStrMap(m.Env) {
		userEnv[k] = v
	}
	if isBrowserMCP(m) {
		args = stripProxyArgs(args)
		args = append(args, "--proxy-server", dp.ProxyAddr)
		if isPlaywrightMCP(m) && !hasIgnoreHTTPSErrorsFlag(args) {
			args = append(args, "--ignore-https-errors")
		}
	}
	forceEnv = agent.ProxyEnv(dp.ProxyAddr, dp.CACertPath, true)
	return args, userEnv, forceEnv
}

// connectMCP dials one MCP server per its transport (non-strict path). Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	return connectMCPWithPolicy(ctx, m, mcpDialPolicy{})
}

// connectMCPWithPolicy dials one MCP server honoring strict-scope isolation:
//   - managed loopback jadx-mcp (HTTP): direct loopback (transport.Proxy = nil), TLS preserved;
//   - stdio / browser MCP: in-memory proxy env override (clears NO_PROXY, deduped on Windows)
//     plus dynamic --proxy-server (and --ignore-https-errors for Playwright) without mutating DB;
//   - remote HTTP / SSE MCP: rejected in strict mode unless AllowInStrictScope is true.
func connectMCPWithPolicy(ctx context.Context, m *db.MCPServer, dp mcpDialPolicy) (mcpClient, error) {
	timeout := time.Duration(m.TimeoutSeconds) * time.Second
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio 传输缺少命令")
		}
		if dp.Strict {
			if strings.TrimSpace(dp.ProxyAddr) == "" {
				return nil, fmt.Errorf("严格范围门禁代理不可用，已拒绝启动 stdio MCP %q", m.Name)
			}
			args, userEnv, forceEnv := prepareStrictStdioMCP(m, dp)
			return mcphttp.NewStdioWithForcedEnv(ctx, m.Name, m.Command, userEnv, forceEnv, timeout, args...)
		}
		return mcphttp.NewStdioWithTimeout(ctx, m.Name, m.Command, jsonStrMap(m.Env), timeout, jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http 传输缺少 URL")
		}
		if dp.Strict {
			if isManagedJadxLoopback(m, dp.JadxURL) {
				return mcphttp.NewWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), mcphttp.ClientOptions{
					Insecure:       m.Insecure,
					DirectLoopback: true,
					Timeout:        timeout,
				})
			}
			if !m.AllowInStrictScope {
				return nil, fmt.Errorf("严格范围模式下拒绝连接远端 HTTP MCP %q：远端 MCP 不受本机范围门禁约束（如需放行请开启 allow_in_strict_scope）", m.Name)
			}
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.NewWithTimeout(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, timeout)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse 传输缺少 URL")
		}
		if dp.Strict && !m.AllowInStrictScope {
			return nil, fmt.Errorf("严格范围模式下拒绝连接远端 SSE MCP %q：远端 MCP 不受本机范围门禁约束（如需放行请开启 allow_in_strict_scope）", m.Name)
		}
		return mcphttp.NewSSEWithTimeout(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, timeout)
	default:
		return nil, fmt.Errorf("未知传输方式 %q", m.Transport)
	}
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return externalToolError("连接 MCP 失败", err)
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return externalToolError("获取 MCP 工具列表失败", err)
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s 发现 %d 个工具并已缓存", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	if s.ctx.Err() != nil {
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 启动自动发现: 读取列表失败: %v", err)
		return
	}
	for _, m := range servers {
		if s.ctx.Err() != nil {
			return
		}
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] 启动自动发现 %s 失败: %v", m.Name, err)
		}
		cancel()
	}
}
