package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	actool "github.com/Autumn-27/norma/tool"
	"gopkg.in/yaml.v3"
)

// 平台操作工具(给内置 Auto agent 用):建/改 skill、自定义工具、MCP。都是 host 工具,
// seed 进 tools 表、默认绑定 auto,经 hostTools 注入。复用现有 db/文件系统逻辑。

func (s *Server) platformTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolCreateSkill(),
		s.toolUpdateSkillFile(),
		s.toolCreateCustomTool(),
		s.toolUpdateCustomTool(),
		s.toolCreateMCP(),
		s.toolUpdateMCP(),
		s.toolDeleteAssetsByHost(),
	}
}

// platformToolKeys are the tool keys the Auto agent gets bound by default.
var platformToolKeys = []string{
	"create_skill", "update_skill_file",
	"create_custom_tool", "update_custom_tool",
	"create_mcp", "update_mcp",
	"delete_assets_by_host",
}

// ---- assets ----

// toolDeleteAssetsByHost hard-deletes every asset tied to one host (exact match).
// Platform-level (not a per-task tool): operates on the global, cross-task asset库.
func (s *Server) toolDeleteAssetsByHost() actool.CoreTool {
	return wrTool("delete_assets_by_host",
		"按 host 精确删除资产：删掉该 host 的域名/子域名，以及其下的服务(service)、接口(endpoint)。\n"+
			"host 完全匹配(小写、去空格)，不是模糊/通配。\n"+
			"传根域名(如 example.com)会连带删除它的子域名及其服务/接口；传子域名(如 a.example.com)或 IP 只删该 host 自身及其服务/接口。\n"+
			"⚠️ 硬删除、作用于全局资产库(跨任务共享)、不可撤销。",
		objSchema(map[string]any{
			"host": strParam("要删除的 host：域名/子域名/IP。完全匹配，如 example.com 或 a.example.com 或 1.2.3.4"),
		}, "host"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			as := s.assetStore()
			if as == nil {
				return actool.Errorf("资产库未初始化"), nil
			}
			var a struct {
				Host string `json:"host"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host 不能为空"), nil
			}
			counts, err := as.DeleteByHost(a.Host)
			if err != nil {
				return actool.Errorf("删除失败: " + err.Error()), nil
			}
			var total int64
			for _, n := range counts {
				total += n
			}
			return jsonResult(map[string]any{
				"host":            a.Host,
				"deleted":         total,
				"deleted_by_type": counts,
			})
		})
}

// ---- skills ----

func (s *Server) toolCreateSkill() actool.CoreTool {
	return wrTool("create_skill",
		"创建一个新 skill(写 SKILL.md，agentskills.io 规范)。name 小写字母/数字/连字符。",
		objSchema(map[string]any{
			"name":         strParam("skill 名(小写字母开头，字母/数字/连字符)"),
			"description":  strParam("skill 描述(必填，说明它做什么/何时用)"),
			"instructions": strParam("Markdown 正文说明(可选)"),
		}, "name", "description"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, Description, Instructions string }
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !validSkillName(a.Name) {
				return actool.Errorf("skill 名不合法(小写字母开头，仅字母/数字/连字符，≤64)"), nil
			}
			if strings.TrimSpace(a.Description) == "" {
				return actool.Errorf("description 必填"), nil
			}
			header, err := yaml.Marshal(struct {
				Name        string `yaml:"name"`
				Description string `yaml:"description"`
			}{Name: a.Name, Description: a.Description})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			path := filepath.Join(s.skillDir, a.Name)
			if _, err := os.Stat(path); err == nil {
				return actool.Errorf("skill 已存在: " + a.Name), nil
			}
			if err := os.MkdirAll(path, 0o755); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var b strings.Builder
			b.WriteString("---\n")
			b.Write(header)
			b.WriteString("---\n")
			if strings.TrimSpace(a.Instructions) != "" {
				b.WriteString(a.Instructions)
			} else {
				fmt.Fprintf(&b, "## %s\n\n1. \n2. \n3. \n", a.Name)
			}
			if err := os.WriteFile(filepath.Join(path, "SKILL.md"), []byte(b.String()), 0o644); err != nil {
				_ = os.RemoveAll(path)
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("skill created: " + a.Name), nil
		})
}

func (s *Server) toolUpdateSkillFile() actool.CoreTool {
	return wrTool("update_skill_file",
		"写/覆盖某个 skill 内的一个文件(默认 SKILL.md)。用于修改技能内容或加脚本/引用。",
		objSchema(map[string]any{
			"name":    strParam("skill 名"),
			"file":    strParam("相对路径(可选，默认 SKILL.md，如 scripts/run.py)"),
			"content": strParam("文件完整内容"),
		}, "name", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Name, File, Content string }
			_ = json.Unmarshal(in, &a)
			if !validSkillName(a.Name) {
				return actool.Errorf("skill 名不合法"), nil
			}
			skillPath := filepath.Join(s.skillDir, a.Name)
			if _, err := os.Stat(skillPath); os.IsNotExist(err) {
				return actool.Errorf("skill 不存在: " + a.Name), nil
			}
			rel := strings.TrimSpace(a.File)
			if rel == "" {
				rel = "SKILL.md"
			}
			clean, msg := skillRelPath(rel)
			if msg != "" {
				return actool.Errorf("非法路径: " + msg), nil
			}
			full := filepath.Join(skillPath, clean)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := os.WriteFile(full, []byte(a.Content), 0o644); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("skill file written: " + a.Name + "/" + clean), nil
		})
}

// ---- custom tools ----

type customToolToolInput struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Deferred    bool            `json:"deferred"`
	Enabled     *bool           `json:"enabled"`
}

func customToolSchema(keyDesc string, required ...string) map[string]any {
	return objSchema(map[string]any{
		"key":         strParam(keyDesc),
		"description": strParam("发给模型的描述"),
		"kind":        strParam("shell | command | script(仅Python) | http。shell=bash 环境声明(仅告知模型该工具可在 bash 中直接调用，无需 exec/schema)；其余三种需提供 exec"),
		"exec":        map[string]any{"type": "object", "description": "执行规格(shell 类型不需要): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}"},
		"schema":      map[string]any{"type": "object", "description": "参数 JSON-Schema(shell/command/script 可留空; http 必填且需含 properties)"},
		"agents":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "绑定的 agent key(可选)"},
		"deferred":    map[string]any{"type": "boolean", "description": "是否延迟(shell 类型无效；仅 command/script/http 的不常用工具才开)"},
		"enabled":     map[string]any{"type": "boolean", "description": "是否启用(默认 true)"},
	}, required...)
}

func toDBTool(a customToolToolInput) *db.Tool {
	enabled := true
	if a.Enabled != nil {
		enabled = *a.Enabled
	}
	return &db.Tool{
		Key: a.Key, Description: a.Description, Schema: a.Schema, Agents: a.Agents,
		Enabled: enabled, Kind: a.Kind, Exec: a.Exec, Deferred: a.Deferred,
	}
}

func (s *Server) toolCreateCustomTool() actool.CoreTool {
	return wrTool("create_custom_tool", "【重要】当安装一些平台没有的工具时，调用该工具将安装的工具放入平台中，让平台可以调用！创建一个自定义工具(shell/command/script/http)。shell=bash 环境声明，只需 key+description+agents，无需 exec/schema。",
		customToolSchema("工具 key(小写字母开头，字母/数字/下划线)", "key", "kind"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a customToolToolInput
			_ = json.Unmarshal(in, &a)
			a.Key = strings.TrimSpace(a.Key)
			if !reToolKey.MatchString(a.Key) {
				return actool.Errorf("key 需小写字母开头，仅含小写字母/数字/下划线"), nil
			}
			if a.Kind != "shell" && a.Kind != "command" && a.Kind != "script" && a.Kind != "http" {
				return actool.Errorf("kind 需为 shell / command / script / http"), nil
			}
			if a.Kind == "http" && !hasSchemaProps(a.Schema) {
				return actool.Errorf("http 工具必须提供参数 JSON Schema(不能留空)"), nil
			}
			if exist, _ := s.m.pg.GetTool(a.Key); exist != nil {
				return actool.Errorf("该 key 已存在: " + a.Key), nil
			}
			if err := s.m.pg.CreateCustomTool(toDBTool(a)); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("custom tool created: " + a.Key), nil
		})
}

func (s *Server) toolUpdateCustomTool() actool.CoreTool {
	schema := customToolSchema("要修改的自定义工具 key", "key")
	return wrTool("update_custom_tool", "按 key 修改已有自定义工具。只传需要修改的字段。",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			fields, err := validatePlatformPatch(schema, in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var input struct {
				Key string `json:"key"`
			}
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			key := strings.TrimSpace(input.Key)
			if !reToolKey.MatchString(key) {
				return actool.Errorf("key 需小写字母开头，仅含小写字母/数字/下划线"), nil
			}
			err = s.m.pg.PatchCustomTool(ctx, key, func(existing *db.Tool) error {
				oldKind := existing.Kind
				if err := json.Unmarshal(in, existing); err != nil {
					return err
				}
				switch existing.Kind {
				case "shell", "command", "script", "http":
				default:
					return errors.New("kind 需为 shell / command / script / http")
				}
				if existing.Kind == "http" && !hasSchemaProps(existing.Schema) {
					return errors.New("http 工具必须提供参数 JSON Schema(不能留空)")
				}
				if existing.Kind != oldKind || fields["exec"] != nil {
					return validateToolExec(existing)
				}
				return nil
			})
			if errors.Is(err, sql.ErrNoRows) {
				return actool.Errorf("自定义工具不存在: " + key), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("custom tool updated: " + key), nil
		})
}

func validatePlatformPatch(schema map[string]any, in json.RawMessage) (map[string]json.RawMessage, error) {
	if err := actool.ValidateInput(schema, in); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(in, &fields); err != nil {
		return nil, err
	}
	properties := schema["properties"].(map[string]any)
	for key := range fields {
		if _, ok := properties[key]; !ok {
			return nil, fmt.Errorf("未知字段 %q", key)
		}
	}
	return fields, nil
}

func validateToolExec(t *db.Tool) error {
	var required string
	switch t.Kind {
	case "command":
		required = "command"
	case "script":
		required = "code"
	case "http":
		required = "url"
	default:
		return nil
	}
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(t.Exec, &spec); err != nil {
		return fmt.Errorf("%s 工具的 exec 必须是对象", t.Kind)
	}
	var value string
	if json.Unmarshal(spec[required], &value) != nil || strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s 工具需要非空的 exec.%s", t.Kind, required)
	}
	return nil
}

// ---- MCP ----

type mcpToolInput struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Transport      string          `json:"transport"`
	Command        string          `json:"command"`
	Args           json.RawMessage `json:"args"`
	Env            json.RawMessage `json:"env"`
	URL            string          `json:"url"`
	Enabled        *bool           `json:"enabled"`
	Insecure       *bool           `json:"insecure"`
	TimeoutSeconds *int            `json:"timeout_seconds"`
}

func mcpSchema(withID bool) map[string]any {
	props := map[string]any{
		"name":            strParam("MCP 服务器名"),
		"transport":       strParam("stdio | http / sse"),
		"command":         strParam("stdio 的启动命令(如 npx)"),
		"args":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "命令参数数组"},
		"env":             map[string]any{"type": "object", "description": "环境变量 {KEY:VALUE}"},
		"url":             strParam("http/sse 的 URL"),
		"enabled":         map[string]any{"type": "boolean", "description": "是否启用(默认 true)"},
		"insecure":        map[string]any{"type": "boolean", "description": "http: 跳过 TLS 证书校验(自签证书时置 true, 默认 false)"},
		"timeout_seconds": map[string]any{"type": "integer", "description": "单次请求/握手超时(秒)；0=沿用传输默认(不覆写已有自定义值)，自定义范围 10-1800"},
	}
	required := []string{"name", "transport"}
	if withID {
		props["id"] = map[string]any{"type": "integer", "description": "要修改的 MCP 服务器 id"}
		required = []string{"id"}
	}
	return objSchema(props, required...)
}

func (a mcpToolInput) toDB() *db.MCPServer {
	enabled := true
	if a.Enabled != nil {
		enabled = *a.Enabled
	}
	insecure := false
	if a.Insecure != nil {
		insecure = *a.Insecure
	}
	timeoutSeconds := 0
	if a.TimeoutSeconds != nil {
		timeoutSeconds = *a.TimeoutSeconds
	}
	return &db.MCPServer{
		ID: a.ID, Name: a.Name, Transport: a.Transport, Command: a.Command,
		Args: a.Args, Env: a.Env, URL: a.URL, Enabled: enabled, Insecure: insecure,
		TimeoutSeconds: timeoutSeconds,
	}
}

func (s *Server) toolCreateMCP() actool.CoreTool {
	return wrTool("create_mcp", "创建一个 MCP 服务器(stdio/http/sse)。创建后其工具需按 agent 可见性授权。",
		mcpSchema(false),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a mcpToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.ID = 0
			if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Transport) == "" {
				return actool.Errorf("name / transport 必填"), nil
			}
			id, err := s.m.pg.SaveMCP(a.toDB())
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("mcp created: id=%d name=%s", id, a.Name)), nil
		})
}

func (s *Server) toolUpdateMCP() actool.CoreTool {
	schema := mcpSchema(true)
	return wrTool("update_mcp", "按 id 修改已有的 MCP 服务器。只传需要修改的字段。",
		schema,
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			fields, err := validatePlatformPatch(schema, in)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var input struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &input); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if input.ID <= 0 {
				return actool.Errorf("id 必须为正整数"), nil
			}
			err = s.m.pg.PatchMCP(ctx, input.ID, func(existing *db.MCPServer) error {
				return applyMCPPatch(existing, in, fields)
			})
			if errors.Is(err, sql.ErrNoRows) {
				return actool.Errorf(fmt.Sprintf("MCP 服务器不存在: %d", input.ID)), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("mcp updated: id=%d", input.ID)), nil
		})
}

func applyMCPPatch(existing *db.MCPServer, in json.RawMessage, fields map[string]json.RawMessage) error {
	before := *existing
	var previousArgs []string
	if before.Transport == "stdio" && fields["args"] != nil {
		previousArgs = jsonStrSlice(before.Args)
	}
	if err := json.Unmarshal(in, existing); err != nil {
		return err
	}
	// Agent-driven update_mcp can never escalate allow_in_strict_scope.
	existing.AllowInStrictScope = before.AllowInStrictScope
	if fields["timeout_seconds"] != nil {
		if existing.TimeoutSeconds != 0 && (existing.TimeoutSeconds < db.MinMCPTimeoutSeconds || existing.TimeoutSeconds > db.MaxMCPTimeoutSeconds) {
			return fmt.Errorf("timeout_seconds 必须为 0 或在 %d-%d 秒之间", db.MinMCPTimeoutSeconds, db.MaxMCPTimeoutSeconds)
		}
		if existing.TimeoutSeconds == 0 {
			existing.TimeoutSeconds = before.TimeoutSeconds
		}
	}
	if fields["env"] != nil {
		var env map[string]any
		if err := json.Unmarshal(existing.Env, &env); err != nil {
			return errors.New("env 必须是字符串键值对象")
		}
		for _, value := range env {
			if _, ok := value.(string); !ok {
				return errors.New("env 的值必须是字符串")
			}
		}
	}
	argsChanged := existing.Transport == "stdio" && fields["args"] != nil && !slices.Equal(previousArgs, jsonStrSlice(existing.Args))
	tlsDowngrade := existing.Transport != "stdio" && !before.Insecure && existing.Insecure
	targetChanged := before.Transport != existing.Transport ||
		strings.TrimSpace(before.Command) != strings.TrimSpace(existing.Command) ||
		strings.TrimSpace(before.URL) != strings.TrimSpace(existing.URL) ||
		argsChanged || tlsDowngrade
	if !targetChanged {
		return nil
	}
	// Any modification to transport or target address/command/args revokes
	// prior operator strict-scope approval until re-approved in the UI.
	existing.AllowInStrictScope = false
	boundaryChanged := before.Transport != existing.Transport
	switch existing.Transport {
	case "stdio":
		if strings.TrimSpace(existing.Command) == "" {
			return errors.New("stdio 传输缺少命令")
		}
		if (before.Transport != "stdio" || before.Command != existing.Command) &&
			fields["args"] == nil && len(jsonStrSlice(existing.Args)) > 0 {
			return errors.New("更换 MCP 启动程序或切换到 stdio 时须显式提供 args，可传 [] 清空")
		}
		boundaryChanged = boundaryChanged || before.Command != existing.Command || argsChanged
	case "http", "sse":
		next, err := url.Parse(existing.URL)
		if err != nil || next.Hostname() == "" || (next.Scheme != "http" && next.Scheme != "https") {
			return errors.New("http/sse 传输需要有效的 HTTP(S) URL")
		}
		old, _ := url.Parse(before.URL)
		boundaryChanged = before.Transport == "stdio" || !mcphttp.SameHTTPOrigin(old, next) || (tlsDowngrade && next.Scheme == "https")
	}
	if boundaryChanged && fields["env"] == nil {
		var previous map[string]json.RawMessage
		if len(before.Env) > 0 && (json.Unmarshal(before.Env, &previous) != nil || len(previous) > 0) {
			return errors.New("更换 MCP 凭据的接收方时须显式提供 env，可传 {} 清空")
		}
	}
	return nil
}
