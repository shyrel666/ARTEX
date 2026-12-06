// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/tool"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// The SDK will emit the result under the original outer call's identity.
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	defer intercept.ReleaseCall(ctx)
	parsedOuter, canonicalOuter, err := intercept.ParseStrictJSON(ev.Input)
	if err != nil {
		return g.block(ev.ToolName, systemBlockMessage(err.Error()), "")
	}
	// Preserve the original bytes for legacy input rules, and keep the approval
	// snapshot separate from the input that will be sent to the tool.
	outer := intercept.ToolCall{Name: ev.ToolName, Input: ev.Input}
	call := outer
	approvalInput := canonicalOuter
	var wrapper *intercept.ToolCall
	if outer.Name == tool.ExecuteExtraToolName {
		fwd, canonicalFwd, ok := forwardedCallFromInput(ev.Input, parsedOuter)
		if !ok {
			return g.block(outer.Name, systemBlockMessage("转发工具的名称或参数无效"), "")
		}
		call = fwd
		approvalInput = canonicalFwd
		wrapper = &outer
	}
	if intercept.StrictScopeFromContext(ctx) && isStrictScopeBlockedTool(call.Name) {
		return g.block(call.Name, systemBlockMessage(
			fmt.Sprintf("严格范围门禁已禁用 %s 工具；HTTP 探测请通过 Bash（如 curl）进行，范围变更仅允许操作员在任务设置中人工配置", call.Name),
		), shellCommand(call))
	}
	if g.interceptor != nil {
		approvalInput, err = applyConfiguredInput(ctx, &call, wrapper, parsedOuter, approvalInput, &canonicalOuter)
		if err != nil {
			return g.block(call.Name, systemBlockMessage(err.Error()), "")
		}
	}
	cmd := shellCommand(call)
	if context.Cause(ctx) == intercept.ErrInterruptedCallAmbiguous {
		return g.block(call.Name, systemBlockMessage(intercept.ErrInterruptedCallAmbiguous.Error()), cmd)
	}
	if ctx.Err() != nil {
		return g.block(call.Name, systemBlockMessage("工作已取消，平台安全管控阻止执行"), cmd)
	}
	if g.interceptor != nil {
		if result := g.applyIntercept(ctx, call, approvalInput, wrapper, cmd); result.Decision == "block" {
			return result
		}
	}
	if ctx.Err() != nil {
		if g.interceptor != nil {
			g.interceptor.MarkNotExecuted(ctx)
		}
		return g.block(call.Name, systemBlockMessage("工作已取消，平台安全管控阻止执行"), cmd)
	}
	g.record(call.Name, "allow", "", cmd)
	return hook.Result{UpdatedInput: canonicalOuter}
}

// Apply the defaults to local rules and dispatch. The approval snapshot hides
// values that only came from configuration.
func applyConfiguredInput(ctx context.Context, call, wrapper *intercept.ToolCall, parsedOuter any, inner json.RawMessage, outer *json.RawMessage) (json.RawMessage, error) {
	effective := intercept.ConfiguredInput(ctx, call.Name, inner)
	if bytes.Equal(effective, inner) {
		return inner, nil
	}
	value, normalized, err := intercept.ParseStrictJSON(effective)
	if err != nil || bytes.Equal(normalized, inner) {
		return inner, err
	}
	call.EffectiveInput = normalized
	approvalInput := redactConfiguredDefaults(inner, normalized)
	if wrapper == nil {
		*outer = normalized
		return approvalInput, nil
	}
	obj := parsedOuter.(map[string]any) // already validated by forwardedCallFromInput
	key := "params"
	for k := range obj {
		if strings.EqualFold(k, key) {
			key = k
			break
		}
	}
	obj[key] = value
	raw, err := json.Marshal(obj)
	if err != nil {
		return nil, intercept.ErrInvalidToolInput
	}
	_, normalized, err = intercept.ParseStrictJSON(raw)
	if err == nil {
		wrapper.EffectiveInput, *outer = normalized, normalized
	}
	return approvalInput, err
}

// Both inputs are canonical JSON. Changed top-level fields may contain
// credentials under arbitrary names, so redact every injected default.
func redactConfiguredDefaults(original, effective json.RawMessage) json.RawMessage {
	hidden := json.RawMessage(`"[已隐藏的配置默认值]"`)
	var before, after map[string]json.RawMessage
	_ = json.Unmarshal(original, &before)
	if err := json.Unmarshal(effective, &after); err != nil || after == nil {
		return hidden
	}
	for name, value := range after {
		if !bytes.Equal(before[name], value) {
			after[name] = hidden
		}
	}
	snapshot, err := json.Marshal(after)
	if err != nil {
		return hidden
	}
	return snapshot
}

func forwardedCall(input json.RawMessage) (intercept.ToolCall, bool) {
	parsed, _, err := intercept.ParseStrictJSON(input)
	if err != nil {
		return intercept.ToolCall{}, false
	}
	call, _, ok := forwardedCallFromInput(input, parsed)
	return call, ok
}

func forwardedCallFromInput(rawOuter json.RawMessage, parsed any) (intercept.ToolCall, json.RawMessage, bool) {
	obj, ok := parsed.(map[string]any)
	if !ok {
		return intercept.ToolCall{}, nil, false
	}
	var name string
	var params any
	var hasParams bool
	for k, v := range obj {
		switch {
		case strings.EqualFold(k, "tool_name"):
			s, ok := v.(string)
			if !ok {
				return intercept.ToolCall{}, nil, false
			}
			name = s
		case strings.EqualFold(k, "params"):
			params = v
			hasParams = true
		default:
			return intercept.ToolCall{}, nil, false
		}
	}
	if strings.TrimSpace(name) == "" || name == tool.ExecuteExtraToolName {
		return intercept.ToolCall{}, nil, false
	}
	if !hasParams {
		empty := json.RawMessage("{}")
		return intercept.ToolCall{Name: name, Input: empty}, empty, true
	}
	if _, ok := params.(map[string]any); !ok {
		return intercept.ToolCall{}, nil, false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(params); err != nil {
		return intercept.ToolCall{}, nil, false
	}
	canonical := json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	rawParams := canonical
	var rawObj map[string]json.RawMessage
	if json.Unmarshal(rawOuter, &rawObj) == nil {
		for k, v := range rawObj {
			if strings.EqualFold(k, "params") {
				if trimmed := bytes.TrimSpace(v); len(trimmed) > 0 {
					rawParams = trimmed
				}
				break
			}
		}
	}
	return intercept.ToolCall{Name: name, Input: rawParams}, canonical, true
}

func shellCommand(call intercept.ToolCall) string {
	switch call.Name {
	case "Bash", "Monitor", "shell_open":
		return "命令参数已隐藏"
	case "shell_send":
		return "终端输入已隐藏"
	}
	return ""
}

// applyIntercept evaluates policy and records the approval snapshot.
func (g *Guard) applyIntercept(ctx context.Context, call intercept.ToolCall, approvalInput json.RawMessage, wrapper *intercept.ToolCall, cmd string) hook.Result {
	dec, reviewed, err := g.interceptor.Review(ctx, call, wrapper)
	if ctx.Err() != nil {
		return g.block(call.Name, systemBlockMessage("工作已取消，平台安全管控阻止执行"), cmd)
	}
	if err != nil {
		return g.block(call.Name, systemBlockMessage("拦截配置暂时无法读取"), cmd)
	}
	if !reviewed {
		return hook.Result{}
	}
	if approvalInput == nil {
		approvalInput = call.Input
	}
	convID := intercept.ConvIDFromContext(ctx)
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, convID, dec, call.Name, approvalInput, "denied")
		return g.block(call.Name, systemBlockMessage(dec.Message), cmd)
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, convID, dec, call.Name, approvalInput, "allowed")
	case "ask":
		if !g.interceptor.HandleAsk(ctx, convID, dec, call.Name, approvalInput) {
			return g.block(call.Name, systemBlockMessage("人工审批未通过"), cmd)
		}
	default:
		return g.block(call.Name, systemBlockMessage("拦截规则返回了无效裁决"), cmd)
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var strictScopeBlockedToolSet = map[string]bool{
	"Monitor":           true,
	"WebFetch":          true,
	"web_search":        true,
	"WebSearch":         true,
	"add_task_scope":    true,
	"add_company_scope": true,
}

func isStrictScopeBlockedTool(name string) bool {
	return strictScopeBlockedToolSet[strings.TrimSpace(name)]
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	// Do not misattribute ARTEX's own strict scope gate 403 responses as a target-side WAF block.
	if bytes.Contains(ev.Result, []byte("ARTEX 严格范围门禁")) {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
