package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// FindingIDParamAnchor is the ~15-token inline schema anchor placed on
	// finding_id parameters that take the independent finding record ID rather
	// than the exploration graph node ID, preventing contract loss even when
	// users run custom system prompts.
	FindingIDParamAnchor = "独立漏洞记录ID（取 list_findings 返回的 finding_id，勿传探索节点 id）"

	findingIDGuidance = "\n\n**漏洞编号约定**：finding_id 是独立漏洞记录 ID；finding_node_id 是探索节点 ID。list_findings / list_task_findings / node_detail / get_task_node_detail 的 id 保留为探索节点 ID，应从同一返回的 finding_id 读取独立编号。get_finding_traffic / bind_finding_traffic 用独立 finding_id。旧 update_finding_report 的 finding_id 参数仍传 finding_node_id。不要把 report_finding 第一行的数字用于证据工具，也不要遇到编号错误后猜测其他数字。"
)

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	globalHooksMu.RLock()
	fn := FindingTrafficBindingEnabled
	globalHooksMu.RUnlock()
	return fn != nil && fn()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	return findingWorkflowToolsWith(findingTrafficBindingEnabled, agentKey, tools)
}

func findingWorkflowToolsWith(enabledFn func() bool, agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if enabledFn == nil || !enabledFn() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\n若当轮已拿到确切流量 ID，可直接随 report_finding(traffic_refs=...) 一步提交绑定（或传 evidence_hint_id 读取本任务指定 hint 的引用；任一无效则上报全部失败）；未带 traffic_refs 时在 evidence 保留验证命令、关键输出与已有真实流量 ID 供报告 Agent 核实，无需额外查包。TCP/无包省略可选参数。返回 finding_id（独立记录）与 finding_node_id（探索节点）。"
		case "add_hint", "add_task_hint":
			note = "\n交接已确认漏洞时，在对应提示的 traffic_refs 中保留已核实流量的 ID、用途、说明和顺序（单条放顶层，批量放对应 hints 元素），并在 text 中说明它证明的具体漏洞。调用方不能只交接文字而丢弃已有流量引用。未核实的候选不能作为证据传递。"
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**流量证据一步绑定与交接（可选）**：执行者若在当轮已拿到确切流量 ID，优先直接随 report_finding(traffic_refs=...) 一步提交绑定（或通过 add_hint / add_task_hint 的 traffic_refs 交接、report_finding 传 evidence_hint_id）；未即时绑定时在 evidence 保留验证命令、关键输出与已有真实流量 ID（任务中带 intent_id）供报告 Agent 核实，不必额外查包。Auto / Planner 代报勿丢弃执行者已有引用。TCP 或无包时正常登记，禁猜 ID 或为补包重复探测。"
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\n平台对话没有任务上下文时，不直接调用 report_finding；通过 add_task_hint 向已有对应任务交接，由任务 Agent 登记，并用 list_task_findings 核对结果。"
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\n判定目标完成前，先完成本次已有证据的上报/交接。不要在证据交接尚未完成时仅因文字漏洞已登记就结束任务、取消 Worker；无包不要求等待或强行抓包。"
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**报告前自动关联流量（已开启）**：先从触发返回 JSON 或 get_task_node_detail / list_task_findings 取得明确的 finding_id 与 finding_node_id，**第一步先调 get_finding_traffic(finding_id)**：若已存在核实过的 proof 等流量绑定，直接按该清单读取所需正文、成文并将实际读取的 version 作为 evidence_version 回传 update_finding_report（其 finding_id 参数仍用 finding_node_id），**不再重复调 get_task_graph 或全量搜包**。仅当清单尚无所需证据且本次为 HTTP 漏洞、流量工具可用时，再优先依据上报者交接 ID 或用 traffic_search 筛选、traffic_get 逐条核实请求/响应确属该漏洞后，调 bind_finding_traffic(finding_id, traffic_refs) 按复现顺序关联（baseline / proof / verification / supporting）；绑定成功后重新调用 get_finding_traffic 获取最新 version 再保存报告。TCP、未采集、工具不可用或无确切匹配时跳过绑定，按文字/命令证据正常成文并说明原因，禁猜 ID 或重新探测目标。"
	}
	if guidance != "" || has["get_finding_traffic"] || has["bind_finding_traffic"] ||
		has["list_findings"] || has["list_task_findings"] ||
		has["node_detail"] || has["get_task_node_detail"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "可选：已核实且对应本提示中具体漏洞的流量引用，保留顺序；交接后 report_finding 可传 evidence_hint_id 携带这些引用。", "items": obj(map[string]any{"traffic_id": str("真实流量 ID"), "role": str("baseline / proof / verification / supporting"), "note": str("该流量支持什么结论")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d 必须是本任务的提示节点（继承提示不可直接用于绑定）", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
