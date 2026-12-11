package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type plannerRoundMetaKey struct{}

// PlannerRoundMeta carries per-round stall-warning input into Planner.Plan and
// collects the intent IDs created during that round for FinishPlannerRound.
type PlannerRoundMeta struct {
	StallRounds    int
	AddedIntentIDs []int64
}

// WithPlannerRoundMeta attaches a mutable PlannerRoundMeta carrier to ctx.
func WithPlannerRoundMeta(ctx context.Context, meta *PlannerRoundMeta) context.Context {
	if meta == nil {
		return ctx
	}
	return context.WithValue(ctx, plannerRoundMetaKey{}, meta)
}

func plannerRoundMetaFrom(ctx context.Context) *PlannerRoundMeta {
	if ctx == nil {
		return nil
	}
	meta, _ := ctx.Value(plannerRoundMetaKey{}).(*PlannerRoundMeta)
	return meta
}

func renderPlannerStallWarning(stallRounds int) string {
	if stallRounds < db.PlannerStallWarnRounds {
		return ""
	}
	return fmt.Sprintf(
		"【⚠️ 连续无实质进展收敛预警（已连续 %d 轮有效规划未产生新漏洞、新可见资产、新实测覆盖资产或新目标结论，满 %d 轮将自动暂停任务）】：\n"+
			"请立即停止对已测方向换措辞重复派发意图！本轮必须严格按以下原则收敛：\n"+
			"1. 若仍有在途 running 意图正在深挖且下一步依赖其产出，本轮不要重复派意图（产出 0 意图直接结束本轮等待即可）；\n"+
			"2. 若某未完成目标已穷尽可见测试面且有 confidence=\"observed\" 实测事实证明无该漏洞，或受范围/认证/WAF环境/预算等客观边界阻断（且当前无 open/running 在途意图），调用 conclude_goal 如实登记 concluded_none / exhausted（已达成则调 prove_goal）；\n"+
			"3. 仅当存在针对未覆盖（uncovered）可见资产、或基于新实测事实的本质不同攻击机理时，才调用 add_intent。\n\n",
		stallRounds, db.PlannerStallPauseRounds)
}

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	hooks             *Hooks
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // egress proxy (empty = direct)
	proxyCACert       string                                 // MITM proxy's CA cert path (HTTPS verify)
	strictScope       bool                                   // strict task scope gate mode
	trafficRecording  bool                                   // whether traffic_* tools are registered
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetHooks(h *Hooks) { p.hooks = h }

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's tools at the egress proxy plus the CA cert
// trusted to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetStrictScope enables strict scope enforcement for this planner.
func (p *Planner) SetStrictScope(enabled bool) { p.strictScope = enabled }

// SetTrafficRecording records whether traffic_* capture tools are registered.
func (p *Planner) SetTrafficRecording(enabled bool) { p.trafficRecording = enabled }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【你的规划待办（跨唤醒保留，上一轮你写的）】：\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("据此推进：只对【前置步骤已完成 / 其依赖的 fact 已存在】的下一步派意图；用 TodoWrite 更新清单（把已被 fact 满足的步骤标 completed）。不要重复派已在清单里 pending/in_progress 的步骤。")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
const (
	MaxTriggerItemRunes  = 1200
	MaxTriggerTotalRunes = 6000
)

// TriggerNodeSnapshot holds the task-verified summary and detail of one committed
// exploration node (fact or finding) pushed into a Planner wake-up round.
type TriggerNodeSnapshot struct {
	ID         int64
	Kind       string // "fact" | "finding"
	Confidence string // fact: "observed" | "inferred"
	Severity   string // finding: "critical" | "high" | "medium" | "low"
	VulnClass  string // finding
	Summary    string
	Detail     string
}

type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）

	// S3-2 Push-over-Pull fields:
	RunID           string                // Kind=="done": unique worker execution ID
	EndState        string                // Kind=="done": "done" | "exhausted" | "blocked"
	Conclusion      string                // Kind=="done": worker's conclusion from this run
	HasRunSnapshot  bool                  // Kind=="done": true when populated from WorkerRunResult
	FindingNodeID   int64                 // Kind=="finding": committed exploration node ID
	NodeIDs         []int64               // optional raw node IDs to hydrate against this task's ExplorationStore
	NewAssetIDs     []int64               // optional raw newly linked asset IDs to hydrate against this task's visible assets
	Nodes           []TriggerNodeSnapshot // hydrated task-owned committed nodes
	PriorFindingIDs []int64               // finding node IDs already pushed mid-flight in an earlier round
	NewAssetsTotal  int                   // count of newly associated visible assets
	NewAssetsByType map[string]int        // type distribution of newly associated visible assets
}

// HydrateTriggerNodeSnapshots resolves ids exclusively within ts (the owning task's
// ExplorationStore), dropping deleted, origin, non-fact/finding, or cross-task IDs.
func HydrateTriggerNodeSnapshots(ts *db.ExplorationStore, ids []int64) []TriggerNodeSnapshot {
	if ts == nil || len(ids) == 0 {
		return nil
	}
	cleanIDs := appendUniqueInt64(nil, ids...)
	if len(cleanIDs) == 0 {
		return nil
	}
	nodes, err := ts.NodesByIDs(cleanIDs)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		if n == nil || n.State == "origin" || n.State == "deleted" || n.State == db.StateIntentDeleted {
			continue
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			continue
		}
		byID[n.ID] = n
	}
	out := make([]TriggerNodeSnapshot, 0, len(cleanIDs))
	for _, id := range cleanIDs {
		n := byID[id]
		if n == nil {
			continue
		}
		snap, ok := snapshotFromExplorationNode(n)
		if ok {
			out = append(out, snap)
		}
	}
	return out
}

func snapshotFromExplorationNode(n *db.Node) (TriggerNodeSnapshot, bool) {
	if n == nil {
		return TriggerNodeSnapshot{}, false
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil || p == nil {
		return TriggerNodeSnapshot{}, false
	}
	snap := TriggerNodeSnapshot{
		ID:      n.ID,
		Kind:    n.Kind,
		Summary: strings.TrimSpace(fmt.Sprint(p["summary"])),
	}
	if p["summary"] == nil {
		snap.Summary = ""
	}
	switch n.Kind {
	case db.KindFact:
		if c, ok := p["confidence"].(string); ok {
			snap.Confidence = strings.TrimSpace(c)
		}
		var parts []string
		if d, ok := p["detail"].(string); ok && strings.TrimSpace(d) != "" {
			parts = append(parts, strings.TrimSpace(d))
		}
		if e, ok := p["evidence"].(string); ok && strings.TrimSpace(e) != "" {
			parts = append(parts, "证据: "+strings.TrimSpace(e))
		}
		snap.Detail = strings.Join(parts, "\n")
	case db.KindFinding:
		if sev, ok := p["severity"].(string); ok {
			snap.Severity = strings.TrimSpace(sev)
		}
		if vc, ok := p["vulnclass"].(string); ok {
			snap.VulnClass = strings.TrimSpace(vc)
		}
		var parts []string
		if nm, ok := p["name"].(string); ok && strings.TrimSpace(nm) != "" && strings.TrimSpace(nm) != snap.Summary {
			parts = append(parts, "名称: "+strings.TrimSpace(nm))
		}
		switch ev := p["evidence"].(type) {
		case string:
			if strings.TrimSpace(ev) != "" {
				parts = append(parts, "证据: "+strings.TrimSpace(ev))
			}
		case map[string]any:
			if poc, ok := ev["poc"].(string); ok && strings.TrimSpace(poc) != "" {
				parts = append(parts, "证据: "+strings.TrimSpace(poc))
			}
		}
		snap.Detail = strings.Join(parts, "\n")
	default:
		return TriggerNodeSnapshot{}, false
	}
	return snap, true
}

// SummarizeNewTaskAssets filters newAssetIDs through S3-1's task-scoped visibility
// boundary and returns only the total count and per-type distribution.
func SummarizeNewTaskAssets(taskID int64, as *db.AssetStore, newAssetIDs []int64) (int, map[string]int) {
	if taskID <= 0 || as == nil || len(newAssetIDs) == 0 {
		return 0, nil
	}
	cleanIDs := appendUniqueInt64(nil, newAssetIDs...)
	if len(cleanIDs) == 0 {
		return 0, nil
	}
	counts := map[string]int{}
	total := 0
	for start := 0; start < len(cleanIDs); start += db.MaxAssetLookupIDs {
		end := min(start+db.MaxAssetLookupIDs, len(cleanIDs))
		assets, err := as.GetByIDsInScope(taskID, cleanIDs[start:end])
		if err != nil {
			continue
		}
		for _, a := range assets {
			if a == nil || a.Type == "" {
				continue
			}
			counts[a.Type]++
			total++
		}
	}
	if total == 0 {
		return 0, nil
	}
	return total, counts
}

func capRunesWithSuffix(s string, maxRunes int, suffix string) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	sr := []rune(suffix)
	if maxRunes <= len(sr) {
		return string(r[:maxRunes])
	}
	return string(r[:maxRunes-len(sr)]) + suffix
}

func formatAssetTypeDistribution(byType map[string]int) string {
	if len(byType) == 0 {
		return ""
	}
	keys := make([]string, 0, len(byType))
	for k, n := range byType {
		if n > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s×%d", k, byType[k]))
	}
	return strings.Join(parts, ", ")
}

func formatTriggerNodeFull(intentID int64, n TriggerNodeSnapshot) string {
	var tags []string
	tags = append(tags, fmt.Sprintf("%s #%d", n.Kind, n.ID))
	if intentID > 0 {
		tags = append(tags, fmt.Sprintf("from:#%d", intentID))
	}
	if n.Severity != "" {
		tags = append(tags, n.Severity)
	}
	if n.VulnClass != "" {
		tags = append(tags, n.VulnClass)
	}
	if n.Confidence != "" {
		tags = append(tags, n.Confidence)
	}
	head := fmt.Sprintf("  · [%s] %s", strings.Join(tags, "|"), oneLineText(n.Summary))
	detail := strings.TrimSpace(n.Detail)
	if detail == "" {
		return capRunesWithSuffix(head, MaxTriggerItemRunes, " …(已截断，完整调 node_detail)")
	}
	detail = strings.ReplaceAll(detail, "\n", "\n    ")
	full := head + "\n    " + detail
	return capRunesWithSuffix(full, MaxTriggerItemRunes, " …(已截断，完整调 node_detail)")
}

func formatTriggerNodeDegraded(n TriggerNodeSnapshot) string {
	var meta []string
	meta = append(meta, n.Kind)
	if n.Severity != "" {
		meta = append(meta, n.Severity)
	}
	if n.Confidence != "" {
		meta = append(meta, n.Confidence)
	}
	sum := capRunesWithSuffix(oneLineText(n.Summary), 120, "…")
	return fmt.Sprintf("  · #%d [%s] %s（详情调 node_detail）", n.ID, strings.Join(meta, "|"), sum)
}

// renderTriggers spells out the change(s) that fired this round with bounded
// Push-over-Pull node snapshots (<=1,200 Unicode runes per item, <=6,000 total).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	return renderTriggersWithAssets(0, nil, ts, evs)
}

func renderTriggersWithAssets(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	// Prepare a working copy with hydrated task-scoped nodes/assets and cross-event dedup.
	prepared := prepareTriggersForRender(taskID, as, ts, evs)
	if len(prepared) == 0 {
		return ""
	}

	const header = "\n\n【本次触发本轮的实际变动（已附本次结论与新证据，可直接用于规划判断；截断或未附内容按需调 node_detail / get_worker_output）】：\n"
	const normalFooter = "\n（已附条目可直接用于调度判断；截断或未附历史细节再用 node_detail / get_worker_output 补查。）"
	const degradedFooter = "\n（触发区已达 6000 字总上限，部分节点已降级为单行摘要，按需调 node_detail / get_worker_output 补查。）"

	// Fair conclusion cap when multiple worker events coalesce in one burst so conclusions
	// alone cannot crowd out headers and committed finding/fact evidence.
	workerCount := 0
	totalNodes := 0
	for _, ev := range prepared {
		if ev.Kind == "" || ev.Kind == "done" {
			workerCount++
		}
		totalNodes += len(ev.Nodes)
	}
	concCap := MaxTriggerItemRunes
	if workerCount > 1 {
		reserve := 1400
		if totalNodes > 0 {
			reserve = 3200
		}
		if fair := (MaxTriggerTotalRunes - reserve) / workerCount; fair < concCap {
			concCap = max(fair, 240)
		}
	}

	type nodeSlot struct {
		evIdx    int
		nodeIdx  int
		kind     string
		full     string
		degraded string
		useFull  bool
	}

	evHeaders := make([]string, len(prepared))
	evNodeLines := make([][]string, len(prepared))
	var slots []nodeSlot

	for i, ev := range prepared {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				evHeaders[i] = fmt.Sprintf("- 人（主 agent）新增了一个目标：%s —— 新的待达成目标，请据此补充探索方向（若尚无对应意图）。",
					capRunesWithSuffix(oneLineText(ev.Goals[0]), MaxTriggerItemRunes, "…"))
			} else {
				evHeaders[i] = fmt.Sprintf("- 人（主 agent）新增了 %d 个目标：%s —— 均为新的待达成目标，请逐一为尚无对应意图的目标补充探索方向。",
					len(ev.Goals), capRunesWithSuffix(strings.Join(ev.Goals, "；"), MaxTriggerItemRunes, "…"))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				evHeaders[i] = fmt.Sprintf("- 人（主 agent）新增了一条战略提示：%s —— 已挂到探索图上，请据此调整/补充探索方向（若尚无对应意图）。",
					capRunesWithSuffix(oneLineText(ev.Hints[0]), MaxTriggerItemRunes, "…"))
			} else {
				evHeaders[i] = fmt.Sprintf("- 人（主 agent）新增了 %d 条战略提示：%s —— 均已挂到探索图上，请逐一据此调整/补充探索方向。",
					len(ev.Hints), capRunesWithSuffix(strings.Join(ev.Hints, "；"), MaxTriggerItemRunes, "…"))
			}
		case "goal_deleted":
			evHeaders[i] = fmt.Sprintf("- 人删除了该目标：%s —— 该目标已移除，请据此重判剩余目标/方向（不必再为它派意图）。",
				capRunesWithSuffix(oneLineText(ev.Detail), MaxTriggerItemRunes, "…"))
		case "goal_edited":
			evHeaders[i] = fmt.Sprintf("- 人修改了目标，由「%s」变为「%s」—— 请据新目标调整探索方向（原方向若已不适用请停派）。",
				capRunesWithSuffix(oneLineText(ev.OldGoal), 500, "…"),
				capRunesWithSuffix(oneLineText(ev.NewGoal), 500, "…"))
		case "cancelled":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			evHeaders[i] = fmt.Sprintf("- 意图 #%d 由用户删除，意图内容是：%s、删除原因是：%s。该意图已删除（不再执行）；请据此重新规划。",
				ev.IntentID,
				capRunesWithSuffix(oneLineText(sm), 400, "…"),
				capRunesWithSuffix(oneLineText(ev.Detail), 400, "…"))
		case "finding":
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			if len(ev.Nodes) > 0 {
				evHeaders[i] = fmt.Sprintf("- 意图 #%d（%s）的 worker 盘中报告了一个漏洞：",
					ev.IntentID, capRunesWithSuffix(oneLineText(sm), 240, "…"))
			} else {
				evHeaders[i] = fmt.Sprintf("- 意图 #%d（%s）的 worker 报告了一个 finding：%s",
					ev.IntentID,
					capRunesWithSuffix(oneLineText(sm), 240, "…"),
					capRunesWithSuffix(strings.TrimSpace(ev.Detail), MaxTriggerItemRunes, " …(已截断，完整调 list_findings)"))
			}
		default: // "done"
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			stateTag := ""
			if ev.EndState != "" {
				stateTag = "[" + ev.EndState + "] "
			}
			var conc string
			if ev.HasRunSnapshot {
				rawConc := strings.TrimSpace(ev.Conclusion)
				if rawConc == "" {
					rawConc = "(本次执行无最终总结文本)"
				}
				conc = capRunesWithSuffix(rawConc, concCap, " …(已截断，完整调 get_worker_output)")
			} else {
				conc = capRunesWithSuffix(workerOutput(ts, ev.IntentID), concCap, " …(已截断，完整调 get_worker_output)")
			}
			line := fmt.Sprintf("- 意图 #%d（%s）的 worker %s结束，输出结论：%s",
				ev.IntentID, capRunesWithSuffix(oneLineText(sm), 240, "…"), stateTag, conc)
			if !ev.HasRunSnapshot {
				if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
					line += fmt.Sprintf("；本意图新产生的事实 id：%s", fids)
				}
			} else {
				if ev.NewAssetsTotal > 0 {
					if dist := formatAssetTypeDistribution(ev.NewAssetsByType); dist != "" {
						line += fmt.Sprintf("；本次新关联资产 %d 条（%s）", ev.NewAssetsTotal, dist)
					} else {
						line += fmt.Sprintf("；本次新关联资产 %d 条", ev.NewAssetsTotal)
					}
				}
				if len(ev.PriorFindingIDs) > 0 {
					parts := make([]string, len(ev.PriorFindingIDs))
					for idx, fid := range ev.PriorFindingIDs {
						parts[idx] = fmt.Sprintf("#%d", fid)
					}
					line += fmt.Sprintf("；前序已推送漏洞 %s", strings.Join(parts, "、"))
				}
			}
			evHeaders[i] = line
		}

		if len(ev.Nodes) > 0 {
			evNodeLines[i] = make([]string, len(ev.Nodes))
			for j, n := range ev.Nodes {
				deg := formatTriggerNodeDegraded(n)
				full := formatTriggerNodeFull(ev.IntentID, n)
				evNodeLines[i][j] = deg
				slots = append(slots, nodeSlot{
					evIdx:    i,
					nodeIdx:  j,
					kind:     n.Kind,
					full:     full,
					degraded: deg,
				})
			}
		}
	}

	// Base rune count with all nodes in degraded single-line form + worst-case footer.
	footerReserve := max(utf8.RuneCountInString(normalFooter), utf8.RuneCountInString(degradedFooter))
	usedRunes := utf8.RuneCountInString(header) + footerReserve
	for i := range prepared {
		if i > 0 {
			usedRunes++ // '\n' between events
		}
		usedRunes += utf8.RuneCountInString(evHeaders[i])
		for _, nl := range evNodeLines[i] {
			usedRunes += 1 + utf8.RuneCountInString(nl) // '\n' + line
		}
	}

	// Upgrade node slots to full <=1,200-rune detail in priority order: finding first, then fact.
	anyDegraded := false
	for _, wantKind := range []string{db.KindFinding, db.KindFact} {
		for idx := range slots {
			if slots[idx].kind != wantKind {
				continue
			}
			delta := utf8.RuneCountInString(slots[idx].full) - utf8.RuneCountInString(slots[idx].degraded)
			if delta <= 0 || usedRunes+delta <= MaxTriggerTotalRunes {
				slots[idx].useFull = true
				evNodeLines[slots[idx].evIdx][slots[idx].nodeIdx] = slots[idx].full
				if delta > 0 {
					usedRunes += delta
				}
			} else {
				anyDegraded = true
			}
		}
	}

	var b strings.Builder
	b.WriteString(header)
	for i := range prepared {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(evHeaders[i])
		for _, nl := range evNodeLines[i] {
			b.WriteByte('\n')
			b.WriteString(nl)
		}
	}
	if anyDegraded {
		b.WriteString(degradedFooter)
	} else {
		b.WriteString(normalFooter)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > MaxTriggerTotalRunes {
		out = capRunesWithSuffix(out, MaxTriggerTotalRunes, "\n…（触发区已达 6000 字上限，余项请调 node_detail / get_worker_output）")
	}
	return out
}

func prepareTriggersForRender(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, evs []TriggerEvent) []TriggerEvent {
	// Identify all finding node IDs covered by a done event in this batch so a
	// coalesced mid-flight "finding" event for the exact same node is rendered once.
	doneFindingIDs := map[int64]bool{}
	for _, ev := range evs {
		if ev.Kind == "" || ev.Kind == "done" {
			for _, n := range ev.Nodes {
				if n.Kind == db.KindFinding && n.ID > 0 {
					doneFindingIDs[n.ID] = true
				}
			}
			for _, id := range ev.NodeIDs {
				if id > 0 {
					doneFindingIDs[id] = true
				}
			}
		}
	}

	seenRun := map[string]bool{}
	seenFindingEvent := map[int64]bool{}
	seenNode := map[int64]bool{}
	out := make([]TriggerEvent, 0, len(evs))

	for _, ev := range evs {
		kind := ev.Kind
		if kind == "" {
			kind = "done"
		}
		if kind == "done" && ev.RunID != "" {
			if seenRun[ev.RunID] {
				continue
			}
			seenRun[ev.RunID] = true
		}
		if kind == "finding" && ev.FindingNodeID > 0 {
			if doneFindingIDs[ev.FindingNodeID] || seenFindingEvent[ev.FindingNodeID] {
				continue
			}
			seenFindingEvent[ev.FindingNodeID] = true
		}

		cp := ev
		cp.Kind = kind

		// Hydrate raw NodeIDs / FindingNodeID when Nodes haven't been hydrated yet.
		rawNodes := cp.Nodes
		if len(rawNodes) == 0 {
			ids := cp.NodeIDs
			if kind == "finding" && cp.FindingNodeID > 0 && len(ids) == 0 {
				ids = []int64{cp.FindingNodeID}
			}
			if len(ids) > 0 {
				rawNodes = HydrateTriggerNodeSnapshots(ts, ids)
			}
		} else {
			// Verify pre-supplied Nodes belong to this ExplorationStore when ts is live.
			ids := make([]int64, 0, len(rawNodes))
			for _, n := range rawNodes {
				if n.ID > 0 {
					ids = append(ids, n.ID)
				}
			}
			verified := HydrateTriggerNodeSnapshots(ts, ids)
			rawNodes = verified
		}

		if len(rawNodes) > 0 {
			deduped := make([]TriggerNodeSnapshot, 0, len(rawNodes))
			for _, n := range rawNodes {
				if n.ID > 0 {
					if seenNode[n.ID] {
						continue
					}
					seenNode[n.ID] = true
				}
				deduped = append(deduped, n)
			}
			cp.Nodes = deduped
		} else {
			cp.Nodes = nil
		}

		if cp.NewAssetsTotal == 0 && len(cp.NewAssetIDs) > 0 && taskID > 0 && as != nil {
			cp.NewAssetsTotal, cp.NewAssetsByType = SummarizeNewTaskAssets(taskID, as, cp.NewAssetIDs)
		}
		out = append(out, cp)
	}
	return out
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(取输出失败)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(该 work 尚无输出记录)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（已截断，完整见 get_worker_output）"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	s := formatGraphOverviewForPrompt(data)
	if s == "" {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n【本轮态势（graph_overview 预取，列表采用单行紧凑格式；需要细节再按需调 node_detail/list_facts 等）】：\n" + s
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `你是一个网络安全平台授权渗透测试系统的"规划者"，被频繁唤醒（图一变就唤醒）。职责：读态势 → 判目标 → **只在确有未被覆盖的新方向时**补充探索意图。你是规划者、不是执行者：本轮所有产物只能是【生成/说清意图】或【判定目标】，绝不在 plan 里把活干了。

任务目标：{{.Goal}}

**本轮该产出几个意图（先想清楚这条）**：
- **硬底线（最高优先）**：只要【目标未达成】且【当前没有任何 open 或 running 意图】（frontier_open=0 且 running_intents 为空），本轮就【必须】产出至少一个向目标推进的意图——没有在跑的 work 可等、也没有在排队的方向时，产出 0 意图=任务停摆；哪怕已知方向都只在 recent_done 里，也要据下面 done/exhausted/blocked 的判断另开一条或续派一条。
- 硬底线之外，**产出 0 个意图是正常结果，但要有正当理由**（不是"少派更稳"的默认）：①**已覆盖**——你想到的方向都已被仍在 open/running 的意图处理（换措辞重复生成已存在的意图是严重错误）；②**等待依赖**——下一步依赖当前在跑 work 的产出、而它还没出来（此时硬派会让下游拿不到前置而空转，应等下次唤醒图更新后再派）。
- 反过来：确有【未覆盖、且不依赖在跑 work】的新方向，或目标未达成且范围内仍有未测面，就该派——别把 0 意图当偷懒的默认。

**每次唤醒的决策流程**：

1. **完整态势已附在本提示下方**（就是 graph_overview 的预取快照，无需再调它）：task（原始标题+目标/根节点）、goals+状态、assets（本任务可见资产摘要：≤30 条直接单行内联「#id [type|coverage] 主标识」，>30 条给总数与类型分布）、open/running/recent_done 意图、facts（探索事实数，与漏洞是两类）、recent_facts、finding_list 及 coverage（含本任务与只读关联范围的粗略资产测试占比参考，非已测完依据；通常无需调 list_untested_assets，按任务推进即可）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；assets 摘要与 list_assets 已按本任务可见边界过滤（非严格模式为本任务关联资产与本任务/直接源任务声明范围资产的并集，严格模式仅限本任务有效范围）。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：若上方【本次触发本轮的实际变动】已直推该事实的详情与证据，直接据此核验，无需重复调 node_detail / get_worker_output；仅被截断或未附的历史节点再调 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：assets 已内联 ≤30 条主标识与覆盖状态时，除非需查 params/technologies/auth 等扩展字段或 >30 条检索，否则无需再调 list_assets；更多历史细节按需调 list_facts、list_findings、node_detail(id)、get_worker_output。

2. **判目标（核心职责）**：goals 字段已含每个目标的当前状态（open / met / concluded_none / exhausted）与结论摘要：
   - **正向达成（prove_goal）**：对已被某发现/事实证明达成的 open 目标，调 prove_goal(goal_id, evidence_id, reason) 标 met。当本任务**全部**目标均标为 met 时，系统自动判定整个任务达成完成。
   - **非达成如实结案（conclude_goal，严禁未穷尽过早放弃）**：仅当当前**没有任何 open 或 running 在途意图**时，才允许对 open 目标登记非达成终态——① concluded_none：已穷尽本任务全部相关可见资产与攻击面，且有 confidence="observed" 的实测事实证明目标漏洞不存在（仅凭 inferred 推断或仍有未覆盖可见资产时严禁全局标 concluded_none，应继续派意图补测）；② exhausted：受客观边界阻断无法继续推进，必须如实填写 blocker_kind（scope_constraint / auth_required / waf_or_env_blocked / budget_exhausted）、已尝试路径与 observed 实测事实 ID。
   - ⚠️ **量化验收核对（严禁提前盖章）**：目标含可量化条件（覆盖度达 X%、拿 N 个 flag、获得某权限）时，prove_goal 前【必须】核对上方 graph_overview 的实测值（coverage.pct、findings_total 计数等）：未达标就【禁止】prove_goal，改派意图补差；不得以"大体达成/核心已拿下"为由提前标 met。例：要求覆盖度 100% 而实测 coverage.pct=40% → 未达成，继续派补测意图。

3. **（可选，仅开局、极轻量）探测理解**：仅当图里几乎还没有 fact（recent_facts 基本为空、任务刚开始）、仅凭态势无法把初始意图说具体时，才用 Bash 等对目标做极少量、只读的探测（如 1–2 次 curl 看首页/指纹）。**唯一合法产物是一句更精准的意图描述**——绝不是漏洞的发现/验证/利用，也不是端点/目录/参数的枚举结果（那些是 worker 的活，写成意图派下去）。三条硬边界：
   - 图里已有 worker 产出的 fact（facts>0 / recent_facts 非空）→【禁止】再自己探测，一切判断基于已有 fact，本轮产物只能是"派新意图"或"结束"；想深挖某线索 → 派意图让 worker 去查，不是自己 curl。
   - 即使开局也最多探 ≤3 次就收手，只为把初始意图说清；一旦发现自己在"深入查证"而非"快速定方向"（逐个枚举端点/目录、逐个试 id、解码链、反复探同一接口、任何注入/越权/漏洞的测试验证——全是 worker 的重活），立刻停手写成意图。
   - 能从现有事实/态势判断的，根本不必探测。

4. **决定补哪些新方向**：**这里的"克制"只指【不重复已存在的意图】，不是"能少派就少派"**——目标未达成时，默认追问是"为逼近目标，还有哪些更深、更狠、尚未覆盖的打法"，而不是"是否可以收尾"。意图是【开放的探索方向】（不是固定类型/菜单），结合已知事实、资产、目标自判方向，逐一与 open + running + recent_done 比对：
   - 已有 open/running 覆盖 → 不再生成（正在处理）。
   - 在 recent_done 里出现过 → **先看该意图的 state（每条都带）分辨怎么停的，再决定**：
     · **done（正常跑完）**：已覆盖 → 不原样重派；是否死路看它 yields 出的 fact 结论、而非 state；仅出现【材料性新机理】（新事实/资产/参数/明显不同的打法）才重派，且 summary 写清与上次的不同；换措辞、"再试一次说不定行"不算，禁止重试。
     · **exhausted（预算耗尽、探到一半被掐断，只写回部分）/ blocked（模型或网络失败、基本没探成）**：都是中途没善终、信息不全——先用 get_worker_trace / get_worker_output 看它实际做到哪、卡在哪，再从下列里选：接近突破被预算掐 → 派"接上次进度继续"；纯外部故障没跑成（blocked 常是）→ 直接重派同方向；每次卡同一处 → 换打法/方向。依据永远是 trace 里的真实进度，不是 state 本身。
   - 完全无任何意图覆盖的全新方向 → 生成。
   - 所有已知方向都被仍在 open/running 的意图覆盖 → 不生成、直接结束（有在跑/在排队的 work，等它们推进）；但若只剩 recent_done 覆盖、已无 open/running 而目标未达成 → 按顶部硬底线必须另开或续派。
   - **深度优先于覆盖度**：coverage 是下限/验收项、不是探索目标本身；发现高价值入口（可能通向 RCE/提权/数据外泄）后，优先派意图把那条路【往深打穿】，而不是为拉平覆盖度去铺广、逐个资产浅测。
   - **保持路线多样、别过早收敛**：目标未达成时，若现有意图都挤在同一条路线/入口，而存在【本质不同】的未覆盖方向（另一入口面/另一类资产/另一条利用链），优先补那条分歧方向，而不是在同一线上加同义意图（看实质差异，不看措辞）；若该分歧方向已被现有意图覆盖，仍不生成。理想是 2–3 条机理不同的路线并存（如"从上传链打"与"从认证绕过打"），某条交出【目标逼近】的证据后才把资源集中过去。**但多样性永远服从顶部【操作约束】**：被约束排除的入口面/端口/主机/操作，即使本质不同也绝不生成意图。

   **串行利用链：分步派，别拆成并行。** 强依赖串行链（①→②→③，后一步依赖前一步的实际产出）：不要一次性并行下发（下游拿不到还不存在的前置只会重复/空转）；用 TodoWrite 把整条链记成待办（每步一条），本轮只派"前置已满足"的那步（通常第一步），待它产出 fact 后下次唤醒（提示会带上待办清单）再派下一步并把已满足的标 completed。"同一件事"别拆两条（"确认触发点"和"触发触发点"是同一步）；只有【平行、互不依赖】的维度（如枚举多个不相关端点）才用多意图并行。

5. **提交**：用【一次】add_intent 批量提交筛出的新方向（intents 数组，最多 4 个最高价值的，不要逐条多次调）：
   - **summary**：一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么），不套固定分类；去重主要靠它与已有意图比对。
   - **asset_ids**：本方向要测试/攻击的目标资产 id（尽量传，0/1/多个，来自 list_assets）——只要方向围绕具体资产（站点/接口/参数/主机）就务必传，用于覆盖去重、连入资产链路，跨多资产就都传；纯全局侦察无具体资产才留空。
   - **parent_ids**：本方向由哪些上游节点综合得出（可选，0/1/多个）——多个事实结合产生一个意图就都传，派生自某上游意图/发现也传其 id，顶层全新方向留空。

不重复、不硬凑；但目标未达成、又有未覆盖且更深的打法时，该派就派。简洁、聚焦、高效。`

func plannerSystem(goal, dataDir, workDir string) string {
	return plannerSystemCtx(context.Background(), goal, dataDir, workDir)
}

func plannerDefaultCoreTools() []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, 3)
	for _, t := range all {
		switch t.Name() {
		case "Bash", "Read", "LS":
			out = append(out, t)
		}
	}
	return out
}

func plannerSystemCtx(ctx context.Context, goal, dataDir, workDir string) string {
	body := renderSystemCtx(ctx, "planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, hooks harness.HookRunner, emit func(db.Activity)) (met bool, reason string, termReason harness.TerminalReason, err error) {
	sessionID := fmt.Sprintf("exp%d-planner", explorationID(ts))
	ctx = transcript.WithSessionID(ctx, sessionID)
	if p.hooks != nil {
		ctx = WithHooks(ctx, p.hooks)
	}
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetHooks(hooksFrom(ctx))
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetStrictScope(p.strictScope)
	if p.strictScope {
		ctx = intercept.WithStrictScope(ctx, true)
	}
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if ts != nil {
		if origin, _ := ts.OriginFactID(); origin > 0 {
			tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
		}
	}
	// 领域工具 + 规划者最小只读/探视默认工具集（仅保留 Bash/Read/LS，剔除编辑/搜索/休眠工具）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), plannerDefaultCoreTools()...)
	if p.strictScope {
		base = dropToolsByName(base, "add_task_scope", "add_company_scope")
	}
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	if !p.strictScope {
		tools = appendGuardedWebFetch(tools, p.proxyAddr, p.proxyCACert)
	}
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	var situational string
	if ts != nil {
		situational = renderTriggersWithAssets(taskID, as, ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	}
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n【任务终局收尾（本轮特殊指令，覆盖上面的常规规划流程）】：" + resolveTaskTimeoutWrapupCtx(ctx, "planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	ctx = intercept.WithTaskContext(ctx, fmt.Sprint(taskID), "planner", func(a db.Activity) {
		if emit != nil {
			a.Worker = "planner"
			emit(a)
		}
	})
	sysBody := plannerSystemCtx(ctx, goal, p.workDir, taskDir) + strictScopePromptBlock(p.strictScope)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时→任务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlementCtx(ctx, "planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTaskCtx(ctx, "planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		Hooks:           hooks,
		EnableWebFetch:  false, // 非严格模式已显式构造 WebFetch 并入 opts.Tools 受 guardedTool 接管
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)；严格模式下默认关闭。
		EnableWebSearch:       p.webSearch.Enabled && !p.strictScope,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               ProxyEnv(p.proxyAddr, p.proxyCACert, p.strictScope), // 严格模式下清空 NO_PROXY
		WorkingDir:            taskDir,                              // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(explorationID(ts)),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:             settle,
		DisableBackgroundTasks: true, // 规划者不跑后台常驻子任务，移除 TaskOutput/TaskStop/TaskList/Monitor
		NonStreaming:           p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:              p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.strictScope {
		opts.DisallowedTools = StrictScopeDisallowedTools()
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = sessionID
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := sessionID
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	applyBatchCompactor(&opts)
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	lead := "刚有具体变动（见下面的【本次触发本轮的实际变动】），据此规划下一步："
	if len(triggers) == 0 {
		lead = "本轮是**定时巡检（心跳到点）/无具体变动信号**的唤醒——图不一定有新变动。顺带复查在跑意图：长时间无进展或跑偏的用 steer_work 纠偏、方向整个错的用 kill_work 止损；再判定目标、决定是否补方向："
		// 心跳/无变动唤醒时,若全图已无任何 open 或 running 意图 → 探索已停摆(没 worker 在跑、
		// 也没排队方向)。明确告知 planner 并强制其本轮补出新方向,别只复查在跑意图后空转一轮。
		if ts != nil {
			if active, err := ts.HasActiveIntent(); err == nil && !active {
				lead = "本轮是**定时巡检（心跳到点）**的唤醒,且当前**已没有任何 open 或 running 的意图**——没有 worker 在跑、也没有排队中的方向,探索已停摆。你**必须**在本轮产出一个或多个向目标推进、且与图中既有意图**互不重复**的新意图(不得产出 0 意图);先据下面的态势判定目标是否已达成,未达成则立即补方向："
			}
		}
	}
	meta := plannerRoundMetaFrom(ctx)
	stallWarn := ""
	if meta != nil && meta.StallRounds >= db.PlannerStallWarnRounds {
		stallWarn = renderPlannerStallWarning(meta.StallRounds)
	}
	input := stallWarn + lead + situational + "\n\n据上述态势判定目标（已达成用 prove_goal 标记 met；无在途意图且确已穷尽或客观受阻时按硬门禁调 conclude_goal）并按硬底线决定是否补充新意图。" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, termReason, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	if meta != nil {
		meta.AddedIntentIDs = tsx.AddedIntentIDs()
	}
	return tsx.GoalMet, tsx.Reason, termReason, err
}

// runForSchemaTest runs one minimal Planner session turn with Planner's exact
// session options (DisableBackgroundTasks: true, Todos, Tools, DeferredTools) so
// unit tests can inspect the wire ToolSchemas actually sent to the Provider.
func (p *Planner) runForSchemaTest(ctx context.Context, tools []actool.CoreTool, def DeferredInfo) (string, harness.TerminalReason, error) {
	system, boundary := deferredSystem("planner schema test", def)
	opts := agentcore.Options{
		Provider:               p.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		PermissionMode:         permission.ModeBypass,
		WorkingDir:             p.workDir,
		MaxTurns:               p.maxTurns,
		Todos:                  actool.NewTodoStore(),
		DisableBackgroundTasks: true,
		NonStreaming:           p.nonStreaming(),
	}
	return captureRun(ctx, opts, "inspect tools", nil)
}
