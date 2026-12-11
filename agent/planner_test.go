package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type scriptedPlannerProvider struct {
	requests  []llm.CompletionRequest
	toolCalls []string
	onTurn    func(turn int, req llm.CompletionRequest) (llm.Message, string)
}

func (p *scriptedPlannerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *scriptedPlannerProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests = append(p.requests, req)
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolUse {
				p.toolCalls = append(p.toolCalls, b.Name)
			}
		}
	}
	turn := len(p.requests)
	msg, stop := p.onTurn(turn, req)
	return msg, stop, llm.Usage{InputTokens: 100, OutputTokens: 30}, nil
}

func allUserMessagesText(req llm.CompletionRequest) string {
	var parts []string
	for _, m := range req.Messages {
		if m.Role == llm.RoleUser {
			for _, b := range m.Content {
				if b.Type == llm.BlockText {
					parts = append(parts, b.Text)
				}
			}
		}
	}
	return strings.Join(parts, "\n")
}

func TestPlannerPushOverPullInjectsCommittedNodesAndCompletesWithoutPullTools(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve, ToolAugment, FindingTrafficBindingEnabled
	t.Cleanup(func() {
		ToolResolve, ToolAugment, FindingTrafficBindingEnabled = oldResolve, oldAugment, oldPolicy
	})
	ToolResolve = nil
	ToolAugment = nil
	FindingTrafficBindingEnabled = nil

	pg := openExplorationSQLiteFixture(t)
	if _, err := pg.Exec(`
INSERT INTO explorations(id, description, goal) VALUES (1, 'Shiro RCE 渗透', '获取 payment.target.local RCE');
INSERT INTO tasks(id, exploration_id, description, goal, status) VALUES (10, 1, 'Shiro RCE 渗透', '获取 payment.target.local RCE', 'running');`); err != nil {
		t.Fatal(err)
	}
	ts := pg.Exploration(1)

	if _, err := ts.AddNode(db.KindGoal, map[string]any{"text": "获取 payment.target.local RCE"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	intentID, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "检测 https://payment.target.local/login Shiro 密钥与鉴权"}, 10, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    "识别 Shiro 1.2.4 默认密钥 kPH+bIxk5D2deZiIxcaaaA== 可解密",
		"detail":     "RememberMe Cookie 触发 URLDNS 回连，且服务端存在 CommonsBeanutils1 依赖链",
		"evidence":   "curl -k -b 'rememberMe=...' https://payment.target.local/login -> deleteMe header absent",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intentID, db.RelYields, factID); err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := ts.AddNode(db.KindFinding, map[string]any{
		"name":      "Shiro 默认密钥 RememberMe 反序列化",
		"vulnclass": "deserialization",
		"severity":  "critical",
		"summary":   "payment.target.local /login 存在 Shiro 默认密钥反序列化",
		"evidence":  "POST /login Cookie: rememberMe=<CB1-Echo-Payload> -> X-Echo: uid=0(root)",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intentID, db.RelYields, findingNodeID); err != nil {
		t.Fatal(err)
	}

	prov := &scriptedPlannerProvider{
		onTurn: func(turn int, _ llm.CompletionRequest) (llm.Message, string) {
			if turn == 1 {
				rawInput, _ := json.Marshal(map[string]any{
					"intents": []map[string]any{
						{
							"summary":      "利用已证实的 Shiro CB1 链在 https://payment.target.local/login 读取目标内网配置并完成目标取证",
							"derived_from": []int64{factID, findingNodeID},
							"priority":     10,
						},
					},
				})
				return llm.Message{
					Role: llm.RoleAssistant,
					Content: []llm.ContentBlock{
						{
							Type:  llm.BlockToolUse,
							ID:    "call_add_intent_1",
							Name:  "add_intent",
							Input: rawInput,
						},
					},
				}, "tool_use"
			}
			return llm.Message{
				Role:    llm.RoleAssistant,
				Content: []llm.ContentBlock{llm.TextBlock("已依据直推的事实与漏洞证据直接派发下一步利用意图。")},
			}, "end_turn"
		},
	}

	pl := NewPlanner(prov, "claude-planner-s3", t.TempDir(), nil, 128000, 4)
	pl.SetNonStreaming(func() bool { return true })

	triggers := []TriggerEvent{
		{
			Kind:           "done",
			IntentID:       intentID,
			RunID:          "task10-i1-run1",
			EndState:       "done",
			Conclusion:     "已完成 Shiro RememberMe 密钥检测与 CB1 回显验证，确认 root 权限执行。",
			HasRunSnapshot: true,
			NodeIDs:        []int64{findingNodeID, factID},
			NewAssetsTotal: 6,
			NewAssetsByType: map[string]int{
				"endpoint":  5,
				"subdomain": 1,
			},
		},
	}

	_, _, _, err = pl.Plan(t.Context(), 10, nil, ts, "获取 payment.target.local RCE", triggers, nil, nil)
	if err != nil {
		t.Fatalf("Planner.Plan failed: %v", err)
	}
	var openCount int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=1 AND kind='intent' AND state='open'`).Scan(&openCount); err != nil || openCount != 1 {
		t.Fatalf("expected Planner to add 1 open follow-up intent, got count=%d err=%v", openCount, err)
	}
	if len(prov.requests) == 0 {
		t.Fatal("provider captured 0 requests")
	}

	userMsg := allUserMessagesText(prov.requests[0])
	for _, want := range []string{
		"已完成 Shiro RememberMe 密钥检测与 CB1 回显验证",
		"本次新关联资产 6 条（endpoint×5, subdomain×1）",
		"CommonsBeanutils1 依赖链",
		"deleteMe header absent",
		"critical",
		"X-Echo: uid=0(root)",
	} {
		if !strings.Contains(userMsg, want) {
			t.Fatalf("Planner first user message missing pushed evidence %q:\n%s", want, userMsg)
		}
	}

	// Scripted Planner finished scheduling in 1 tool call without pulling node_detail or get_worker_output.
	for _, tcName := range prov.toolCalls {
		if tcName == "node_detail" || tcName == "get_worker_output" {
			t.Fatalf("Planner unexpectedly called pull tool %q despite pushed evidence", tcName)
		}
	}

	// Raw DB payloads must remain completely untruncated/unmutated.
	factNode, err := ts.GetNode(factID)
	if err != nil || factNode == nil || !strings.Contains(string(factNode.Payload), "CommonsBeanutils1 依赖链") {
		t.Fatalf("raw DB fact payload was unexpectedly altered: %v", err)
	}
}

func TestRenderTriggersEnforcesDual1200And6000RuneCapsAndPrioritizesFindings(t *testing.T) {
	pg := openExplorationSQLiteFixture(t)
	if _, err := pg.Exec(`
INSERT INTO explorations(id, description, goal) VALUES (1, 'Cap test', 'goal');
INSERT INTO tasks(id, exploration_id, description, goal, status) VALUES (10, 1, 'Cap test', 'goal', 'running');`); err != nil {
		t.Fatal(err)
	}
	ts := pg.Exploration(1)

	// 1. Single huge fact + huge conclusion -> each item capped at <= 1,200 runes while DB payload stays > 3,000 runes.
	intent1, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "单条超长证据测试"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	hugeDetail := "详细观察：" + strings.Repeat("超长中文响应体与参数枚举特征记录段", 220) // > 3,500 runes
	hugeFactID, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    "单条超长事实摘要",
		"detail":     hugeDetail,
		"evidence":   "curl -i https://example.com/huge -> 200 OK",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	snaps := HydrateTriggerNodeSnapshots(ts, []int64{hugeFactID})
	if len(snaps) != 1 {
		t.Fatalf("expected 1 hydrated snapshot, got %d", len(snaps))
	}
	formattedSingle := formatTriggerNodeFull(intent1, snaps[0])
	if !utf8.ValidString(formattedSingle) || utf8.RuneCountInString(formattedSingle) > MaxTriggerItemRunes {
		t.Fatalf("single node block exceeded %d runes: got %d", MaxTriggerItemRunes, utf8.RuneCountInString(formattedSingle))
	}
	if !strings.Contains(formattedSingle, "node_detail") {
		t.Fatalf("truncated node block missing node_detail hint:\n%s", formattedSingle)
	}

	rawNodeAfter, err := ts.GetNode(hugeFactID)
	if err != nil || utf8.RuneCountInString(string(rawNodeAfter.Payload)) < 3500 {
		t.Fatalf("DB raw payload must stay intact (>3500 runes), got %d", utf8.RuneCountInString(string(rawNodeAfter.Payload)))
	}

	// 2. Multi-worker burst: 4 workers × 2,500-rune conclusions + 2 findings + 8 huge facts + 50 new assets
	// -> entire renderTriggers output MUST stay strictly <= 6,000 Unicode runes, findings prioritized over facts,
	//    and new assets rendered ONLY as compact count + type distribution!
	var burst []TriggerEvent
	var findingMarker string
	for w := 0; w < 4; w++ {
		iid, err := ts.AddNode(db.KindIntent, map[string]any{"summary": fmt.Sprintf("并发意图 #%d", w+1)}, 5, "done", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		var nodeIDs []int64
		if w < 2 {
			marker := fmt.Sprintf("CRITICAL_FINDING_EVIDENCE_MARKER_%d", w+1)
			if w == 0 {
				findingMarker = marker
			}
			fid, err := ts.AddNode(db.KindFinding, map[string]any{
				"name":      fmt.Sprintf("高危漏洞 #%d", w+1),
				"vulnclass": "sqli",
				"severity":  "high",
				"summary":   fmt.Sprintf("接口 /api/v%d/order 存在报错注入", w+1),
				"evidence":  marker + " :: " + strings.Repeat("报错注入回显载荷证据", 40),
			}, 0, "confirmed", "work", nil)
			if err != nil {
				t.Fatal(err)
			}
			nodeIDs = append(nodeIDs, fid)
		}
		for f := 0; f < 2; f++ {
			fctID, err := ts.AddNode(db.KindFact, map[string]any{
				"summary":    fmt.Sprintf("并发事实 w%d-f%d", w+1, f+1),
				"detail":     strings.Repeat("大段目录扫描与参数爆破中间观测数据", 160),
				"confidence": "observed",
			}, 0, "confirmed", "work", nil)
			if err != nil {
				t.Fatal(err)
			}
			nodeIDs = append(nodeIDs, fctID)
		}
		burst = append(burst, TriggerEvent{
			Kind:            "done",
			IntentID:        iid,
			RunID:           fmt.Sprintf("burst-run-%d", w+1),
			EndState:        "done",
			Conclusion:      strings.Repeat("工作线程长篇总结输出段落", 220),
			HasRunSnapshot:  true,
			NodeIDs:         nodeIDs,
			NewAssetsTotal:  50,
			NewAssetsByType: map[string]int{"endpoint": 45, "service": 5},
		})
	}

	renderedBurst := renderTriggers(ts, burst)
	if !utf8.ValidString(renderedBurst) {
		t.Fatal("renderedBurst contains invalid UTF-8")
	}
	totalRunes := utf8.RuneCountInString(renderedBurst)
	if totalRunes > MaxTriggerTotalRunes {
		t.Fatalf("renderTriggers exceeded MaxTriggerTotalRunes (%d): got %d runes\n%s", MaxTriggerTotalRunes, totalRunes, renderedBurst)
	}
	if !strings.Contains(renderedBurst, findingMarker) {
		t.Fatalf("expected high-priority finding detail (%s) to survive 6000-rune budget:\n%s", findingMarker, renderedBurst)
	}
	if !strings.Contains(renderedBurst, "详情调 node_detail") {
		t.Fatalf("expected lower-priority overflow facts to degrade to single-line summary:\n%s", renderedBurst)
	}
	if !strings.Contains(renderedBurst, "本次新关联资产 50 条（endpoint×45, service×5）") {
		t.Fatalf("expected compact new asset count+type summary:\n%s", renderedBurst)
	}
}

func TestPlannerPureHeartbeatInjectsZeroHistoricalWorkerOutputs(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve, ToolAugment, FindingTrafficBindingEnabled
	t.Cleanup(func() {
		ToolResolve, ToolAugment, FindingTrafficBindingEnabled = oldResolve, oldAugment, oldPolicy
	})
	ToolResolve = nil
	ToolAugment = nil
	FindingTrafficBindingEnabled = nil

	pg := openExplorationSQLiteFixture(t)
	if _, err := pg.Exec(`
INSERT INTO explorations(id, description, goal) VALUES (1, 'Heartbeat test', 'goal');
INSERT INTO tasks(id, exploration_id, description, goal, status) VALUES (10, 1, 'Heartbeat test', 'goal', 'running');`); err != nil {
		t.Fatal(err)
	}
	ts := pg.Exploration(1)
	if _, err := ts.AddNode(db.KindGoal, map[string]any{"text": "goal"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.AddNode(db.KindFact, map[string]any{
		"summary":    "历史事实摘要",
		"detail":     "HISTORICAL_SECRET_FACT_DETAIL_SHOULD_NOT_BE_PUSHED_ON_HEARTBEAT",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil); err != nil {
		t.Fatal(err)
	}

	prov := &scriptedPlannerProvider{
		onTurn: func(_ int, _ llm.CompletionRequest) (llm.Message, string) {
			return llm.Message{
				Role:    llm.RoleAssistant,
				Content: []llm.ContentBlock{llm.TextBlock("心跳检查完毕。")},
			}, "end_turn"
		},
	}
	pl := NewPlanner(prov, "claude-planner-s3", t.TempDir(), nil, 128000, 2)
	pl.SetNonStreaming(func() bool { return true })

	if _, _, _, err := pl.Plan(t.Context(), 10, nil, ts, "goal", nil, nil, nil); err != nil {
		t.Fatalf("Planner.Plan heartbeat failed: %v", err)
	}
	userMsg := allUserMessagesText(prov.requests[0])
	if strings.Contains(userMsg, "【本次触发本轮的实际变动") {
		t.Fatalf("pure heartbeat should have empty trigger block:\n%s", userMsg)
	}
	if strings.Contains(userMsg, "HISTORICAL_SECRET_FACT_DETAIL_SHOULD_NOT_BE_PUSHED_ON_HEARTBEAT") {
		t.Fatalf("pure heartbeat leaked historical fact detail:\n%s", userMsg)
	}
}

func TestSummarizeNewTaskAssetsIsolatesCrossTaskIDs(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	taskA, err := d.CreateTask("asset push A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskA.ID) })
	taskB, err := d.CreateTask("asset push B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskB.ID) })

	as := d.Assets()
	marker := fmt.Sprintf("pushiso%d", time.Now().UnixNano())
	domA := marker + "-a.invalid"
	domB := marker + "-b.invalid"

	epA1, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + domA + "/p1", Method: "GET", TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	epA2, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + domA + "/p2", Method: "POST", TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	subA, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "sub." + domA, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	foreignEpB, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + domB + "/secret", Method: "GET", TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec("DELETE FROM assets WHERE root_domain IN ($1,$2) OR id IN ($3,$4,$5,$6)", domA, domB, epA1, epA2, subA, foreignEpB)
	})

	total, byType := SummarizeNewTaskAssets(taskA.ID, as, []int64{epA1, epA2, subA, foreignEpB, epA1})
	if total != 3 || byType["endpoint"] != 2 || byType["subdomain"] != 1 {
		t.Fatalf("SummarizeNewTaskAssets(taskA) = (%d, %v), want (3, endpoint:2 subdomain:1)", total, byType)
	}
}

func TestConcludeGoalThreeHardGatesAndMixedProveGoalSemantics(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	tk, err := d.CreateTask("s3-4a-gates", "验证 conclude_goal 三道硬门禁", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	as := d.Assets()
	es := d.Exploration(tk.ExplorationID)
	marker := fmt.Sprintf("gate%d", time.Now().UnixNano())
	ssoURL := fmt.Sprintf("https://sso.%s.invalid/login", marker)
	apiURL := fmt.Sprintf("https://api.%s.invalid/pay", marker)

	ssoID, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: ssoURL, Method: "POST", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	apiID, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: apiURL, Method: "POST", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1 OR id IN ($2,$3)`, marker+".invalid", ssoID, apiID)
	})

	globalGoalID, err := es.AddGoal(map[string]any{"text": "挖掘目标系统所有高危注入与越权漏洞"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	scopedGoalID, err := es.AddGoal(map[string]any{"text": fmt.Sprintf("检测 %s 登录口是否存在 SQL 注入", ssoURL)}, "human")
	if err != nil {
		t.Fatal(err)
	}
	blockedGoalID, err := es.AddGoal(map[string]any{"text": "突破内网管理后台认证"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	originID, _ := es.OriginFactID()
	_ = es.Anchor(originID, ssoID)
	_ = es.Anchor(originID, apiID)

	inferredFactID, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "初步猜测无注入",
		"confidence": "inferred",
	}, 0, "confirmed", "work#1", []int64{ssoID})
	if err != nil {
		t.Fatal(err)
	}
	observedSsoFactID, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "登录口全部参数经布尔/时间/报错 payload 实测无注入",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", []int64{ssoID})
	if err != nil {
		t.Fatal(err)
	}

	tools := NewToolSet(es, "planner")
	tools.SetTaskID(tk.ID)
	tools.SetAssetStore(as, as.Companies())
	callConclude := func(payload map[string]any) (string, bool) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		res, err := tools.concludeGoal().Call(t.Context(), raw, nil)
		if err != nil {
			t.Fatalf("conclude_goal unexpected Go err: %v", err)
		}
		return res.Flatten(), res.IsError
	}

	// Gate 1: Reject while an open or running intent exists!
	activeIntentID, err := es.AddIntent(map[string]any{"summary": "在跑探测"}, 5, []int64{apiID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      scopedGoalID,
		"state":        "concluded_none",
		"evidence_ids": []int64{observedSsoFactID},
		"reason":       "试图抢先结案",
	}); !isErr || !strings.Contains(msg, "硬门禁 1") {
		t.Fatalf("Gate 1 failed to block conclude_goal with open intent: isErr=%v msg=%s", isErr, msg)
	}
	_ = es.SetIntentState(activeIntentID, "done")

	// Gate 2a: Reject origin fact and inferred-only fact!
	for _, badEv := range []int64{originID, inferredFactID} {
		if msg, isErr := callConclude(map[string]any{
			"goal_id":         scopedGoalID,
			"state":           "concluded_none",
			"evidence_ids":    []int64{badEv},
			"scope_asset_ids": []int64{ssoID},
			"reason":          "仅凭猜测结案",
		}); !isErr || !strings.Contains(msg, "硬门禁 2") {
			t.Fatalf("Gate 2a failed to block bad evidence #%d: isErr=%v msg=%s", badEv, isErr, msg)
		}
	}

	// Gate 2b: apiID (plus derived root/subdomains) are still uncovered!
	// Unscoped global goal MUST be rejected both without scope_asset_ids AND when cheating with scope_asset_ids=[ssoID]!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      globalGoalID,
		"state":        "concluded_none",
		"evidence_ids": []int64{observedSsoFactID},
		"reason":       "未测完 api 就想全局结案",
	}); !isErr || !strings.Contains(msg, "uncovered") {
		t.Fatalf("Gate 2b failed to block global concluded_none with uncovered assets: isErr=%v msg=%s", isErr, msg)
	}
	if msg, isErr := callConclude(map[string]any{
		"goal_id":         globalGoalID,
		"state":           "concluded_none",
		"evidence_ids":    []int64{observedSsoFactID},
		"scope_asset_ids": []int64{ssoID},
		"reason":          "企图借局部资产欺骗全局目标门禁",
	}); !isErr || !strings.Contains(msg, "未限定在资产") {
		t.Fatalf("Gate 2b failed to block mismatched scope_asset_ids on global goal: isErr=%v msg=%s", isErr, msg)
	}

	// Genuine target-scoped goal (scopedGoalID mentions ssoURL, and ssoID is covered) -> ALLOWED!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":         scopedGoalID,
		"state":           "concluded_none",
		"evidence_ids":    []int64{observedSsoFactID},
		"scope_asset_ids": []int64{ssoID},
		"scope_basis":     "该目标仅针对 sso 登录口",
		"reason":          "sso 登录口全参数已实测覆盖排除 SQLi",
	}); isErr {
		t.Fatalf("target-scoped concluded_none should succeed, got error: %s", msg)
	}

	// Gate 3: exhausted requires valid blocker_kind + observed fact!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      blockedGoalID,
		"state":        "exhausted",
		"evidence_ids": []int64{observedSsoFactID},
		"reason":       "缺少 blocker_kind",
	}); !isErr || !strings.Contains(msg, "硬门禁 3") {
		t.Fatalf("Gate 3 failed to block missing blocker_kind: isErr=%v msg=%s", isErr, msg)
	}
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      blockedGoalID,
		"state":        "exhausted",
		"blocker_kind": "auth_required",
		"evidence_ids": []int64{observedSsoFactID},
		"reason":       "管理后台强制双因素硬件 Key 认证，无凭据无法继续深入",
	}); isErr {
		t.Fatalf("valid exhausted conclude_goal failed: %s", msg)
	}
	if tools.GoalMet {
		t.Fatal("conclude_goal must never set GoalMet=true")
	}

	// Now prove globalGoalID via prove_goal: since scopedGoalID=concluded_none & blockedGoalID=exhausted,
	// AllConcluded=true but AllMet=false -> ToolSet.GoalMet MUST stay false!
	findingID, err := es.AddNode(db.KindFinding, map[string]any{
		"summary":   "api/pay 越权支付",
		"vulnclass": "idor",
		"severity":  "high",
	}, 0, "confirmed", "work#2", []int64{apiID})
	if err != nil {
		t.Fatal(err)
	}
	proveRaw, _ := json.Marshal(map[string]any{
		"goal_id":     globalGoalID,
		"evidence_id": findingID,
		"reason":      "已检出高危越权漏洞",
	})
	proveRes, err := tools.proveGoal().Call(t.Context(), proveRaw, nil)
	if err != nil || proveRes.IsError {
		t.Fatalf("prove_goal failed: %s (%v)", proveRes.Flatten(), err)
	}
	if tools.GoalMet {
		t.Fatalf("mixed goal completion (met + concluded_none + exhausted) must NOT set GoalMet=true (got msg=%s)", proveRes.Flatten())
	}
}

func TestPlannerStallWarningInjectedAfterThreeRoundsWithoutMutatingSystemPrompt(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve, ToolAugment, FindingTrafficBindingEnabled
	t.Cleanup(func() {
		ToolResolve, ToolAugment, FindingTrafficBindingEnabled = oldResolve, oldAugment, oldPolicy
	})
	ToolResolve = nil
	ToolAugment = nil
	FindingTrafficBindingEnabled = nil

	pg := openExplorationSQLiteFixture(t)
	if _, err := pg.Exec(`
INSERT INTO explorations(id, description, goal) VALUES (1, 'Stall warn test', 'goal');
INSERT INTO tasks(id, exploration_id, description, goal, status) VALUES (10, 1, 'Stall warn test', 'goal', 'running');`); err != nil {
		t.Fatal(err)
	}
	ts := pg.Exploration(1)
	_, _ = ts.AddGoal(map[string]any{"text": "goal"}, "user")

	prov := &scriptedPlannerProvider{
		onTurn: func(_ int, _ llm.CompletionRequest) (llm.Message, string) {
			return llm.Message{
				Role:    llm.RoleAssistant,
				Content: []llm.ContentBlock{llm.TextBlock("收到收敛提示。")},
			}, "end_turn"
		},
	}
	pl := NewPlanner(prov, "claude-planner-s3b", t.TempDir(), nil, 128000, 2)
	pl.SetNonStreaming(func() bool { return true })

	// Round with StallRounds=2 (<3): NO stall warning.
	meta2 := &PlannerRoundMeta{StallRounds: 2}
	if _, _, _, err := pl.Plan(WithPlannerRoundMeta(t.Context(), meta2), 10, nil, ts, "goal", nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Round with StallRounds=3 (>=3): stall warning injected in User Input, System prompt byte-identical!
	meta3 := &PlannerRoundMeta{StallRounds: 3}
	if _, _, _, err := pl.Plan(WithPlannerRoundMeta(t.Context(), meta3), 10, nil, ts, "goal", nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	req2, req3 := prov.requests[0], prov.requests[1]
	sys2, _ := json.Marshal(req2.System)
	sys3, _ := json.Marshal(req3.System)
	if string(sys2) != string(sys3) {
		t.Fatal("stall warning mutated static System prompt and broke Prompt Cache prefix!")
	}
	if strings.Contains(allUserMessagesText(req2), "连续无实质进展收敛预警") {
		t.Fatal("stall warning injected prematurely at StallRounds=2")
	}
	if !strings.Contains(allUserMessagesText(req3), "连续无实质进展收敛预警") {
		t.Fatalf("stall warning missing at StallRounds=3:\n%s", allUserMessagesText(req3))
	}
}

func TestRecordFactDefaultConfidenceAndUnifiedCoverageGate(t *testing.T) {
	d := openIsolatedTestDB(t)
	as := d.Assets()
	task, err := d.CreateTask("p1-2-unified-coverage", "验证全资产覆盖与默认 confidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)

	// Use IP + endpoint (or two endpoints under a declared subdomain scope) to control exact visible asset set.
	ip1, err := as.UpsertIP(db.UpsertIPReq{IP: "198.51.100.41", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ip2, err := as.UpsertIP(db.UpsertIPReq{IP: "198.51.100.42", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	goal1, err := es.AddGoal(map[string]any{"text": "排查双节点命令注入"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	goal2, err := es.AddGoal(map[string]any{"text": "排查双节点反序列化"}, "human")
	if err != nil {
		t.Fatal(err)
	}

	workerTools := NewToolSet(es, "work#1")
	workerTools.SetTaskID(task.ID)
	workerTools.SetAssetStore(as, as.Companies())

	// 1. record_fact WITHOUT confidence parameter must default persisted payload["confidence"] to "observed".
	rfRaw, _ := json.Marshal(map[string]any{
		"summary":   "198.51.100.41 全部开放端口实测无命令注入",
		"evidence":  "nmap/curl 实测回显正常静态 JSON",
		"asset_ids": []int64{ip1},
	})
	rfRes, err := workerTools.recordFact().Call(t.Context(), rfRaw, nil)
	if err != nil || rfRes.IsError {
		t.Fatalf("record_fact failed: %s (%v)", rfRes.Flatten(), err)
	}
	facts, err := es.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	var defaultObsFactID int64
	for _, fn := range facts {
		if fn.State == "origin" {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(fn.Payload, &p)
		if p["confidence"] != "observed" {
			t.Fatalf("record_fact omitted confidence persisted %v, want 'observed'", p["confidence"])
		}
		defaultObsFactID = fn.ID
	}
	if defaultObsFactID == 0 {
		t.Fatal("failed to locate newly recorded fact")
	}

	// Also insert a legacy fact node whose JSON payload omitted "confidence" completely.
	legacyFactID, err := es.AddNode(db.KindFact, map[string]any{
		"summary": "历史旧节点未写 confidence 字段",
	}, 5, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Anchor ONLY an inferred fact on ip2:
	// TaskAssetOverview and InspectVisibleAssetCoverage MUST still report ip2 as uncovered,
	// blocking global conclude_goal(state="concluded_none")!
	if _, err := es.AddNode(db.KindFact, map[string]any{
		"summary":    "推测 198.51.100.42 可能与 41 同构",
		"confidence": "inferred",
	}, 5, "confirmed", "work#1", []int64{ip2}); err != nil {
		t.Fatal(err)
	}

	plannerTools := NewToolSet(es, "planner")
	plannerTools.SetTaskID(task.ID)
	plannerTools.SetAssetStore(as, as.Companies())
	if _, err := plannerTools.addTaskScope().Call(t.Context(),
		json.RawMessage(`{"kind":"cidr","value":"198.51.100.40/29","reason":"cover ip1 and ip2"}`), nil); err != nil {
		t.Fatal(err)
	}

	ovInferred, err := as.TaskAssetOverview(t.Context(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	covByID := map[int64]db.AssetOverviewCoverage{}
	for _, it := range ovInferred.Items {
		covByID[it.ID] = it.Coverage
	}
	if covByID[ip1] != db.AssetCoverageCovered || covByID[ip2] != db.AssetCoverageUncovered {
		t.Fatalf("TaskAssetOverview coverage mismatch (inferred fact must NOT mark ip2 covered): %+v", ovInferred.Items)
	}
	snapInferred, err := as.InspectVisibleAssetCoverage(t.Context(), task.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snapInferred.TotalVisible != 2 || snapInferred.CoveredVisible != 1 || snapInferred.UncoveredVisible != 1 {
		t.Fatalf("InspectVisibleAssetCoverage counted inferred fact as covered: %+v", snapInferred)
	}
	if covUI, err := as.TaskCoverageWithSources(task.ID); err != nil || covUI.Denominator != 2 || covUI.Tested != 1 {
		t.Fatalf("TaskCoverageWithSources diverged from gate on inferred fact: cov=%+v err=%v", covUI, err)
	}
	if covSingle, err := as.TaskCoverage(task.ID, task.ExplorationID); err != nil || covSingle.Denominator != 2 || covSingle.Tested != 1 {
		t.Fatalf("TaskCoverage diverged from gate on inferred fact: cov=%+v err=%v", covSingle, err)
	}
	if untested, totalUntested, err := as.ListUntestedAssetsWithSources(task.ID, "", 10, 0); err != nil || totalUntested != 1 || len(untested) != 1 || untested[0].ID != ip2 {
		t.Fatalf("ListUntestedAssetsWithSources failed to keep inferred-only ip2 in backlog: total=%d items=%+v err=%v", totalUntested, untested, err)
	}

	callConclude := func(args map[string]any) (string, bool) {
		raw, _ := json.Marshal(args)
		res, callErr := plannerTools.concludeGoal().Call(t.Context(), raw, nil)
		if callErr != nil {
			t.Fatal(callErr)
		}
		return res.Flatten(), res.IsError
	}

	// Global concluded_none MUST be blocked by Hard Gate 2b because ip2 only has an inferred fact!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      goal1,
		"state":        "concluded_none",
		"evidence_ids": []int64{defaultObsFactID},
		"reason":       "ip2 只有 inferred 事实就试图全局结案",
	}); !isErr || !strings.Contains(msg, "uncovered") {
		t.Fatalf("conclude_goal allowed inferred-only asset coverage to pass Gate 2b: isErr=%v msg=%s", isErr, msg)
	}

	// Gate 2a compatibility: legacy empty-confidence fact MUST pass Gate 2a on state="exhausted"!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      goal2,
		"state":        "exhausted",
		"blocker_kind": "waf_or_env_blocked",
		"evidence_ids": []int64{legacyFactID},
		"reason":       "WAF 阻断反序列化探测载荷",
	}); isErr {
		t.Fatalf("legacy omitted-confidence fact rejected by conclude_goal Gate 2a: %s", msg)
	}

	// 3. Anchor a confirmed finding node to ip2 (without adding an observed fact on ip2):
	// TaskAssetOverview, InspectVisibleAssetCoverage, and FinishPlannerRound MUST all count ip2 as covered!
	if _, err := es.RecordFinding(t.Context(), db.RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "rce",
		Name:          "ip2 debug console",
		Severity:      "high",
		Summary:       "198.51.100.42 暴露未授权调试端点",
		Evidence:      "GET /debug -> 200",
		Worker:        "work#1",
		AssetIDs:      []int64{ip2},
	}); err != nil {
		t.Fatal(err)
	}

	ovFinding, err := as.TaskAssetOverview(t.Context(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range ovFinding.Items {
		if it.Coverage != db.AssetCoverageCovered {
			t.Fatalf("confirmed finding did not mark asset #%d covered in TaskAssetOverview: %+v", it.ID, it)
		}
	}
	snapFinding, err := as.InspectVisibleAssetCoverage(t.Context(), task.ID, []int64{ip2})
	if err != nil {
		t.Fatal(err)
	}
	if snapFinding.UncoveredVisible != 0 || !snapFinding.AllScopedCovered {
		t.Fatalf("confirmed finding did not mark ip2 covered in InspectVisibleAssetCoverage: %+v", snapFinding)
	}
	if covUI, err := as.TaskCoverageWithSources(task.ID); err != nil || covUI.Denominator != 2 || covUI.Tested != 2 {
		t.Fatalf("TaskCoverageWithSources failed to count confirmed finding as tested: cov=%+v err=%v", covUI, err)
	}
	if covSingle, err := as.TaskCoverage(task.ID, task.ExplorationID); err != nil || covSingle.Denominator != 2 || covSingle.Tested != 2 {
		t.Fatalf("TaskCoverage failed to count confirmed finding as tested: cov=%+v err=%v", covSingle, err)
	}
	if _, totalUntested, err := as.ListUntestedAssetsWithSources(task.ID, "", 10, 0); err != nil || totalUntested != 0 {
		t.Fatalf("ListUntestedAssetsWithSources still listed confirmed-finding asset as untested: total=%d err=%v", totalUntested, err)
	}
	if graph, err := as.BuildCoverageGraph(task.ID, task.ExplorationID); err != nil {
		t.Fatal(err)
	} else {
		for _, gn := range graph.Nodes {
			if (gn.AssetID == ip1 || gn.AssetID == ip2) && !gn.Tested {
				t.Fatalf("BuildCoverageGraph node #%d Tested=false, want true", gn.AssetID)
			}
		}
	}
	prog, err := d.FinishPlannerRound(t.Context(), task.ID, 1, db.PlannerRoundCommit{})
	if err != nil {
		t.Fatal(err)
	}
	if prog.Fingerprint.NonOriginCoveredAssetsCount != 2 {
		t.Fatalf("FinishPlannerRound NonOriginCoveredAssetsCount=%d, want 2", prog.Fingerprint.NonOriginCoveredAssetsCount)
	}

	// Now goal1 concluded_none using defaultObsFactID (omitted confidence -> "observed") SUCCEEDS!
	if msg, isErr := callConclude(map[string]any{
		"goal_id":      goal1,
		"state":        "concluded_none",
		"evidence_ids": []int64{defaultObsFactID},
		"reason":       "双节点均已实测覆盖，确认不存在命令注入",
	}); isErr {
		t.Fatalf("conclude_goal failed after all visible assets covered by observed fact + confirmed finding: %s", msg)
	}
}
