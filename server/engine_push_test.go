package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestDrainTriggersForPlannerCoalescesConcurrentWorkersDedupesFindingsAndIsolatesCrossTask(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)

	taskA, err := m.CreateTask("push task A", "goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := m.CreateTask("push task B", "goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	taskAID, _ := strconv.ParseInt(taskA.ID, 10, 64)
	taskBID, _ := strconv.ParseInt(taskB.ID, 10, 64)

	// Seed intents, facts, findings, and assets across taskA and taskB.
	intent1, err := taskA.Store.AddNode(db.KindIntent, map[string]any{"summary": "探测接口 1"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	intent2, err := taskA.Store.AddNode(db.KindIntent, map[string]any{"summary": "探测接口 2"}, 5, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factA1, err := taskA.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "接口 1 返回 Spring Actuator 指纹",
		"detail":     "暴露 /actuator/health 与 /actuator/mappings",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	factA2, err := taskA.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "接口 2 JWT 校验存在 alg=none 风险",
		"detail":     "去掉签名段仍返回 200",
		"confidence": "observed",
	}, 0, "confirmed", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingEarly, err := taskA.Store.AddNode(db.KindFinding, map[string]any{
		"name":      "早期盘中已推送漏洞",
		"vulnclass": "auth_bypass",
		"severity":  "high",
		"summary":   "JWT alg=none 认证绕过",
		"evidence":  "EARLY_FINDING_EVIDENCE",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingSameBatch, err := taskA.Store.AddNode(db.KindFinding, map[string]any{
		"name":      "同批合并漏洞",
		"vulnclass": "ssrf",
		"severity":  "medium",
		"summary":   "/proxy?url= 内网 SSRF",
		"evidence":  "SAME_BATCH_SSRF_EVIDENCE",
	}, 0, "confirmed", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}
	deletedFact, err := taskA.Store.AddNode(db.KindFact, map[string]any{
		"summary": "已删除事实不应泄露",
		"detail":  "DELETED_FACT_SECRET",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, deletedFact); err != nil {
		t.Fatal(err)
	}
	softDeletedIntent, err := taskA.Store.AddNode(db.KindIntent, map[string]any{
		"summary": "已软删除意图不应按证据推送",
	}, 0, db.StateIntentDeleted, "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	originNodeID, err := taskA.Store.OriginFactID()
	if err != nil {
		t.Fatal(err)
	}
	foreignFactB, err := taskB.Store.AddNode(db.KindFact, map[string]any{
		"summary": "跨任务事实不应泄露",
		"detail":  "FOREIGN_TASK_B_SECRET",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}

	epA, err := m.assets.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    fmt.Sprintf("https://task-a-%d.invalid/api", taskAID),
		Method: "GET",
		TaskID: taskAID,
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignEpB, err := m.assets.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    fmt.Sprintf("https://task-b-%d.invalid/secret", taskBID),
		Method: "POST",
		TaskID: taskBID,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Case A: Mid-flight NotifyFindingNode drained in Round 1 BEFORE worker finishes.
	taskA.NotifyFindingNode(intent1, findingEarly, "JWT alg=none 认证绕过")
	round1 := taskA.drainTriggersForPlanner(m.assets)
	if len(round1) != 1 || round1[0].Kind != "finding" || len(round1[0].Nodes) != 1 || round1[0].Nodes[0].ID != findingEarly {
		t.Fatalf("unexpected round1 mid-flight finding drain: %+v", round1)
	}

	// Case B: Two concurrent workers finish in the same debounce window:
	// - Worker 1 finishes intent1 (carrying factA1 + already-pushed findingEarly + deletedFact + softDeletedIntent + originNodeID + foreignFactB + epA + foreignEpB),
	//   and duplicate RunID notification must be deduplicated;
	// - Worker 2 emits mid-flight NotifyFindingNode(findingSameBatch) AND NotifyWorkerDone(intent2) in the SAME batch -> coalesced once!
	run1ID := taskA.NextWorkerRunID(intent1)
	res1 := agent.WorkerRunResult{
		Conclusion:     "意图 1 执行完成",
		FactIDs:        []int64{factA1, deletedFact, softDeletedIntent, originNodeID, foreignFactB},
		FindingNodeIDs: []int64{findingEarly},
		NewAssetIDs:    []int64{epA, foreignEpB},
	}
	taskA.NotifyWorkerDone(intent1, "done", run1ID, res1)
	taskA.NotifyWorkerDone(intent1, "done", run1ID, res1) // duplicate RunID -> must dedup!

	taskA.NotifyFindingNode(intent2, findingSameBatch, "/proxy?url= 内网 SSRF")
	run2ID := taskA.NextWorkerRunID(intent2)
	taskA.NotifyWorkerDone(intent2, "done", run2ID, agent.WorkerRunResult{
		Conclusion:     "意图 2 执行完成",
		FactIDs:        []int64{factA2},
		FindingNodeIDs: []int64{findingSameBatch},
	})

	round2 := taskA.drainTriggersForPlanner(m.assets)
	if len(round2) != 2 {
		t.Fatalf("expected 2 coalesced done events in round2 (duplicate RunID + same-batch finding merged), got %d: %+v", len(round2), round2)
	}

	// Verify Event 0 (intent1):
	// - findingEarly moved to PriorFindingIDs and NOT re-pushed in Nodes;
	// - deletedFact & foreignFactB stripped; only factA1 remains in Nodes;
	// - foreignEpB stripped from NewAssetsTotal (only epA counted -> NewAssetsTotal == 1).
	ev0 := round2[0]
	if !slices.Equal(ev0.PriorFindingIDs, []int64{findingEarly}) {
		t.Fatalf("expected findingEarly (%d) in PriorFindingIDs, got %v", findingEarly, ev0.PriorFindingIDs)
	}
	if len(ev0.Nodes) != 1 || ev0.Nodes[0].ID != factA1 {
		t.Fatalf("expected only factA1 (%d) in ev0.Nodes (no prior finding / deleted / foreign leakage), got %+v", factA1, ev0.Nodes)
	}
	if ev0.NewAssetsTotal != 1 || ev0.NewAssetsByType["endpoint"] != 1 {
		t.Fatalf("expected only taskA's 1 endpoint counted, got total=%d byType=%v", ev0.NewAssetsTotal, ev0.NewAssetsByType)
	}

	// Verify Event 1 (intent2): findingSameBatch (ahead of factA2) + factA2 emitted once.
	ev1 := round2[1]
	if len(ev1.Nodes) != 2 || ev1.Nodes[0].ID != findingSameBatch || ev1.Nodes[1].ID != factA2 {
		t.Fatalf("expected [findingSameBatch, factA2] in ev1.Nodes, got %+v", ev1.Nodes)
	}

	// Case C: Same intent1 resumed later (run3) -> only carries run3's newly committed factA3, NOT historical factA1!
	factA3, err := taskA.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "意图 1 续跑新产出事实",
		"detail":     "只含本次续跑新增观察",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	taskA.NotifyWorkerDone(intent1, "done", taskA.NextWorkerRunID(intent1), agent.WorkerRunResult{
		Conclusion: "意图 1 续跑完成",
		FactIDs:    []int64{factA3},
	})
	round3 := taskA.drainTriggersForPlanner(m.assets)
	if len(round3) != 1 || len(round3[0].Nodes) != 1 || round3[0].Nodes[0].ID != factA3 {
		t.Fatalf("resumed intent run should push ONLY newly committed factA3 (%d), got %+v", factA3, round3)
	}
}

type retryWorkerCommitProvider struct {
	intentID int64
	attempt  int
}

func (p *retryWorkerCommitProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *retryWorkerCommitProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	// Count tool results in req.Messages to know whether we're on step 1 or step 2 of the current attempt.
	hasToolResult := false
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				hasToolResult = true
			}
		}
	}
	if !hasToolResult {
		p.attempt++
	}

	if p.attempt == 1 {
		if !hasToolResult {
			// Attempt 1, Turn 1: write fact #1 to DB via record_fact!
			in, _ := json.Marshal(map[string]any{
				"intent_id":  p.intentID,
				"summary":    "第一次尝试已落库的事实",
				"detail":     "ATTEMPT_1_COMMITTED_FACT_DETAIL",
				"evidence":   "curl https://retry.invalid/step1 -> 200",
				"confidence": "observed",
			})
			return llm.Message{
				Role: llm.RoleAssistant,
				Content: []llm.ContentBlock{{
					Type:  llm.BlockToolUse,
					ID:    "call_rf_1",
					Name:  "record_fact",
					Input: in,
				}},
			}, "tool_use", llm.Usage{InputTokens: 20, OutputTokens: 10}, nil
		}
		// Attempt 1, Turn 2: transient model_error AFTER fact #1 committed!
		return llm.Message{}, "", llm.Usage{}, errors.New("HTTP 502 upstream gateway error")
	}

	// Attempt 2 (retry): write fact #2 and finish cleanly!
	if !hasToolResult {
		in, _ := json.Marshal(map[string]any{
			"intent_id":  p.intentID,
			"summary":    "第二次重试补充的事实",
			"detail":     "ATTEMPT_2_COMMITTED_FACT_DETAIL",
			"evidence":   "curl https://retry.invalid/step2 -> 200",
			"confidence": "observed",
		})
		return llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "call_rf_2",
				Name:  "record_fact",
				Input: in,
			}},
		}, "tool_use", llm.Usage{InputTokens: 20, OutputTokens: 10}, nil
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("重试后完整收官结论。")},
	}, "end_turn", llm.Usage{InputTokens: 25, OutputTokens: 12}, nil
}

func TestEngineRunIntentMergesCommittedNodesAcrossModelErrorRetry(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	defer s.Close()

	// Fast 10ms intent retry backoff so test finishes immediately.
	pol := m.pg.LLMRetryPolicy()
	pol.Intent.Attempts = 1
	pol.Intent.IntervalMS = 10
	if err := m.pg.SetLLMRetryPolicy(pol); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("retry merge task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{
		"summary": "测试跨 model_error 重试的已落库事实并集归并",
	}, 10, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	claimedOK, err := task.Store.ClaimIntent(intentID, "work#1")
	if err != nil || !claimedOK {
		t.Fatalf("ClaimIntent: ok=%v err=%v", claimedOK, err)
	}
	claimed, err := task.Store.GetNode(intentID)
	if err != nil || claimed == nil {
		t.Fatalf("GetNode(intent): node=%+v err=%v", claimed, err)
	}

	oldResolve, oldAugment := agent.ToolResolve, agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve, agent.ToolAugment = oldResolve, oldAugment
	})
	agent.ToolResolve = nil
	agent.ToolAugment = nil

	prov := &retryWorkerCommitProvider{intentID: intentID}
	wk := agent.NewWorker(prov, "claude-worker-retry", t.TempDir(), nil, 128000, 6)
	wk.SetNonStreaming(func() bool { return true })

	if !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation rejected")
	}
	ok := s.engine.runIntent(t.Context(), task, "work#1", wk, claimed, "", "")
	s.engine.decInflight(task.ID)
	if !ok {
		t.Fatal("runIntent returned false")
	}
	if prov.attempt != 2 {
		t.Fatalf("expected 2 worker attempts (initial model_error + 1 retry), got %d", prov.attempt)
	}

	drained := task.drainTriggersForPlanner(m.assets)
	if len(drained) != 1 {
		t.Fatalf("expected 1 merged done trigger event after retry, got %d: %+v", len(drained), drained)
	}
	ev := drained[0]
	if ev.EndState != "done" || ev.Conclusion != "重试后完整收官结论。" {
		t.Fatalf("unexpected merged done event header: %+v", ev)
	}
	if len(ev.Nodes) != 2 {
		t.Fatalf("expected BOTH attempt 1 and attempt 2 committed facts in merged event, got %+v", ev.Nodes)
	}
	var details []string
	for _, n := range ev.Nodes {
		details = append(details, n.Detail)
	}
	joined := fmt.Sprint(details)
	if !slices.ContainsFunc(ev.Nodes, func(n agent.TriggerNodeSnapshot) bool {
		return n.Summary == "第一次尝试已落库的事实"
	}) || !slices.ContainsFunc(ev.Nodes, func(n agent.TriggerNodeSnapshot) bool {
		return n.Summary == "第二次重试补充的事实"
	}) {
		t.Fatalf("merged trigger nodes missing attempt 1 or attempt 2 fact: %s", joined)
	}
}
