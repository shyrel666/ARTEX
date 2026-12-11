package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/pgtest"
)

func TestExplorationFlow(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "拿下测试目标")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) // cascades nodes/edges/activity
	es := d.Exploration(expID)

	// goal node + two intents
	goal, err := es.AddGoal(map[string]any{"text": "getadmin", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "enumerate endpoints"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	i2, err := es.AddIntent(map[string]any{"summary": "test idor"}, 8, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// frontier ordered by priority desc → i2(8) before i1(5)
	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 2 || fr[0].ID != i2 {
		t.Fatalf("frontier order wrong: %+v", fr)
	}

	// atomic claim: first wins, second on same id fails
	ok, err := es.ClaimIntent(i2, "worker-1")
	if err != nil || !ok {
		t.Fatalf("claim i2: ok=%v err=%v", ok, err)
	}
	ok2, _ := es.ClaimIntent(i2, "worker-2")
	if ok2 {
		t.Fatalf("double-claim should fail")
	}

	// finding yields from intent, proves goal
	find, err := es.AddNode("finding", map[string]any{"vulnclass": "idor", "severity": "high"}, 9, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(i2, "yields", find); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(find, "proves", goal); err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}

	// lineage: ancestors of the finding traced backward — here {i2, find} joined by
	// the yields edge. The proves→goal edge is DOWNSTREAM (goal must be excluded),
	// and the unrelated intent i1 is not on any path to the finding (excluded too).
	lnNodes, lnEdges, err := es.FindingLineage(find)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]bool{}
	for _, n := range lnNodes {
		got[n.ID] = true
	}
	if len(lnNodes) != 2 || !got[find] || !got[i2] {
		t.Fatalf("lineage nodes: want {i2,find}, got %+v", lnNodes)
	}
	if got[goal] {
		t.Fatalf("lineage must exclude the proved goal (it is downstream of the finding)")
	}
	if len(lnEdges) != 1 || lnEdges[0].From != i2 || lnEdges[0].To != find || lnEdges[0].Rel != "yields" {
		t.Fatalf("lineage edges: want i2-yields->find, got %+v", lnEdges)
	}

	// activity poll by id cursor
	id1, err := es.AppendActivity(Activity{Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Summary: "ran curl", Detail: "full output"})
	if err != nil {
		t.Fatal(err)
	}
	items, cursor, err := es.ActivityList(nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || cursor != id1 {
		t.Fatalf("activity list: items=%d cursor=%d", len(items), cursor)
	}
	det, _ := es.ActivityDetail(id1)
	if det != "full output" {
		t.Fatalf("detail want 'full output', got %q", det)
	}
	// incremental: nothing new after cursor
	items2, _, _ := es.ActivityList(nil, cursor, 100)
	if len(items2) != 0 {
		t.Fatalf("incremental poll should be empty, got %d", len(items2))
	}

	// stats
	st, _ := es.Stats()
	if st["intent"] != 2 || st["goal"] != 1 || st["finding"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestIntentPauseResumeAndCancelCleanup(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "worker control cleanup")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	assetID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{
		Domain: fmt.Sprintf("cancel-intent-%d.invalid", expID),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)

	otherIntent, err := es.AddIntent(map[string]any{"summary": "keep intent"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := es.AddIntent(map[string]any{"summary": "cancel intent"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-control-test"); err != nil || !claimed {
		t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	frontier, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range frontier {
		if node.ID == intentID {
			t.Fatalf("paused intent %d must not enter frontier", intentID)
		}
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-while-paused"); err != nil || claimed {
		t.Fatalf("paused intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "open"); err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(intentID, "worker-after-resume"); err != nil || !claimed {
		t.Fatalf("resumed intent claim: claimed=%v err=%v", claimed, err)
	}
	if err := es.SetIntentState(intentID, "paused"); err != nil {
		t.Fatal(err)
	}

	directFact, err := es.AddNode("fact", map[string]any{"summary": "remove fact"}, 0, "confirmed", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	directFinding, err := es.AddNode("finding", map[string]any{"summary": "remove finding"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	keptFact, err := es.AddNode("fact", map[string]any{"summary": "keep fact"}, 0, "confirmed", "other-worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFact); err != nil {
		t.Fatal(err)
	}
	if err := es.Link(intentID, RelYields, directFinding); err != nil {
		t.Fatal(err)
	}
	findingRowID, err := es.AddStandaloneFinding(0, directFinding, "test", "cancelled finding", SeverityHigh, "summary", "evidence", "worker", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	activityID, err := es.AppendActivity(Activity{NodeID: &intentID, Worker: "worker", Kind: "result", Summary: "remove activity"})
	if err != nil {
		t.Fatal(err)
	}
	keptActivityID, err := es.AppendActivity(Activity{NodeID: &otherIntent, Worker: "other-worker", Kind: "result", Summary: "keep activity"})
	if err != nil {
		t.Fatal(err)
	}

	cleanup, err := es.CancelIntent(intentID)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 1 || cleanup.Facts != 1 || cleanup.Findings != 1 || cleanup.Activities != 1 {
		t.Fatalf("unexpected cleanup counts: %+v", cleanup)
	}
	for _, nodeID := range []int64{intentID, directFact, directFinding} {
		node, err := es.GetNode(nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if node != nil {
			t.Fatalf("node %d survived intent cancellation", nodeID)
		}
	}
	for _, nodeID := range []int64{otherIntent, keptFact} {
		node, err := es.GetNode(nodeID)
		if err != nil || node == nil {
			t.Fatalf("unrelated node %d removed: node=%v err=%v", nodeID, node, err)
		}
	}

	assertCount := func(query string, want int, args ...any) {
		t.Helper()
		var got int
		if err := d.QueryRow(query, args...).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("query count=%d, want %d: %s", got, want, query)
		}
	}
	assertCount(`SELECT COUNT(*) FROM findings WHERE id=$1`, 0, findingRowID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 0, activityID)
	assertCount(`SELECT COUNT(*) FROM activity WHERE id=$1`, 1, keptActivityID)
	assertCount(`SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)`, 0, expID, intentID)
	assertCount(`SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1`, 0, directFact)
	assertCount(`SELECT COUNT(*) FROM assets WHERE id=$1`, 1, assetID)
}

// TestNodesPageQueryMatchesID verifies the 播报板 search filters on node id (both
// the bare number and the「#id」form the UI shows) in addition to payload/origin.
func TestNodesPageQueryMatchesID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "id 搜索")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	target, err := es.AddNode("fact", map[string]any{"summary": "needle-alpha"}, 0, "confirmed", "worker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := es.AddNode("fact", map[string]any{"summary": "unrelated-beta"}, 0, "confirmed", "worker-b", nil)
	if err != nil {
		t.Fatal(err)
	}

	onlyTarget := func(label, q string) {
		t.Helper()
		nodes, total, err := es.NodesPage(NodeFilter{Query: q}, 1, 50)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if total != 1 || len(nodes) != 1 || nodes[0].ID != target {
			t.Fatalf("%s: q=%q total=%d nodes=%+v, want single node %d", label, q, total, nodes, target)
		}
	}

	onlyTarget("bare id", fmt.Sprint(target))
	onlyTarget("hash id", "#"+fmt.Sprint(target))
	onlyTarget("payload still works", "needle-alpha")

	// A non-matching numeric id returns nothing (and does not accidentally match other).
	if nodes, total, err := es.NodesPage(NodeFilter{Query: fmt.Sprint(target + other + 1000)}, 1, 50); err != nil {
		t.Fatal(err)
	} else if total != 0 || len(nodes) != 0 {
		t.Fatalf("non-existent id: total=%d nodes=%+v, want empty", total, nodes)
	}
}

func TestGoalConcludeVersionCASReopenAndLegacyAbandonedCompletion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("stage3b-goals", "验证目标终态 CAS 与重开")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	g1, err := es.AddGoal(map[string]any{"text": "拿后台管理员权限", "vulnclass": "authz"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := es.AddGoal(map[string]any{"text": "检测支付接口 SQLi", "vulnclass": "sqli"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	g3, err := es.AddGoal(map[string]any{"text": "突破内网跳板机", "vulnclass": "rce"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	gLegacy, err := es.AddGoal(map[string]any{"text": "旧版废弃目标"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(gLegacy, GoalStateAbandoned); err != nil {
		t.Fatal(err)
	}

	obsFact, err := es.AddNode(KindFact, map[string]any{
		"summary":    "全参数实测无 SQL 注入回显或延时",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingID, err := es.AddNode(KindFinding, map[string]any{
		"summary":   "管理员未授权访问",
		"vulnclass": "authz",
		"severity":  "high",
	}, 0, "confirmed", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Conclude g1 as met, g2 as concluded_none, g3 as exhausted (with blocker_kind).
	g1Node, err := es.GetNode(g1)
	if err != nil || g1Node == nil {
		t.Fatalf("GetNode(g1): %v", err)
	}
	staleVer := g1Node.ContentVersion + 99
	if _, err := es.ConcludeGoal(context.Background(), g1, GoalConclusion{
		State:           GoalStateMet,
		ExpectedVersion: &staleVer,
		EvidenceIDs:     []int64{findingID},
	}); !errors.Is(err, ErrGoalVersionChanged) {
		t.Fatalf("expected ErrGoalVersionChanged on stale version, got %v", err)
	}

	curVer1 := g1Node.ContentVersion
	tr1, err := es.ConcludeGoal(context.Background(), g1, GoalConclusion{
		State:           GoalStateMet,
		ExpectedVersion: &curVer1,
		EvidenceIDs:     []int64{findingID},
		Reason:          "发现未授权管理员接口",
		Actor:           "planner",
	})
	if err != nil || tr1.NewState != GoalStateMet || tr1.Completion.AllConcluded {
		t.Fatalf("ConcludeGoal(g1 met): tr=%+v err=%v", tr1, err)
	}
	// Double conclude on non-open goal must fail with ErrGoalNotOpen.
	if _, err := es.ConcludeGoal(context.Background(), g1, GoalConclusion{
		State:       GoalStateConcludedNone,
		EvidenceIDs: []int64{obsFact},
	}); !errors.Is(err, ErrGoalNotOpen) {
		t.Fatalf("expected ErrGoalNotOpen on already-met goal, got %v", err)
	}

	tr2, err := es.ConcludeGoal(context.Background(), g2, GoalConclusion{
		State:       GoalStateConcludedNone,
		EvidenceIDs: []int64{obsFact},
		Reason:      "全参数布尔/时间盲注均实测排除",
		Actor:       "planner",
	})
	if err != nil || tr2.NewState != GoalStateConcludedNone {
		t.Fatalf("ConcludeGoal(g2 concluded_none): tr=%+v err=%v", tr2, err)
	}

	// Exhausted without valid blocker_kind must fail.
	if _, err := es.ConcludeGoal(context.Background(), g3, GoalConclusion{
		State:       GoalStateExhausted,
		EvidenceIDs: []int64{obsFact},
		BlockerKind: "invalid_kind",
	}); err == nil {
		t.Fatal("expected invalid blocker_kind to fail")
	}
	tr3, err := es.ConcludeGoal(context.Background(), g3, GoalConclusion{
		State:       GoalStateExhausted,
		EvidenceIDs: []int64{obsFact},
		BlockerKind: GoalBlockerWAFOrEnvBlocked,
		Reason:      "云 WAF 封禁全部出网与载荷",
		Actor:       "planner",
	})
	if err != nil {
		t.Fatalf("ConcludeGoal(g3 exhausted): %v", err)
	}

	// 2. GoalCompletion must recognize met + concluded_none + exhausted + legacy abandoned:
	// AllConcluded=true, AllMet=false, HasNonMetFinal=true, Open=0.
	comp := tr3.Completion
	if comp.Total != 4 || comp.Open != 0 || comp.Met != 1 || comp.ConcludedNone != 1 || comp.Exhausted != 1 || comp.Abandoned != 1 {
		t.Fatalf("unexpected GoalCompletion counts: %+v", comp)
	}
	if !comp.AllConcluded || comp.AllMet || !comp.HasNonMetFinal {
		t.Fatalf("unexpected GoalCompletion flags: %+v", comp)
	}
	if hasOpen, err := es.HasOpenGoal(); err != nil || hasOpen {
		t.Fatalf("HasOpenGoal=%v err=%v, want false", hasOpen, err)
	}

	// 3. UpdateGoalPayloadWithState: no-op edit keeps concluded_none; material edit reopens to open,
	// increments content_version, clears proves edge, and archives conclusion_history.
	g2Before, _ := es.GetNode(g2)
	changed, reopened, err := es.UpdateGoalPayloadWithState(context.Background(), g2, "  检测支付接口 SQLi ", "sqli")
	if err != nil || changed || reopened {
		t.Fatalf("no-op UpdateGoalPayloadWithState=(%v,%v,%v), want (false,false,nil)", changed, reopened, err)
	}

	changed, reopened, err = es.UpdateGoalPayloadWithState(context.Background(), g2, "检测结算与退款接口 SQLi/NoSQLi", "sqli")
	if err != nil || !changed || !reopened {
		t.Fatalf("material UpdateGoalPayloadWithState=(%v,%v,%v), want (true,true,nil)", changed, reopened, err)
	}
	g2After, err := es.GetNode(g2)
	if err != nil || g2After == nil {
		t.Fatalf("GetNode(g2 after reopen): %v", err)
	}
	if g2After.State != GoalStateOpen || g2After.ContentVersion <= g2Before.ContentVersion {
		t.Fatalf("reopened goal state=%s ver=%d (before=%d)", g2After.State, g2After.ContentVersion, g2Before.ContentVersion)
	}
	var pAfter map[string]any
	if err := json.Unmarshal(g2After.Payload, &pAfter); err != nil {
		t.Fatal(err)
	}
	if _, stillHasActiveConc := pAfter["conclusion"]; stillHasActiveConc {
		t.Fatalf("reopened goal should archive active conclusion: %+v", pAfter)
	}
	hist, ok := pAfter["conclusion_history"].([]any)
	if !ok || len(hist) != 1 {
		t.Fatalf("expected 1 archived conclusion_history entry, got %+v", pAfter["conclusion_history"])
	}
	if hasOpen, err := es.HasOpenGoal(); err != nil || !hasOpen {
		t.Fatalf("HasOpenGoal after reopen=%v err=%v, want true", hasOpen, err)
	}
}

func TestFinishPlannerRoundDeadlockFreeFingerprintsAndExemptions(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("stage3b-stall", "单端点 GraphQL 深挖", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	as := d.Assets()
	es := d.Exploration(task.ExplorationID)
	marker := fmt.Sprintf("s3b%d", time.Now().UnixNano())
	epID, err := as.UpsertEndpoint(UpsertEndpointReq{
		URL:    fmt.Sprintf("https://%s.invalid/graphql", marker),
		Method: "POST",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain=$1 OR id=$2`, marker+".invalid", epID)

	goalID, err := es.AddGoal(map[string]any{"text": "获取 GraphQL 后台敏感数据"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	// Anchor OriginFactID (state='origin') -> MUST NOT count as non-origin covered asset!
	originID, err := es.OriginFactID()
	if err != nil {
		t.Fatal(err)
	}
	if err := es.Anchor(originID, epID); err != nil {
		t.Fatal(err)
	}

	// Round 1: initial intent dispatched without baseline (!hasBaseline && len(cleanAdded) > 0) ->
	// establishes baseline with NoProgressRounds=0 while still excluding state='origin' from covered assets!
	i1, err := es.AddIntent(map[string]any{"summary": "探测 /graphql 内省"}, 10, []int64{epID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ClaimIntent(i1, "work#1"); err != nil || !ok {
		t.Fatalf("ClaimIntent(i1): %v %v", ok, err)
	}
	p1, err := d.FinishPlannerRound(context.Background(), task.ID, 1, PlannerRoundCommit{AddedIntentIDs: []int64{i1}})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Outcome != PlannerOutcomeAdvanced || p1.Fingerprint.NonOriginCoveredAssetsCount != 0 || p1.NoProgressRounds != 0 {
		t.Fatalf("round 1 kickoff baseline mismatch (want NoProgressRounds=0 and NonOriginCovered=0): %+v", p1)
	}

	// Round 2 (Exemption A — waiting_inflight): 0 new intents while i1 is still 'running' -> NoProgressRounds stays 0!
	p2, err := d.FinishPlannerRound(context.Background(), task.ID, 2, PlannerRoundCommit{})
	if err != nil {
		t.Fatal(err)
	}
	if p2.Outcome != PlannerOutcomeWaitingInflight || p2.NoProgressRounds != 0 {
		t.Fatalf("round 2 Exemption A failed: %+v", p2)
	}

	// Worker finishes i1 and writes an observed fact anchored to epID -> Round 3 sees NonOriginCoveredAssetsCount 0->1 -> resets NoProgressRounds=0!
	if err := es.SetIntentState(i1, "done"); err != nil {
		t.Fatal(err)
	}
	f1, err := es.AddNode(KindFact, map[string]any{
		"summary":    "内省开启，发现 userQuery resolver",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", []int64{epID})
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(i1, RelYields, f1)

	i2, err := es.AddIntent(map[string]any{"summary": "测试 userQuery 注入"}, 8, []int64{epID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = es.Link(f1, RelDerivedFrom, i2)
	p3, err := d.FinishPlannerRound(context.Background(), task.ID, 3, PlannerRoundCommit{AddedIntentIDs: []int64{i2}})
	if err != nil {
		t.Fatal(err)
	}
	if p3.Outcome != PlannerOutcomeAdvanced || p3.NoProgressRounds != 0 || p3.Fingerprint.NonOriginCoveredAssetsCount != 1 {
		t.Fatalf("round 3 macro coverage advance failed: %+v", p3)
	}

	// Rounds 4, 5, 6 (Exemption B — single-endpoint causal deepening <= 3 hops + exhausted continuation):
	// epID is already covered (NonOriginCoveredAssetsCount stays 1), but each round chains from a new observed fact
	// or continues an exhausted intent that yielded a new fact!
	prevIntent := i2
	for hop := 1; hop <= 3; hop++ {
		roundNo := int64(3 + hop)
		endState := "done"
		conf := "observed"
		if hop == 3 {
			// Hop 3 tests budget-interrupted ('exhausted') intent continuation!
			endState = "exhausted"
			conf = "inferred"
		}
		if err := es.SetIntentState(prevIntent, endState); err != nil {
			t.Fatal(err)
		}
		fNew, err := es.AddNode(KindFact, map[string]any{
			"summary":    fmt.Sprintf("GraphQL 深挖第 %d 跳新线索", hop),
			"confidence": conf,
		}, 0, "confirmed", "work#1", []int64{epID})
		if err != nil {
			t.Fatal(err)
		}
		_ = es.Link(prevIntent, RelYields, fNew)

		iNext, err := es.AddIntent(map[string]any{"summary": fmt.Sprintf("继续深挖第 %d 跳", hop+1)}, 8, []int64{epID}, "planner")
		if err != nil {
			t.Fatal(err)
		}
		_ = es.Link(fNew, RelDerivedFrom, iNext)

		pr, err := d.FinishPlannerRound(context.Background(), task.ID, roundNo, PlannerRoundCommit{AddedIntentIDs: []int64{iNext}})
		if err != nil {
			t.Fatal(err)
		}
		if pr.Outcome != PlannerOutcomeExemptCausal || pr.NoProgressRounds != 0 {
			t.Fatalf("hop %d (round %d) Exemption B failed: %+v", hop, roundNo, pr)
		}
		prevIntent = iNext
	}
	_ = es.SetIntentState(prevIntent, "done")

	// Hop 4 (> MaxCausalDeepeningHops=3) + subsequent stalled rounds -> increments 1..6 (3=warn, 6=pending_pause)!
	for stall := 1; stall <= 6; stall++ {
		roundNo := int64(6 + stall)
		fExtra, _ := es.AddNode(KindFact, map[string]any{"summary": "超限空转观察", "confidence": "observed"}, 0, "confirmed", "work#1", []int64{epID})
		iStall, _ := es.AddIntent(map[string]any{"summary": fmt.Sprintf("换措辞重派 #%d", stall)}, 5, []int64{epID}, "planner")
		_ = es.Link(fExtra, RelDerivedFrom, iStall)
		_ = es.SetIntentState(iStall, "done")

		pr, err := d.FinishPlannerRound(context.Background(), task.ID, roundNo, PlannerRoundCommit{AddedIntentIDs: []int64{iStall}})
		if err != nil {
			t.Fatal(err)
		}
		if pr.Outcome != PlannerOutcomeNoProgress || pr.NoProgressRounds != stall {
			t.Fatalf("stall %d expected no_progress=%d, got %+v", stall, stall, pr)
		}
		if (stall >= 3) != pr.ShouldWarn {
			t.Fatalf("stall %d ShouldWarn=%v, want %v", stall, pr.ShouldWarn, stall >= 3)
		}
		if (stall >= 6) != pr.PendingPause {
			t.Fatalf("stall %d PendingPause=%v, want %v", stall, pr.PendingPause, stall >= 6)
		}
	}
	_ = goalID
}

func TestFinishPlannerRoundInitialBaselineKickoffVsEmptyStall(t *testing.T) {
	scopedDSN, _ := pgtest.IsolatedSchema(t, testDSN(t))
	d, err := Open(scopedDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// 1. Brand-new task kicking off Round 1 with >=1 intent gets full 3/6 post-kickoff rounds (Round 1 NoProgressRounds=0).
	tKick, err := d.CreateTask("kickoff-baseline", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	esKick := d.Exploration(tKick.ExplorationID)
	iKick, err := esKick.AddIntent(map[string]any{"summary": "initial recon"}, 10, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	pKick1, err := d.FinishPlannerRound(t.Context(), tKick.ID, 1, PlannerRoundCommit{AddedIntentIDs: []int64{iKick}})
	if err != nil {
		t.Fatal(err)
	}
	if pKick1.Outcome != PlannerOutcomeAdvanced || pKick1.NoProgressRounds != 0 {
		t.Fatalf("kickoff round 1 should set NoProgressRounds=0, got %+v", pKick1)
	}
	// Subsequent no-progress round increments 0 -> 1, and waiting_inflight preserves non-zero 1!
	_ = esKick.SetIntentState(iKick, "done")
	iStall, _ := esKick.AddIntent(map[string]any{"summary": "repeat recon"}, 5, nil, "planner")
	if ok, err := esKick.ClaimIntent(iStall, "work#1"); err != nil || !ok {
		t.Fatalf("ClaimIntent(iStall): %v %v", ok, err)
	}
	pKick2, err := d.FinishPlannerRound(t.Context(), tKick.ID, 2, PlannerRoundCommit{AddedIntentIDs: []int64{iStall}})
	if err != nil {
		t.Fatal(err)
	}
	if pKick2.Outcome != PlannerOutcomeNoProgress || pKick2.NoProgressRounds != 1 {
		t.Fatalf("post-baseline stall round expected NoProgressRounds=1, got %+v", pKick2)
	}
	pKick3, err := d.FinishPlannerRound(t.Context(), tKick.ID, 3, PlannerRoundCommit{})
	if err != nil {
		t.Fatal(err)
	}
	if pKick3.Outcome != PlannerOutcomeWaitingInflight || pKick3.NoProgressRounds != 1 {
		t.Fatalf("waiting_inflight must preserve non-zero NoProgressRounds=1, got %+v", pKick3)
	}

	// 2. Brand-new task emitting 0 intents with 0 running workers on Round 1 counts as NoProgressRounds=1.
	tEmpty, err := d.CreateTask("empty-round1", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pEmpty1, err := d.FinishPlannerRound(t.Context(), tEmpty.ID, 1, PlannerRoundCommit{})
	if err != nil {
		t.Fatal(err)
	}
	if pEmpty1.Outcome != PlannerOutcomeNoProgress || pEmpty1.NoProgressRounds != 1 {
		t.Fatalf("empty round 1 without running workers should set NoProgressRounds=1, got %+v", pEmpty1)
	}
}
