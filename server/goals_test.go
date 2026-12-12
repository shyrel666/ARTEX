package server

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestCreateGoalsNilTask(t *testing.T) {
	if got := (&Server{}).createGoals(context.Background(), nil, nil); len(got) != 0 {
		t.Fatalf("nil task produced goals: %+v", got)
	}
}

func TestShutdownPreservesBootstrapGoal(t *testing.T) {
	for _, tc := range []struct {
		name          string
		premade       string
		wantGoal      string
		blockFallback bool
	}{
		{name: "persist fallback", wantGoal: "original task goal"},
		{name: "keep decomposed goal", premade: "already decomposed", wantGoal: "already decomposed"},
		{name: "retry locked fallback on restart", wantGoal: "original task goal", blockFallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := openRouteTestManager(t)
			if err := m.SetConcurrency(false, 1); err != nil {
				t.Fatal(err)
			}
			s := newRouteTestServer(t, m)
			prov := &shutdownInterruptProvider{started: make(chan struct{})}
			s.cfgMu.Lock()
			s.llmOn, s.llmProv, s.llmCfg.Stream = true, prov, true
			s.cfgMu.Unlock()

			task, err := m.CreateTask("bootstrap interrupted by shutdown", "original task goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			s.launchTask(task, "", false)
			select {
			case <-prov.started:
			case <-time.After(5 * time.Second):
				t.Fatal("goal decomposition did not reach the provider")
			}
			if tc.premade != "" {
				if _, err := task.Store.AddGoal(map[string]any{"text": tc.premade}, "goals"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.blockFallback {
				lockTx, err := m.pg.BeginTx(t.Context(), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer lockTx.Rollback()
				taskID := mustTaskID(t, task.ID)
				if _, err := lockTx.ExecContext(t.Context(), `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
					t.Fatal(err)
				}
				closed := make(chan struct{})
				go func() { s.Close(); close(closed) }()
				select {
				case <-closed:
				case <-time.After(8 * time.Second):
					t.Fatal("shutdown waited for the locked fallback write")
				}
				stored, err := m.pg.GetTask(taskID)
				if err != nil || stored == nil || stored.QueueMode != "bootstrap" || stored.Queued || stored.Status != "created" {
					t.Fatalf("task after blocked fallback = %+v, %v", stored, err)
				}
				if err := lockTx.Rollback(); err != nil {
					t.Fatal(err)
				}
			} else {
				s.Close()
				if mode := task.lifecycleSnapshot().QueueMode; mode != "" {
					t.Fatalf("in-memory bootstrap marker survived successful shutdown write: %q", mode)
				}
			}

			restarted, err := NewManager(m.dir, "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { checkCleanup(t, "close restarted manager", restarted.Close()) })
			s2 := newRouteTestServer(t, restarted)
			s2.restoreTaskRuntimes()
			reloaded := waitForBootstrappedTask(t, s2, task.ID)
			nodes, err := reloaded.Store.ListByKind(db.KindGoal, 10)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("restored goals = %+v, %v, want one goal", nodes, err)
			}
			var payload struct{ Text string }
			if err := json.Unmarshal(nodes[0].Payload, &payload); err != nil || payload.Text != tc.wantGoal || nodes[0].State != "open" {
				t.Fatalf("restored goal = %+v, payload=%+v, err=%v", nodes[0], payload, err)
			}
			if tc.premade == "" {
				edges, err := reloaded.Store.Edges(10)
				if err != nil || len(edges) != 1 || edges[0].Rel != db.RelSpawns || edges[0].To != nodes[0].ID {
					t.Fatalf("fallback goal lineage = %+v, %v", edges, err)
				}
			}
		})
	}
}

func TestRestoreOnlyAdmittedBootstrapTasks(t *testing.T) {
	m := openRouteTestManager(t)
	create := func(name string) *Task {
		t.Helper()
		task, err := m.CreateTask(name, "original task goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	admit := func(task *Task, queued bool) {
		t.Helper()
		if err := m.ApplyTaskAdmission(task.ID, "created", "created", queued, "bootstrap", false); err != nil {
			t.Fatal(err)
		}
	}

	pending := create("admitted before the bootstrap goroutine starts")
	admit(pending, false)
	paused := create("explicitly paused during bootstrap")
	admit(paused, false)
	if err := m.ApplyTaskPause(paused.ID); err != nil {
		t.Fatal(err)
	}
	queued := create("not admitted yet")
	admit(queued, true)
	goalless := create("existing task with intentionally empty goals")
	goalID, err := goalless.Store.AddGoal(map[string]any{"text": "removed by user"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := goalless.Store.DeleteGoal(goalID); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewManager(m.dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close restarted manager", restarted.Close()) })
	s := newRouteTestServer(t, restarted)
	s.restoreTaskRuntimes()
	restored := waitForBootstrappedTask(t, s, pending.ID)
	if open, err := restored.Store.HasOpenGoal(); err != nil || !open {
		t.Fatalf("pending admission has open goal=%t, err=%v", open, err)
	}
	for _, task := range []*Task{paused, queued, goalless} {
		if nodes, err := task.Store.ListByKind(db.KindGoal, 1); err != nil || len(nodes) != 0 {
			t.Fatalf("restored task %s gained goals: %+v, %v", task.ID, nodes, err)
		}
	}
	if s.engine.Started(paused.ID) || s.engine.Started(queued.ID) || !s.engine.Started(goalless.ID) {
		t.Fatal("bootstrap recovery did not preserve paused, queued, and ordinary restore behavior")
	}
}

func TestResumeBootstrapKeepsGoalAlreadyWritten(t *testing.T) {
	m := openRouteTestManager(t)
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("paused after partial bootstrap", "original task goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "created", "created", false, "bootstrap", false); err != nil {
		t.Fatal(err)
	}
	goalID, err := task.Store.AddGoal(map[string]any{"text": "already decomposed"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "paused"); err != nil {
		t.Fatal(err)
	}
	s := newRouteTestServer(t, m)
	prov := &shutdownInterruptProvider{started: make(chan struct{})}
	s.cfgMu.Lock()
	s.llmOn, s.llmProv, s.llmCfg.Stream = true, prov, true
	s.cfgMu.Unlock()
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })

	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	task.bootstrapMu.Lock()
	conflict := retestRequest(s.control, http.MethodPost, mustTaskID(t, task.ID), `{"action":"resume"}`)
	task.bootstrapMu.Unlock()
	if conflict.Code != http.StatusConflict {
		t.Fatalf("resume during bootstrap cleanup returned %d, want 409", conflict.Code)
	}
	row, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil || row == nil || !row.Paused || row.Queued || row.QueueMode != "bootstrap" ||
		!task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("rejected resume changed pause state: row=%+v, err=%v", row, err)
	}

	if queued, err := s.admitPausedTask(task); err != nil || queued {
		t.Fatalf("resume queued=%v, err=%v", queued, err)
	}
	waitForBootstrappedTask(t, s, task.ID)
	if state := task.lifecycleSnapshot(); state.Paused || state.Status != "running" {
		t.Fatalf("resumed task retained its legacy paused state: %+v", state)
	}
	if prov.calls.Load() != 0 {
		t.Fatal("resume replayed decomposition despite the saved goal")
	}
	if nodes, err := task.Store.ListByKind(db.KindGoal, 10); err != nil || len(nodes) != 1 || nodes[0].ID != goalID {
		t.Fatalf("goals after resume = %+v, %v", nodes, err)
	}
}

func waitForBootstrappedTask(t *testing.T, s *Server, taskID string) *Task {
	t.Helper()
	task, ok := s.m.Task(taskID)
	if !ok {
		t.Fatalf("task %s was not loaded", taskID)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if s.engine.Started(taskID) && task.lifecycleSnapshot().QueueMode == "" {
			return task
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("task %s did not complete bootstrap before starting", taskID)
	return nil
}

func TestEditGoalReopensConcludedGoalAndPreventsImmediateDoneLoop(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	task, err := m.CreateTask("editGoal reopen", "检测支付接口漏洞", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	goalID, err := task.Store.AddGoal(map[string]any{"text": "检测 /api/pay SQL 注入", "vulnclass": "sqli"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	obsFact, err := task.Store.AddNode(db.KindFact, map[string]any{
		"summary":    "全参数无 SQLi",
		"confidence": "observed",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.ConcludeGoal(t.Context(), goalID, db.GoalConclusion{
		State:       db.GoalStateConcludedNone,
		EvidenceIDs: []int64{obsFact},
		Reason:      "全参数布尔/时间盲注均排除",
		Actor:       "planner",
	}); err != nil {
		t.Fatal(err)
	}
	if won, err := m.CompleteActiveTaskWhenDrained(t.Context(), task.ID); err != nil || !won {
		t.Fatalf("CompleteActiveTaskWhenDrained: won=%v err=%v", won, err)
	}

	// Verify listGoals and getTask DTOs expose concluded_none conclusion metadata and goals_concluded=1.
	{
		listReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/goals", nil)
		listReq.SetPathValue("id", task.ID)
		listRec := httptest.NewRecorder()
		s.listGoals(listRec, listReq)
		if listRec.Code != http.StatusOK {
			t.Fatalf("listGoals code=%d body=%s", listRec.Code, listRec.Body.String())
		}
		var listResp struct {
			Goals []GoalDTO `json:"goals"`
		}
		if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || len(listResp.Goals) != 1 {
			t.Fatalf("listGoals decode: err=%v goals=%+v", err, listResp.Goals)
		}
		g0 := listResp.Goals[0]
		if g0.State != db.GoalStateConcludedNone || g0.Reason != "全参数布尔/时间盲注均排除" || g0.Conclusion != g0.Reason || len(g0.EvidenceIDs) != 1 || g0.EvidenceIDs[0] != obsFact {
			t.Fatalf("unexpected concluded_none GoalDTO: %+v", g0)
		}

		taskReq := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID, nil)
		taskReq.SetPathValue("id", task.ID)
		taskRec := httptest.NewRecorder()
		s.getTask(taskRec, taskReq)
		var td TaskDTO
		if err := json.Unmarshal(taskRec.Body.Bytes(), &td); err != nil {
			t.Fatal(err)
		}
		if td.GoalsTotal != 1 || td.GoalsMet != 0 || td.GoalsConcluded != 1 {
			t.Fatalf("getTask goal progress DTO mismatch: total=%d met=%d concluded=%d", td.GoalsTotal, td.GoalsMet, td.GoalsConcluded)
		}
	}

	callEdit := func(text, vc string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"text": text, "vulnclass": vc})
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID+"/goals/"+strconv.FormatInt(goalID, 10), bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		req.SetPathValue("gid", strconv.FormatInt(goalID, 10))
		rec := httptest.NewRecorder()
		s.editGoal(rec, req)
		return rec
	}

	// 1. No-op edit (identical trimmed text & vulnclass): must NOT reopen goal or revive completed task.
	recNoop := callEdit("  检测 /api/pay SQL 注入  ", "sqli")
	if recNoop.Code != http.StatusOK {
		t.Fatalf("no-op editGoal code=%d body=%s", recNoop.Code, recNoop.Body.String())
	}
	if task.lifecycleSnapshot().Status != "done" {
		t.Fatalf("no-op editGoal unexpectedly revived completed task: %+v", task.lifecycleSnapshot())
	}

	// 2. Material edit: atomically resets state='open', bumps content_version, archives conclusion,
	// revives task to running, and keeps HasOpenGoal()==true so plannerLoop cannot immediately close back to done!
	beforeNode, _ := task.Store.GetNode(goalID)
	recEdit := callEdit("检测 /api/pay 与 /api/refund 的逻辑越权及竞争条件", "authz")
	if recEdit.Code != http.StatusOK {
		t.Fatalf("material editGoal code=%d body=%s", recEdit.Code, recEdit.Body.String())
	}
	var dto GoalDTO
	if err := json.Unmarshal(recEdit.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.State != db.GoalStateOpen {
		t.Fatalf("edited goal DTO state=%q, want open", dto.State)
	}
	afterNode, err := task.Store.GetNode(goalID)
	if err != nil || afterNode == nil || afterNode.State != db.GoalStateOpen || afterNode.ContentVersion <= beforeNode.ContentVersion {
		t.Fatalf("afterNode=%+v (before ver=%d) err=%v", afterNode, beforeNode.ContentVersion, err)
	}
	if open, err := task.Store.HasOpenGoal(); err != nil || !open {
		t.Fatalf("HasOpenGoal after editGoal=%v err=%v, want true", open, err)
	}
	if status := task.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("task status after editGoal=%q, want running", status)
	}
	if won, err := m.CompleteActiveTaskWhenDrained(t.Context(), task.ID); err != nil || won {
		t.Fatalf("CompleteActiveTaskWhenDrained must reject task with reopened open goal: won=%v err=%v", won, err)
	}
}

type timeoutExhaustGoalProvider struct {
	goalID int64
	factID int64
}

func (p *timeoutExhaustGoalProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *timeoutExhaustGoalProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	hasToolResult := false
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				hasToolResult = true
			}
		}
	}
	if !hasToolResult {
		in, _ := json.Marshal(map[string]any{
			"goal_id":      p.goalID,
			"state":        "exhausted",
			"blocker_kind": "budget_exhausted",
			"evidence_ids": []int64{p.factID},
			"reason":       "任务墙钟超时耗尽，已落库前序实测进展但尚未拿到最终 RCE",
		})
		return llm.Message{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "call_cg_timeout",
				Name:  "conclude_goal",
				Input: in,
			}},
		}, "tool_use", llm.Usage{InputTokens: 20, OutputTokens: 10}, nil
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("终局目标结案完成。")},
	}, "end_turn", llm.Usage{InputTokens: 20, OutputTokens: 10}, nil
}

func TestMixedGoalCompletionDrainAndTimeoutPreservesTimeoutContract(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	// Part 1: Mixed goals (met + concluded_none) MUST wait for running intent to finish
	// and re-check for open goals in the same transaction.
	mixedTask, err := m.CreateTask("mixed completion", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	gMet, _ := mixedTask.Store.AddGoal(map[string]any{"text": "目标 A"}, "human")
	gNone, _ := mixedTask.Store.AddGoal(map[string]any{"text": "目标 B"}, "human")
	obsFact, _ := mixedTask.Store.AddNode(db.KindFact, map[string]any{"summary": "实测事实", "confidence": "observed"}, 0, "confirmed", "work#1", nil)
	inFlight, _ := mixedTask.Store.AddIntent(map[string]any{"summary": "收尾在跑意图"}, 5, nil, "planner")
	_, _ = mixedTask.Store.ClaimIntent(inFlight, "work#1")

	_, err = mixedTask.Store.ConcludeGoal(t.Context(), gMet, db.GoalConclusion{State: db.GoalStateMet, EvidenceIDs: []int64{obsFact}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = mixedTask.Store.ConcludeGoal(t.Context(), gNone, db.GoalConclusion{State: db.GoalStateConcludedNone, EvidenceIDs: []int64{obsFact}})
	if err != nil {
		t.Fatal(err)
	}

	// While inFlight intent is running, CompleteActiveTaskWhenDrained MUST return won=false!
	if won, err := m.CompleteActiveTaskWhenDrained(t.Context(), mixedTask.ID); err != nil || won {
		t.Fatalf("must not complete while running intent exists: won=%v err=%v", won, err)
	}
	// Finish running intent, then simulate concurrent open goal addition racing CompleteActiveTaskWhenDrained:
	// hold explorations FOR UPDATE in tx1 while CompleteActiveTaskWhenDrained waits on FOR KEY SHARE,
	// insert a new open goal in tx1 and commit -> CompleteActiveTaskWhenDrained MUST observe the new open goal and return won=false!
	if err := mixedTask.Store.SetIntentState(inFlight, "done"); err != nil {
		t.Fatal(err)
	}
	raceTx, err := m.pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var lockedExp int64
	if err := raceTx.QueryRowContext(t.Context(), `SELECT id FROM explorations WHERE id=$1 FOR UPDATE`, mixedTask.ExpID).Scan(&lockedExp); err != nil {
		_ = raceTx.Rollback()
		t.Fatal(err)
	}
	type drainRes struct {
		won bool
		err error
	}
	drainCh := make(chan drainRes, 1)
	go func() {
		w, derr := m.CompleteActiveTaskWhenDrained(t.Context(), mixedTask.ID)
		drainCh <- drainRes{won: w, err: derr}
	}()
	time.Sleep(30 * time.Millisecond)
	var racedGoalID int64
	if err := raceTx.QueryRowContext(t.Context(), `
		INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
		VALUES ($1, 'goal', '{"text":"并发插入的新目标"}'::jsonb, 0, 'open', 'human')
		RETURNING id`, mixedTask.ExpID).Scan(&racedGoalID); err != nil {
		_ = raceTx.Rollback()
		t.Fatal(err)
	}
	if err := raceTx.Commit(); err != nil {
		t.Fatal(err)
	}
	racedOut := <-drainCh
	if racedOut.err != nil || racedOut.won {
		t.Fatalf("concurrent open goal addition must prevent CompleteActiveTaskWhenDrained from winning: %+v", racedOut)
	}
	// Conclude the raced goal -> now CompleteActiveTaskWhenDrained transitions to done!
	if _, err := mixedTask.Store.ConcludeGoal(t.Context(), racedGoalID, db.GoalConclusion{
		State: db.GoalStateConcludedNone, EvidenceIDs: []int64{obsFact},
	}); err != nil {
		t.Fatal(err)
	}
	if won, err := m.CompleteActiveTaskWhenDrained(t.Context(), mixedTask.ID); err != nil || !won {
		t.Fatalf("expected CompleteActiveTaskWhenDrained to succeed once drained: won=%v err=%v", won, err)
	}
	if gotStatus := mixedTask.lifecycleSnapshot().Status; gotStatus != "done" {
		t.Fatalf("mixedTask status=%q, want done", gotStatus)
	}

	// Part 2: Timeout settleTask whose final Planner round concludes the open goal as 'exhausted'
	// MUST keep task status = "timeout" (NOT "done") so revival resets first_run_at / deadline_at!
	oldResolve, oldAugment := agent.ToolResolve, agent.ToolAugment
	t.Cleanup(func() {
		agent.ToolResolve, agent.ToolAugment = oldResolve, oldAugment
	})
	agent.ToolResolve = nil
	agent.ToolAugment = nil

	timeoutTask, err := m.CreateTask("timeout contract", "获取 RCE", nil, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	tGoal, _ := timeoutTask.Store.AddGoal(map[string]any{"text": "获取 RCE"}, "human")
	tFact, _ := timeoutTask.Store.AddNode(db.KindFact, map[string]any{"summary": "实测受限于预算", "confidence": "observed"}, 0, "confirmed", "work#1", nil)
	if _, err := m.StampTaskFirstRun(timeoutTask.ID); err != nil {
		t.Fatal(err)
	}

	pl := agent.NewPlanner(&timeoutExhaustGoalProvider{goalID: tGoal, factID: tFact}, "claude-timeout-s3b", t.TempDir(), nil, 128000, 4)
	pl.SetNonStreaming(func() bool { return true })
	wk := agent.NewWorker(&timeoutExhaustGoalProvider{}, "claude-worker-s3b", t.TempDir(), nil, 128000, 2)
	s.engine.SetAuthoritativeAgentResolver(func(tk *Task) (*agent.Planner, *agent.Worker) {
		if tk != nil && tk.ID == timeoutTask.ID {
			return pl, wk
		}
		return nil, nil
	})

	s.engine.settleTask(t.Context(), timeoutTask)

	goalAfter, err := timeoutTask.Store.GetNode(tGoal)
	if err != nil || goalAfter == nil || goalAfter.State != db.GoalStateExhausted {
		t.Fatalf("expected final timeout planner round to conclude goal as exhausted, got %+v (err=%v)", goalAfter, err)
	}
	if dto := goalDTO(goalAfter); dto.State != db.GoalStateExhausted || dto.BlockerKind != "budget_exhausted" || dto.Reason == "" || len(dto.EvidenceIDs) != 1 || dto.EvidenceIDs[0] != tFact {
		t.Fatalf("unexpected exhausted GoalDTO: %+v", dto)
	}
	if got := timeoutTask.lifecycleSnapshot().Status; got != "timeout" {
		t.Fatalf("timeout task with exhausted goal landed in status=%q, want timeout", got)
	}
	// Reviving this timed-out task must clear FirstRunAt & DeadlineAt per timeout revival contract!
	if err := m.ApplyTaskAdmission(timeoutTask.ID, "timeout", "running", false, "resume", false); err != nil {
		t.Fatalf("ApplyTaskAdmission(timeout->running): %v", err)
	}
	revived := timeoutTask.lifecycleSnapshot()
	if revived.Status != "running" || revived.FirstRunAt != 0 || revived.DeadlineAt != 0 {
		t.Fatalf("timeout revival clock reset broken: %+v", revived)
	}
}
