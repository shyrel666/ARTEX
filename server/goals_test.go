package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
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
