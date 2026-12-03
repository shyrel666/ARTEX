package server

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestEngineCloseSealsAdmissionAndWaits(t *testing.T) {
	for _, last := range []string{"operation", "routine"} {
		t.Run(last, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { checkEngineClose(t, last) })
		})
	}
}

func checkEngineClose(t *testing.T, last string) {
	t.Helper()
	task := &Task{ID: "42", TimeoutSeconds: 1}
	e := NewEngine(&Manager{tasks: map[string]*Task{task.ID: task}})
	ctx := context.Background()
	e.startDeadlineCoordinator(ctx, task)
	e.deleteMu.RLock()
	rt := e.registerTaskRoutines(ctx, task.ID, 1)
	e.deleteMu.RUnlock()
	release := make(chan struct{})
	runTaskRoutine(rt, func(ctx context.Context) {
		<-ctx.Done()
		<-release
	})
	// Detached workers can have an execution context rooted outside rt.ctx.
	execCtx := e.execContextFor(ctx, task.ID)
	if !e.beginLiveTaskOperation(task) || !e.beginTaskOperation(task.ID) {
		t.Fatal("could not register operations before shutdown")
	}

	done := make(chan struct{}, 2)
	closeEngine := func() {
		e.Close()
		done <- struct{}{}
	}
	go closeEngine()
	synctest.Wait()
	if !errors.Is(context.Cause(rt.ctx), agent.AbortShutdown) ||
		!errors.Is(context.Cause(execCtx), agent.AbortShutdown) {
		t.Fatal("shutdown did not cancel the runtime and the independent execution context")
	}
	if e.beginLiveTaskOperation(task) || e.beginTaskOperation(task.ID) || e.BeginDelete(task.ID) {
		t.Fatal("operation admitted after shutdown began")
	}
	if c := e.execContextFor(ctx, "late"); !errors.Is(context.Cause(c), agent.AbortShutdown) {
		t.Fatalf("late execution context cause = %v", context.Cause(c))
	}
	late := &Task{ID: "late", TimeoutSeconds: 1}
	e.Run(ctx, late)
	e.startDeadlineCoordinator(ctx, late)
	if _, ok := e.coordStarted.Load(late.ID); ok || e.Started(late.ID) {
		t.Fatal("shutdown allowed a new runtime to start")
	}
	e.decInflight(task.ID)
	if last == "operation" {
		close(release)
	} else {
		e.decInflight(task.ID)
	}
	synctest.Wait()
	if len(done) != 0 {
		t.Fatalf("Close returned while a task %s was still in flight", last)
	}
	go closeEngine()
	if last == "operation" {
		e.decInflight(task.ID)
	} else {
		close(release)
	}
	<-done
	<-done
	if len(e.runtimes) != 0 || len(e.execCtx) != 0 || len(e.execCancel) != 0 {
		t.Fatal("closed engine retained task contexts")
	}
}

func TestPlannerCancellationDuringDebounce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		task := &Task{ID: "42", notify: make(chan struct{}, 1)}
		e := NewEngine(nil)
		e.debounce = time.Hour
		calls := 0
		e.SetAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
			calls++
			return nil, nil
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.plannerLoop(ctx, task)
		}()
		task.Notify()
		synctest.Wait()
		if len(task.notify) != 0 {
			t.Fatal("planner did not consume the notification before cancellation")
		}
		start := time.Now()
		cancel()
		<-done
		if waited := time.Since(start); waited != 0 || calls != 0 {
			t.Fatalf("cancelling debounce waited %v and resolved agents %d times", waited, calls)
		}
	})
}

type shutdownInterruptProvider struct {
	calls   atomic.Int32
	started chan struct{}
}

func (p *shutdownInterruptProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected non-streaming call")
}

func (p *shutdownInterruptProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.calls.Add(1) == 1 {
			close(p.started)
			<-ctx.Done()
			yield(llm.StreamEvent{}, ctx.Err())
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "resumed and finished"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func TestShutdownInterruptPreservesOpenIntentAndRecoversOnRestart(t *testing.T) {
	useIsolatedServerSchema(t)
	m := openRouteTestManager(t)
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET enabled=false`); err != nil {
		t.Fatal(err)
	}

	s1 := newServer(t.Context(), m, m.dir, m.dir, m.dir, false)
	task, err := m.CreateTask("shutdown recovery", "do not mark blocked", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "interrupt me on shutdown"}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	prov := &shutdownInterruptProvider{started: make(chan struct{})}
	wk1 := agent.NewWorker(prov, "test", m.dir, nil, 0, 2)
	wk1.SetHooks(s1.agentHooks)
	s1.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, wk1 })
	s1.engine.Run(s1.ctx, task)

	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		s1.Close()
		t.Fatal("worker did not enter first LLM call")
	}

	s1.Close()

	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): node=%v err=%v", intentID, node, err)
	}
	if node.State != "open" {
		t.Fatalf("intent state after graceful shutdown = %q, want open (must not be blocked)", node.State)
	}

	acts, _, err := task.Store.ActivityList(&intentID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundShutdownAudit := false
	for _, a := range acts {
		if a.Kind == "result" {
			detail, _ := task.Store.ActivityDetail(a.ID)
			if strings.Contains(detail, "shutdown") || strings.Contains(a.Summary, "后端进程正在关闭") {
				foundShutdownAudit = true
				break
			}
		}
	}
	if !foundShutdownAudit {
		t.Fatalf("expected interrupted result activity recording shutdown cause, got %+v", acts)
	}

	// Simulate restarting a new Server on the persisted database: the open intent
	// must be re-claimed and completed instead of left behind as a failed intent.
	m2, err := NewManager(m.dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	s2 := newServer(t.Context(), m2, m2.dir, m2.dir, m2.dir, false)
	defer s2.Close()
	wk2 := agent.NewWorker(prov, "test", m2.dir, nil, 0, 2)
	wk2.SetHooks(s2.agentHooks)
	s2.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, wk2 })
	s2.restoreTaskRuntimes()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		n, err := task.Store.GetNode(intentID)
		if err != nil {
			t.Fatal(err)
		}
		if n != nil && n.State == "done" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	n, _ := task.Store.GetNode(intentID)
	t.Fatalf("restarted server did not recover and finish intent: state=%v", n)
}

func TestServerCloseUnblocksWorkerClaimIntentRowLock(t *testing.T) {
	useIsolatedServerSchema(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close row-lock admin", admin.Close()) })

	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)

	task, err := m.CreateTask("claim row lock", "cancel blocked claim on shutdown", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "locked open intent"}, 5, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Hold an exclusive row lock on the open intent in an independent session.
	lockTx, err := admin.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	var lockedID int64
	if err := lockTx.QueryRowContext(t.Context(), `SELECT id FROM exploration_nodes WHERE id=$1 FOR UPDATE`, intentID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	prov := &shutdownInterruptProvider{started: make(chan struct{})}
	wk := agent.NewWorker(prov, "test", m.dir, nil, 0, 2)
	wk.SetHooks(s.agentHooks)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, wk })
	s.engine.Run(s.ctx, task)

	// Wait until the worker query is actively blocked on the tuple/transaction lock.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		var blocked int
		_ = admin.QueryRowContext(t.Context(),
			`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND state='active'`).Scan(&blocked)
		if blocked > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Shutting down Server MUST complete while lockTx still holds the intent row lock.
	done := make(chan struct{})
	go func() {
		s.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = lockTx.Rollback()
		<-done
		t.Fatal("Server.Close hung waiting on locked ClaimIntent row without releasing lock")
	}
}
