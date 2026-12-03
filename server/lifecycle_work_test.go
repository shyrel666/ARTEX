package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

func TestManagerCloseKeepsDatabaseOpenUntilServerExits(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	lastWrite := make(chan error, 1)
	release := make(chan struct{})
	if !s.startBackground(func() {
		<-s.ctx.Done()
		<-release
		lastWrite <- m.pg.PingContext(t.Context())
	}) {
		t.Fatal("did not start worker")
	}
	done := make(chan error, 1)
	go func() { done <- m.Close() }()
	select {
	case <-s.ctx.Done():
	case <-time.After(5 * time.Second):
		close(release)
		s.Close()
		t.Fatal("manager did not cancel its server")
	}
	close(release)
	if err := <-lastWrite; err != nil {
		t.Fatalf("database closed while server was still working: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := m.pg.PingContext(t.Context()); err == nil {
		t.Error("database still open after Manager.Close")
	}
}

func TestServerCloseWaitsForRequestAndDetachedWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		s := &Server{ctx: ctx, cancel: cancel}
		requestExit, workerExit := make(chan struct{}), make(chan struct{})
		h := s.withLifetime(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			if !errors.Is(context.Cause(r.Context()), agent.AbortShutdown) {
				t.Errorf("unexpected request cancellation: %v", context.Cause(r.Context()))
			}
			<-requestExit
		}))
		go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		if !s.startBackground(func() { <-s.ctx.Done(); <-workerExit }) {
			t.Fatal("did not start worker")
		}
		synctest.Wait()
		done := make(chan struct{})
		go func() { s.Close(); close(done) }()
		synctest.Wait()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusServiceUnavailable || s.startBackground(func() {}) {
			t.Fatal("server admitted work during shutdown")
		}
		for _, release := range []chan struct{}{requestExit, workerExit} {
			select {
			case <-done:
				t.Fatal("Close returned with work still running")
			default:
			}
			close(release)
			synctest.Wait()
		}
		<-done
		s.Close()
	})
}

func TestOverlappingServersIsolateAndUnbindAgentHooksOnClose(t *testing.T) {
	var m1, m2 *Manager
	var s1, s2 *Server
	t.Setenv(isolatedServerSchemaEnv, "")
	m1 = openRouteTestManager(t)
	s1 = newServer(t.Context(), m1, m1.dir, m1.dir, m1.dir, false)
	defer s1.Close()

	// Open a second Manager and Server in its own isolated schema inside the same process.
	t.Setenv(isolatedServerSchemaEnv, "")
	useIsolatedServerSchema(t)
	var err error
	m2, err = NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	s2 = newServer(t.Context(), m2, m2.dir, m2.dir, m2.dir, false)

	ag1, err := m1.pg.GetAgentByKey("planner")
	if err != nil || ag1 == nil {
		t.Fatalf("m1 planner agent: %v", err)
	}
	if _, err := m1.pg.SavePrompt(ag1.ID, "M1 PLANNER {{.Goal}}", "m1", "test"); err != nil {
		t.Fatal(err)
	}
	rf1, err := m1.pg.GetTool("record_fact")
	if err != nil || rf1 == nil {
		t.Fatalf("m1 record_fact: %v", err)
	}
	if err := m1.pg.UpdateTool(rf1.Key, "M1 RECORD FACT", rf1.Schema, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	ag2, err := m2.pg.GetAgentByKey("planner")
	if err != nil || ag2 == nil {
		t.Fatalf("m2 planner agent: %v", err)
	}
	if _, err := m2.pg.SavePrompt(ag2.ID, "M2 PLANNER {{.Goal}}", "m2", "test"); err != nil {
		t.Fatal(err)
	}
	rf2, err := m2.pg.GetTool("record_fact")
	if err != nil || rf2 == nil {
		t.Fatalf("m2 record_fact: %v", err)
	}
	if err := m2.pg.UpdateTool(rf2.Key, "M2 RECORD FACT", rf2.Schema, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	base := agent.NewToolSet(nil, "").WorkerTools()
	// While both servers are live, each server's context resolves against its own Manager.
	tools1, _, c1 := agent.AugmentTools(s1.ctx, "worker", base)
	c1()
	tools2, _, c2 := agent.AugmentTools(s2.ctx, "worker", base)
	c2()
	if got := names(tools1)["record_fact"]; got == nil || got.Description() != "M1 RECORD FACT" {
		t.Fatalf("s1 resolved wrong tool while s2 was open: %v", got)
	}
	if got := names(tools2)["record_fact"]; got == nil || got.Description() != "M2 RECORD FACT" {
		t.Fatalf("s2 resolved wrong tool: %v", got)
	}

	// Shut down s2 and close m2's database pool. s1 (and global fallback hooks) must
	// revert to s1/m1 instead of hitting m2's closed database.
	s2.Close()
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m2.pg.PingContext(t.Context()); err == nil {
		t.Fatal("m2 database should be closed")
	}

	if prompt, ok := agent.PromptOverride("planner"); !ok || prompt != "M1 PLANNER {{.Goal}}" {
		t.Fatalf("after s2.Close, global PromptOverride = (%q, %t), want M1 PLANNER", prompt, ok)
	}
	resolvedGlobal := names(agent.ToolResolve(t.Context(), "worker", base))
	if got := resolvedGlobal["record_fact"]; got == nil || got.Description() != "M1 RECORD FACT" {
		t.Fatalf("after s2.Close, global ToolResolve hit closed m2 or lost m1 tool: %v", got)
	}
	toolsAfter, _, cAfter := agent.AugmentTools(s1.ctx, "worker", []actool.CoreTool{base[0]})
	cAfter()
	_ = toolsAfter

	s1.Close()
	if agent.ToolResolve != nil || agent.ToolAugment != nil || agent.PromptOverride != nil {
		t.Fatal("after last server closed, global Agent hooks remained bound")
	}
}

type singleToolCallProvider struct {
	toolName string
	input    string
}

func (p singleToolCallProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, errors.New("unexpected non-streaming call")
}

func (p singleToolCallProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "call-shutdown-1", ToolName: p.toolName},
			{Type: llm.SEToolInputJSON, Text: p.input},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func TestManagerCloseWaitsForApprovalHookAndToolDatabaseWrites(t *testing.T) {
	t.Run("blocked approval cleanup finishes before database closes", func(t *testing.T) {
		useIsolatedServerSchema(t)
		dsn, _, err := db.DSN()
		if err != nil {
			t.Fatal(err)
		}
		admin, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { checkCleanup(t, "close admin verifier", admin.Close()) })

		m := openRouteTestManager(t)
		s := newRouteTestServer(t, m)

		if err := m.interceptor.SetEnabledTools([]string{"ShutdownAskProbe"}); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.SaveInterceptRule(db.InterceptRule{
			Name: "ask-shutdown-probe", Enabled: true, Priority: 100,
			MatchTarget: "tool_name", MatchType: "string", Pattern: "ShutdownAskProbe", Action: "ask",
		}); err != nil {
			t.Fatal(err)
		}
		m.interceptor.Invalidate()

		task, err := m.CreateTask("shutdown ask race", "verify approval cleanup", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "trigger ask probe"}, 5, "open", "planner", nil); err != nil {
			t.Fatal(err)
		}

		sub, unsub := s.engine.Broadcaster().Subscribe(task.ID)
		defer unsub()

		probe := actool.Build(actool.Spec{
			Name:   "ShutdownAskProbe",
			Schema: map[string]any{"type": "object"},
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				t.Error("cancelled ask probe should not execute")
				return actool.Text("unexpected"), nil
			},
		})
		wk := agent.NewWorker(singleToolCallProvider{toolName: "ShutdownAskProbe", input: `{}`}, "test", m.dir, nil, 0, 2, probe)
		wk.SetHooks(s.agentHooks)
		s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, wk })
		s.engine.Run(s.ctx, task)

		var pendingID int64
		deadline := time.After(5 * time.Second)
		for pendingID == 0 {
			select {
			case a := <-sub:
				if a.Kind != "intercept_request" {
					continue
				}
				var d struct {
					PendingID int64 `json:"pending_id"`
				}
				if json.Unmarshal([]byte(a.Detail), &d) == nil && d.PendingID > 0 {
					pendingID = d.PendingID
				}
			case <-deadline:
				t.Fatal("worker did not enter HandleAsk")
			}
		}

		// Hold a row lock on intercept_pending so HandleAsk's deferred ResolveIntercept
		// blocks after Norma returns its synthetic interrupted tool result.
		lockTx, err := admin.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lockTx.Rollback()
		var lockedID int64
		if err := lockTx.QueryRowContext(t.Context(), `SELECT id FROM intercept_pending WHERE id=$1 FOR UPDATE`, pendingID).Scan(&lockedID); err != nil {
			t.Fatal(err)
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- m.Close() }()

		select {
		case <-s.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("Manager.Close did not cancel Server")
		}
		select {
		case err := <-closeDone:
			t.Fatalf("Manager.Close returned while HandleAsk DB cleanup was still blocked (err=%v)", err)
		case <-time.After(80 * time.Millisecond):
		}

		// Release the row lock so HandleAsk can finish ResolveIntercept + MarkInterceptNotExecuted.
		if err := lockTx.Rollback(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Manager.Close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Manager.Close did not finish after releasing approval row lock")
		}

		adminDB := &db.DB{DB: admin}
		detail, err := adminDB.GetInterceptDetail(pendingID)
		if err != nil {
			t.Fatal(err)
		}
		if detail == nil || detail.Status != "denied" || detail.Audit == nil || detail.Audit.ExecutionStatus != "not_executed" {
			t.Fatalf("HandleAsk final writes did not land before DB closed: %+v", detail)
		}
	})

	t.Run("in-flight tool final write finishes before database closes", func(t *testing.T) {
		useIsolatedServerSchema(t)
		m := openRouteTestManager(t)
		s := newRouteTestServer(t, m)

		task, err := m.CreateTask("shutdown tool race", "verify tool cleanup", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "run slow tool"}, 5, "open", "planner", nil); err != nil {
			t.Fatal(err)
		}

		toolStarted := make(chan struct{})
		releaseTool := make(chan struct{})
		toolWriteErr := make(chan error, 1)
		probe := actool.Build(actool.Spec{
			Name:   "ShutdownSlowTool",
			Schema: map[string]any{"type": "object"},
			Run: func(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				close(toolStarted)
				<-ctx.Done()
				<-releaseTool
				_, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "flushed before close", "confidence": "observed"}, 0, "confirmed", "worker", nil)
				toolWriteErr <- err
				return actool.Errorf("cancelled"), nil
			},
		})
		wk := agent.NewWorker(singleToolCallProvider{toolName: "ShutdownSlowTool", input: `{}`}, "test", m.dir, nil, 0, 2, probe)
		wk.SetHooks(s.agentHooks)
		s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, wk })
		s.engine.Run(s.ctx, task)

		select {
		case <-toolStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not start ShutdownSlowTool")
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- m.Close() }()

		select {
		case <-s.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("Manager.Close did not cancel Server")
		}
		select {
		case err := <-closeDone:
			t.Fatalf("Manager.Close returned while in-flight tool was still running (err=%v)", err)
		case <-time.After(80 * time.Millisecond):
		}

		close(releaseTool)
		if err := <-toolWriteErr; err != nil {
			t.Fatalf("in-flight tool DB write failed during shutdown: %v", err)
		}
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Manager.Close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Manager.Close did not finish after tool exited")
		}
	})
}
