package server

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pgtest"
)

func checkCleanup(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

const isolatedServerSchemaEnv = "ARTEX_TEST_ISOLATED_SCHEMA"

// The caller registers data cleanup with t.Cleanup and defers Server.Close.
// This drains server-owned work before even the most recently registered data
// cleanup, and leaves the pool open until all data cleanups are complete.
func openRouteTestManager(t *testing.T) *Manager {
	t.Helper()
	return openRouteTestManagerWith(t, NewManager)
}

func openRouteTestManagerWith(t testing.TB, openFn func(dir, proxyAddr string) (*Manager, error)) *Manager {
	t.Helper()
	if os.Getenv(isolatedServerSchemaEnv) == "" {
		useIsolatedServerSchema(t)
	}
	m, err := openFn(t.TempDir(), "")
	if err != nil {
		t.Fatalf("open route test manager after postgres precheck: %v", err)
	}
	t.Cleanup(func() { checkCleanupTB(t, "close manager", m.Close()) })
	return m
}

func checkCleanupTB(t testing.TB, what string, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", what, err)
	}
}

// Server startup installs process-wide Agent hooks whose closures read its PG pool.
// Restore the previous owner only after this fixture has drained its users.
func preserveTestAgentHooks(t *testing.T) {
	t.Helper()
	resolve, augment, binding := agent.ToolResolve, agent.ToolAugment, agent.FindingTrafficBindingEnabled
	prompt, wrapup, turns := agent.PromptOverride, agent.WrapupOverride, agent.WrapupMaxTurnsOverride
	timeout, timeoutTurns := agent.WrapupTaskTimeoutOverride, agent.WrapupTaskTimeoutTurnsOverride
	t.Cleanup(func() {
		agent.ToolResolve, agent.ToolAugment, agent.FindingTrafficBindingEnabled = resolve, augment, binding
		agent.PromptOverride, agent.WrapupOverride, agent.WrapupMaxTurnsOverride = prompt, wrapup, turns
		agent.WrapupTaskTimeoutOverride, agent.WrapupTaskTimeoutTurnsOverride = timeout, timeoutTurns
	})
}

func newRouteTestServer(t *testing.T, m *Manager) *Server {
	t.Helper()
	s := newServer(t.Context(), m, m.dir, m.dir, m.dir, false)
	t.Cleanup(s.Close)
	return s
}

// Use an empty schema so route tests never mutate shared development or
// concurrent test state (such as RecoverFindingRetests). The startup parameter
// applies to every pooled connection.
func useIsolatedServerSchema(t testing.TB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no PostgreSQL fixture configuration")
	}
	dsn, schema := pgtest.IsolatedSchema(t, dsn)
	t.Setenv("ARTEX_PG_DSN", dsn)
	t.Setenv(isolatedServerSchemaEnv, schema)
}

func TestRouteFixtureRestoresAgentHooksBeforeClosingManager(t *testing.T) {
	m := openRouteTestManager(t)
	preserveTestAgentHooks(t)
	agent.ToolResolve = nil
	agent.PromptOverride = func(string) (string, bool) { return "outer fixture", true }
	t.Run("route fixture", func(t *testing.T) {
		s := newRouteTestServer(t, m)
		defer s.Close()
		if agent.ToolResolve == nil {
			t.Fatal("route fixture did not install its tool resolver")
		}
	})
	if agent.ToolResolve != nil {
		t.Fatal("route fixture retained a resolver bound to its pool")
	}
	if agent.PromptOverride == nil {
		t.Fatal("route fixture discarded the original prompt override")
	}
	if prompt, ok := agent.PromptOverride("planner"); !ok || prompt != "outer fixture" {
		t.Fatal("route fixture did not restore the original prompt override")
	}
	if err := m.pg.PingContext(t.Context()); err != nil {
		t.Fatalf("pool closed before hook restoration: %v", err)
	}
}

// Exercise production startup with a persisted task unknown to the Manager, then
// verify the resource lifetimes at the same boundaries as the route fixtures.
func TestServerCloseDrainsRestoredTaskBeforeFixtureCleanup(t *testing.T) {
	useIsolatedServerSchema(t)
	parent := t.Context()
	var m *Manager
	t.Run("restore and close", func(t *testing.T) {
		m = openRouteTestManager(t)
		if _, err := m.pg.Exec(`UPDATE mcp_servers SET enabled=false`); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"ARTEX_LLM_PROVIDER", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
			t.Setenv(key, "")
		}
		row, err := m.pg.CreateTask("restored task", "stay paused", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			checkCleanup(t, "delete restored fixture task", m.pg.DeleteTask(row.ID))
			task, err := m.pg.GetTask(row.ID)
			if err != nil || task != nil {
				t.Errorf("after fixture cleanup, task exists=%t, err=%v", task != nil, err)
			}
		})
		if err := m.pg.SetPaused(row.ID, true); err != nil {
			t.Fatal(err)
		}
		id := strconv.FormatInt(row.ID, 10)
		preserveTestAgentHooks(t)
		s := New(parent, m, m.dir, m.dir, m.dir)
		defer s.Close()
		if _, ok := m.Task(id); !ok || !s.engine.Started(id) || !s.engine.IsPaused(id) {
			t.Fatal("startup did not restore the paused task and its runtime")
		}
		if !s.engine.beginTaskOperation(id) {
			t.Fatal("restored runtime rejected operation")
		}
		release := sync.OnceFunc(func() { s.engine.decInflight(id) })
		defer release()
		done := make(chan struct{})
		go func() { s.Close(); close(done) }()
		select {
		case <-s.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("server did not cancel its context")
		}
		select {
		case <-done:
			t.Fatal("server returned before the restored task operation ended")
		case <-time.After(25 * time.Millisecond):
		}
		release()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("server did not finish shutdown")
		}
		select {
		case <-s.side.done:
		default:
			t.Fatal("snapshot writer still running after shutdown")
		}
		if err := m.pg.PingContext(t.Context()); err != nil {
			t.Fatalf("manager closed before task cleanup: %v", err)
		}
	})
	// t.Run returns after all cleanups, including the fixture TempDir.
	if m != nil {
		if err := m.pg.PingContext(parent); err == nil {
			t.Error("fixture database still open")
		}
		if _, err := os.Stat(m.dir); !os.IsNotExist(err) {
			t.Errorf("fixture directory still present or inaccessible: %v", err)
		}
	}
}

func TestRouteFixtureDoesNotRecoverSharedFindingRetests(t *testing.T) {
	useIsolatedServerSchema(t)
	sharedDSN, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	sharedPG, err := db.Open(sharedDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "close simulated shared pg", sharedPG.Close()) })

	fid, err := sharedPG.AddFinding(0, 0, "fixture-isolation", "共享库复测隔离", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	retest, conv, created, err := sharedPG.CreateFindingRetest(t.Context(), fid, "stay pending")
	if err != nil || !created {
		t.Fatalf("CreateFindingRetest: created=%t err=%v", created, err)
	}

	// Simulate an unisolated caller invoking openRouteTestManager directly.
	t.Setenv(isolatedServerSchemaEnv, "")
	t.Run("standalone route test", func(t *testing.T) {
		m := openRouteTestManager(t)
		_ = m
	})

	after, err := sharedPG.FindingRetestForConversation(t.Context(), conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after == nil || after.ID != retest.ID || after.Status != "pending" {
		t.Fatalf("route fixture mutated shared finding retest: %+v", after)
	}
}

type interceptOutcomeTB struct {
	testing.TB
	fatalMsg string
	skipMsg  string
}

type tbOutcomeSignal string

func (r *interceptOutcomeTB) Fatalf(format string, args ...any) {
	r.fatalMsg = fmt.Sprintf(format, args...)
	panic(tbOutcomeSignal("fatal"))
}

func (r *interceptOutcomeTB) Fatal(args ...any) {
	r.fatalMsg = fmt.Sprint(args...)
	panic(tbOutcomeSignal("fatal"))
}

func (r *interceptOutcomeTB) Skipf(format string, args ...any) {
	r.skipMsg = fmt.Sprintf(format, args...)
	panic(tbOutcomeSignal("skip"))
}

func (r *interceptOutcomeTB) Skip(args ...any) {
	r.skipMsg = fmt.Sprint(args...)
	panic(tbOutcomeSignal("skip"))
}

func TestSchemaFixtureConnectionErrorsOmitCredentials(t *testing.T) {
	for _, dsn := range []string{
		"postgres://user:fixture-secret@localhost:invalid/test",
		"postgres://user@localhost/test?password=fixture-secret&sslmode=invalid",
		"host=localhost dbname=test password=fixture-secret sslmode=invalid",
	} {
		t.Setenv("ARTEX_PG_DSN", dsn)
		rec := &interceptOutcomeTB{TB: t}
		func() {
			defer func() {
				if signal := recover(); signal != nil {
					if _, ok := signal.(tbOutcomeSignal); !ok {
						panic(signal)
					}
				}
			}()
			useIsolatedServerSchema(rec)
		}()
		if rec.skipMsg != "" || rec.fatalMsg == "" || strings.Contains(rec.fatalMsg, "fixture-secret") {
			t.Fatal("invalid fixture DSN must fail with a diagnostic without credentials")
		}
	}
}

func TestRouteFixtureFailsWhenManagerInitErrorsAfterPrecheck(t *testing.T) {
	useIsolatedServerSchema(t)
	rec := &interceptOutcomeTB{TB: t}
	func() {
		defer func() {
			if sig, ok := recover().(tbOutcomeSignal); !ok {
				if sig != "" {
					panic(sig)
				}
			}
		}()
		openRouteTestManagerWith(rec, func(string, string) (*Manager, error) {
			return nil, errors.New("recover finding retests: boom")
		})
	}()
	if rec.skipMsg != "" {
		t.Fatalf("manager init error after precheck was skipped instead of failed: %s", rec.skipMsg)
	}
	if !strings.Contains(rec.fatalMsg, "recover finding retests: boom") {
		t.Fatalf("expected fatal manager init error, got %q", rec.fatalMsg)
	}
}
