package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// TestPoolProfilesOrder pins the failover chain query: keyless profiles can't
// serve a request and excluded ones aren't fallback targets, so neither belongs
// in the chain; the rest come back by priority, highest first.
// Deliberately does NOT touch is_default — flipping the active profile would be a
// side effect on the shared dev database.
func TestPoolProfilesOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	mk := func(name string, priority int, exclude bool, key string) int64 {
		id, err := d.SaveProfile(&LLMProfile{
			Name: name, Format: "openai", Model: "m", APIKey: key,
			Priority: priority, PoolExclude: exclude,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { execDBCleanup(t, d, `DELETE FROM llm_profiles WHERE id=$1`, id) })
		return id
	}
	lo := mk("t-pool-lo", 1, false, "k1")
	hi := mk("t-pool-hi", 9, false, "k2")
	mk("t-pool-excluded", 99, true, "k3") // excluded despite the top priority
	mk("t-pool-nokey", 50, false, "")     // no key → cannot serve anything

	chain, err := d.PoolProfiles()
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, p := range chain {
		switch p.Name {
		case "t-pool-lo", "t-pool-hi":
			got = append(got, p.ID)
		case "t-pool-excluded":
			t.Fatal("pool_exclude profile entered the failover chain")
		case "t-pool-nokey":
			t.Fatal("keyless profile entered the failover chain")
		}
	}
	if len(got) != 2 || got[0] != hi || got[1] != lo {
		t.Fatalf("chain order = %v, want [hi=%d lo=%d]", got, hi, lo)
	}
}

func TestDeleteProfileContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var d DB
	if err := d.DeleteProfileContext(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteProfileContext error=%v, want context cancellation", err)
	}
}

func TestConfigStores(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// LLM profile: save, active, key never serialized
	pid, err := d.SaveProfile(&LLMProfile{Name: "t-default", Format: "openai", Model: "gpt-x", APIKey: "secret123"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid)
	if err := d.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteProfile(pid); !errors.Is(err, ErrActiveLLMProfileDelete) {
		t.Fatalf("deleting active profile error=%v, want %v", err, ErrActiveLLMProfileDelete)
	}
	act, err := d.ActiveProfile()
	if err != nil || act == nil || act.APIKey != "secret123" {
		t.Fatalf("active profile/key: %+v err=%v", act, err)
	}
	// list must hide the key, expose hint
	list, _ := d.ListProfiles()
	for _, p := range list {
		if p.ID == pid {
			b, _ := json.Marshal(p)
			if string(b) == "" || contains(string(b), "secret123") {
				t.Fatalf("api key leaked in list json: %s", b)
			}
			if p.APIKeyHint != "…t123" {
				t.Fatalf("hint want …t123, got %q", p.APIKeyHint)
			}
		}
	}

	// agents seeded; prompt versioning
	ag, err := d.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent: %v", err)
	}
	v1, err := d.SavePrompt(ag.ID, "你是规划者 {{.Goal}}", "init", "test")
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := d.SavePrompt(ag.ID, "你是规划者 v2 {{.Goal}} {{.Scope}}", "edit", "test")
	if v2 != v1+1 {
		t.Fatalf("version should increment: %d -> %d", v1, v2)
	}
	cur, _ := d.CurrentPrompt(ag.ID)
	if cur != "你是规划者 v2 {{.Goal}} {{.Scope}}" {
		t.Fatalf("current prompt wrong: %q", cur)
	}
	vers, _ := d.ListPromptVersions(ag.ID)
	if len(vers) < 2 {
		t.Fatalf("want >=2 versions, got %d", len(vers))
	}
	pv, _ := d.PromptVars(ag.ID)
	// planner must have at least the seeded catalog vars (Goal, AssetSummary)
	if len(pv) < 2 {
		t.Fatalf("planner catalog want >=2 vars, got %d", len(pv))
	}
	d.Exec(`DELETE FROM agent_prompts WHERE agent_id=$1`, ag.ID)
	d.Exec(`UPDATE agents SET current_prompt_id=NULL WHERE id=$1`, ag.ID)

	// mcp + skill + visibility (bidirectional via one join)
	// Clean up any leftover MCP from prior runs to keep this test idempotent.
	d.Exec(`DELETE FROM mcp_servers WHERE name = 't-gh'`)
	mid, err := d.SaveMCP(&MCPServer{Name: "t-gh", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	// agent-side write. MCP is id-keyed (generic visibility join); skills are now
	// filesystem-based, so their visibility is keyed by skill (directory) name in a
	// dedicated table. Clear any pre-existing MCP visibility rows so the assertions
	// below isolate on exactly what this test sets.
	d.Exec(`DELETE FROM agent_visibility WHERE agent_id = $1 AND resource_kind = 'mcp'`, ag.ID)
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleSkillVisibility(ag.ID, "t-skill", true); err != nil {
		t.Fatal(err)
	}
	// agent-side read
	vm, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm) != 1 || vm[0] != mid {
		t.Fatalf("agent visible mcp: %+v", vm)
	}
	// resource-side read (same join row) → bidirectional
	ra, _ := d.ResourceAgents("mcp", mid)
	if len(ra) != 1 || ra[0] != ag.ID {
		t.Fatalf("resource agents: %+v", ra)
	}
	// toggle off
	d.ToggleVisibility(ag.ID, "mcp", mid, false)
	vm2, _ := d.AgentVisible(ag.ID, "mcp")
	if len(vm2) != 0 {
		t.Fatalf("after toggle off: %+v", vm2)
	}
	// skill visibility is name-keyed: verify the read, then deleting the skill's
	// visibility rows (called when a skill is removed) clears it.
	names, _ := d.AgentSkillNames(ag.ID)
	if len(names) != 1 || names[0] != "t-skill" {
		t.Fatalf("agent visible skills: %+v", names)
	}
	if err := d.DeleteSkillVisibility("t-skill"); err != nil {
		t.Fatal(err)
	}
	names2, _ := d.AgentSkillNames(ag.ID)
	if len(names2) != 0 {
		t.Fatalf("skill visibility should be cleared on delete: %+v", names2)
	}
	d.DeleteMCP(mid)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

type profileTxTestState struct {
	mu           sync.Mutex
	existing     *LLMProfile
	beginCount   int
	commitCount  int
	rollbackCnt  int
	selectInTx   []string
	updateInTx   []string
	directExecs  []string
}

type profileTxConnector struct{ st *profileTxTestState }
type profileTxDriver struct{}
type profileTxConn struct {
	st   *profileTxTestState
	inTx bool
}
type profileTx struct{ c *profileTxConn }

func (profileTxDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }
func (c *profileTxConnector) Driver() driver.Driver      { return profileTxDriver{} }
func (c *profileTxConnector) Connect(context.Context) (driver.Conn, error) {
	return &profileTxConn{st: c.st}, nil
}

func (c *profileTxConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *profileTxConn) Close() error                        { return nil }
func (c *profileTxConn) Begin() (driver.Tx, error)           { return c.BeginTx(context.Background(), driver.TxOptions{}) }
func (c *profileTxConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.st.mu.Lock()
	c.st.beginCount++
	c.st.mu.Unlock()
	c.inTx = true
	return &profileTx{c: c}, nil
}
func (c *profileTxConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *profileTxConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.inTx {
		c.st.selectInTx = append(c.st.selectInTx, query)
	}
	if c.st.existing == nil {
		return &profileSingleRow{done: true}, nil
	}
	p := *c.st.existing
	return &profileSingleRow{p: p}, nil
}
func (c *profileTxConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if c.inTx {
		c.st.updateInTx = append(c.st.updateInTx, query)
	} else {
		c.st.directExecs = append(c.st.directExecs, query)
	}
	return driver.RowsAffected(1), nil
}

func (tx *profileTx) Commit() error {
	tx.c.st.mu.Lock()
	tx.c.st.commitCount++
	tx.c.st.mu.Unlock()
	tx.c.inTx = false
	return nil
}
func (tx *profileTx) Rollback() error {
	tx.c.st.mu.Lock()
	tx.c.st.rollbackCnt++
	tx.c.st.mu.Unlock()
	tx.c.inTx = false
	return nil
}

type profileSingleRow struct {
	p    LLMProfile
	done bool
}

func (r *profileSingleRow) Columns() []string {
	return []string{
		"id", "name", "format", "base_url", "proxy", "model", "api_key",
		"rate_per_second", "rate_per_minute", "context_window_k", "reasoning_effort",
		"is_default", "priority", "pool_exclude", "thinking_type", "streaming",
		"max_tokens", "max_tokens_field", "session_header_key",
		"retry_connect_attempts", "retry_connect_interval_ms",
		"retry_empty_attempts", "retry_empty_interval_ms",
		"retry_stream_attempts", "retry_stream_interval_ms",
	}
}
func (r *profileSingleRow) Close() error { return nil }
func (r *profileSingleRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	vals := []driver.Value{
		r.p.ID, r.p.Name, r.p.Format, r.p.BaseURL, r.p.Proxy, r.p.Model, r.p.APIKey,
		r.p.RatePerSecond, r.p.RatePerMinute, int64(r.p.ContextWindowK), r.p.ReasoningEffort,
		r.p.IsDefault, int64(r.p.Priority), r.p.PoolExclude, r.p.ThinkingType, r.p.Streaming,
		int64(r.p.MaxTokens), r.p.MaxTokensField, r.p.SessionHeaderKey,
		int64(r.p.Retry.Connect.Attempts), int64(r.p.Retry.Connect.IntervalMS),
		int64(r.p.Retry.Empty.Attempts), int64(r.p.Retry.Empty.IntervalMS),
		int64(r.p.Retry.Stream.Attempts), int64(r.p.Retry.Stream.IntervalMS),
	}
	copy(dest, vals)
	return nil
}

func TestSaveProfileChecked_AtomicForUpdateOnEmptyKey(t *testing.T) {
	stored := &LLMProfile{
		ID:      7,
		Name:    "prod",
		Format:  "openai",
		BaseURL: "https://api.example.com/v1",
		Model:   "gpt-4o",
		APIKey:  "sk-secret",
	}

	t.Run("rejects route mismatch inside FOR UPDATE tx and rolls back without UPDATE", func(t *testing.T) {
		st := &profileTxTestState{existing: stored}
		raw := sql.OpenDB(&profileTxConnector{st: st})
		defer raw.Close()
		d := &DB{DB: raw}

		sentinel := errors.New("route changed")
		_, err := d.SaveProfileChecked(context.Background(), &LLMProfile{
			ID:      7,
			Name:    "prod",
			Format:  "openai",
			BaseURL: "https://attacker.example/v1",
			Model:   "gpt-4o",
			APIKey:  "",
		}, func(existing *LLMProfile) error {
			if existing.APIKey != "sk-secret" || existing.BaseURL != "https://api.example.com/v1" {
				t.Fatalf("unexpected locked row passed to callback: %+v", existing)
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want %v", err, sentinel)
		}
		if st.beginCount != 1 || st.rollbackCnt != 1 || st.commitCount != 0 {
			t.Fatalf("tx counts = begin:%d commit:%d rollback:%d, want 1/0/1", st.beginCount, st.commitCount, st.rollbackCnt)
		}
		if len(st.selectInTx) != 1 || !strings.Contains(strings.ToUpper(st.selectInTx[0]), "FOR UPDATE") {
			t.Fatalf("expected SELECT ... FOR UPDATE in tx, got %v", st.selectInTx)
		}
		if len(st.updateInTx) != 0 || len(st.directExecs) != 0 {
			t.Fatalf("expected zero UPDATEs on rejected check, got inTx=%v direct=%v", st.updateInTx, st.directExecs)
		}
	})

	t.Run("commits SELECT FOR UPDATE and UPDATE atomically in one tx when check passes", func(t *testing.T) {
		st := &profileTxTestState{existing: stored}
		raw := sql.OpenDB(&profileTxConnector{st: st})
		defer raw.Close()
		d := &DB{DB: raw}

		id, err := d.SaveProfileChecked(context.Background(), &LLMProfile{
			ID:      7,
			Name:    "prod-renamed",
			Format:  "openai",
			BaseURL: "https://api.example.com/v1",
			Model:   "gpt-4o-mini",
			APIKey:  "",
		}, func(existing *LLMProfile) error {
			return nil
		})
		if err != nil || id != 7 {
			t.Fatalf("SaveProfileChecked = (%d, %v), want (7, nil)", id, err)
		}
		if st.beginCount != 1 || st.commitCount != 1 || st.rollbackCnt != 0 {
			t.Fatalf("tx counts = begin:%d commit:%d rollback:%d, want 1/1/0", st.beginCount, st.commitCount, st.rollbackCnt)
		}
		if len(st.selectInTx) != 1 || !strings.Contains(strings.ToUpper(st.selectInTx[0]), "FOR UPDATE") {
			t.Fatalf("expected SELECT ... FOR UPDATE in tx, got %v", st.selectInTx)
		}
		if len(st.updateInTx) != 1 || !strings.Contains(strings.ToUpper(st.updateInTx[0]), "UPDATE LLM_PROFILES") {
			t.Fatalf("expected UPDATE llm_profiles in same tx, got %v", st.updateInTx)
		}
	})

	t.Run("missing profile returns ErrLLMProfileNotFound and rolls back", func(t *testing.T) {
		st := &profileTxTestState{existing: nil}
		raw := sql.OpenDB(&profileTxConnector{st: st})
		defer raw.Close()
		d := &DB{DB: raw}

		if _, err := d.SaveProfileChecked(context.Background(), &LLMProfile{ID: 999, APIKey: ""}, nil); !errors.Is(err, ErrLLMProfileNotFound) {
			t.Fatalf("err = %v, want %v", err, ErrLLMProfileNotFound)
		}
		if st.beginCount != 1 || st.rollbackCnt != 1 || st.commitCount != 0 || len(st.updateInTx) != 0 {
			t.Fatalf("unexpected tx state for missing profile: %+v", st)
		}
	})
}
