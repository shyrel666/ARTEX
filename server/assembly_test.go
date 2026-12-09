package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// hasSkillTool reports whether the packed tool set contains the Skill meta-tool.
func hasSkillTool(tools []actool.CoreTool) bool {
	for _, t := range tools {
		if t.Name() == "Skill" {
			return true
		}
	}
	return false
}

// TestAssembleVisibleSkill verifies a filesystem skill made visible to an agent is
// packed into that agent's tool set (as the single Skill meta-tool) via the wired
// ToolAugment hook. Skills live on disk under skillDir; visibility is a per-agent
// (agent × skill_name) row keyed by the skill's directory name.
func TestAssembleVisibleSkill(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkCleanup(t, "close fixture database", pg.Close()) })

	// Filesystem skill fixture: <skillDir>/t-assemble/SKILL.md. The directory name
	// (t-assemble) is the visibility key matched against AgentSkillNames.
	skillDir := t.TempDir()
	const skillName = "t-assemble"
	if err := os.MkdirAll(filepath.Join(skillDir, skillName), 0o755); err != nil {
		t.Fatal(err)
	}
	md := "---\nname: t-assemble\ndescription: do the thing\n---\ndo the thing"
	if err := os.WriteFile(filepath.Join(skillDir, skillName, "SKILL.md"), []byte(md), 0o644); err != nil {
		t.Fatal(err)
	}

	preserveTestAgentHooks(t)
	wireAgentAugment(pg, skillDir, nil)

	ag, _ := pg.GetAgentByKey("planner")
	if ag == nil {
		t.Fatal("planner agent missing")
	}

	// Isolate this test from whatever skill visibility the planner already has in the
	// shared DB: clear it now, restore it on cleanup.
	orig, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "restore skill visibility", pg.SetAgentSkillVisibility(ag.ID, orig)) })

	// before: skill not visible → no Skill meta-tool
	extra, _, cleanup := agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if hasSkillTool(extra) {
		t.Fatalf("expected no Skill meta-tool before the skill is made visible")
	}

	// make the skill visible to planner
	if err := pg.ToggleSkillVisibility(ag.ID, skillName, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkCleanup(t, "restore fixture skill", pg.ToggleSkillVisibility(ag.ID, skillName, false)) })

	// after: the Skill meta-tool is packed in
	extra, _, cleanup = agent.ToolAugment(context.Background(), "planner")
	defer cleanup()
	if !hasSkillTool(extra) {
		t.Fatalf("expected the Skill meta-tool after making the skill visible")
	}

	// AugmentTools appends extra to base without filtering base
	combined, _, c2 := agent.AugmentTools(context.Background(), "planner", nil)
	defer c2()
	if !hasSkillTool(combined) {
		t.Fatalf("AugmentTools should surface the Skill meta-tool")
	}
}

type fakeToolListDriver struct{}
type fakeToolListConn struct{}
type fakeToolListRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (fakeToolListDriver) Open(string) (driver.Conn, error) { return &fakeToolListConn{}, nil }
func (*fakeToolListConn) Prepare(string) (driver.Stmt, error) {
	return nil, driver.ErrSkip
}
func (*fakeToolListConn) Close() error              { return nil }
func (*fakeToolListConn) Begin() (driver.Tx, error) { return nil, driver.ErrSkip }
func (*fakeToolListConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM tools") {
		cols := []string{"key", "system", "description", "schema", "agents", "enabled", "kind", "exec", "deferred"}
		data := [][]driver.Value{
			{"add_task_scope", true, "add task scope", []byte(`{"type":"object"}`), []byte(`["planner","mainagent"]`), true, "builtin", []byte(`{}`), false},
			{"add_company_scope", true, "add company scope", []byte(`{"type":"object"}`), []byte(`["planner","mainagent"]`), true, "builtin", []byte(`{}`), false},
			{"list_assets", true, "list assets", []byte(`{"type":"object"}`), []byte(`["planner","mainagent"]`), true, "builtin", []byte(`{}`), false},
		}
		return &fakeToolListRows{cols: cols, data: data}, nil
	}
	return &fakeToolListRows{cols: []string{"id"}}, nil
}

func (r *fakeToolListRows) Columns() []string { return r.cols }
func (r *fakeToolListRows) Close() error      { return nil }
func (r *fakeToolListRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestBuildToolResolve_StrictScopeDoesNotReinjectScopeTools(t *testing.T) {
	const drvName = "artex_fake_tool_resolve_driver"
	sql.Register(drvName, fakeToolListDriver{})
	sqlDB, err := sql.Open(drvName, "")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	pg := &db.DB{DB: sqlDB}
	mgr := &Manager{
		tasks: map[string]*Task{
			"42": {ID: "42", StrictScope: true},
			"43": {ID: "43", StrictScope: false},
		},
	}
	resolve := buildToolResolveWithManager(pg, pg.Assets(), mgr)

	hasTool := func(tools []actool.CoreTool, name string) bool {
		for _, tool := range tools {
			if tool.Name() == name {
				return true
			}
		}
		return false
	}

	for _, role := range []string{"mainagent", "planner"} {
		// 1. Strict via context flag: add_task_scope & add_company_scope must NOT be re-injected.
		strictCtx := intercept.WithStrictScope(context.Background(), true)
		got := resolve(strictCtx, role, nil)
		if hasTool(got, "add_task_scope") || hasTool(got, "add_company_scope") {
			t.Fatalf("%s strict ctx re-injected scope tools: got add_task_scope=%v add_company_scope=%v",
				role, hasTool(got, "add_task_scope"), hasTool(got, "add_company_scope"))
		}
		if !hasTool(got, "list_assets") {
			t.Fatalf("%s strict ctx dropped legitimate list_assets tool", role)
		}

		// 2. Strict via taskID on Manager (even if ctx lacked WithStrictScope).
		taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
		gotByTask := resolve(taskCtx, role, nil)
		if hasTool(gotByTask, "add_task_scope") || hasTool(gotByTask, "add_company_scope") {
			t.Fatalf("%s strict taskID re-injected scope tools", role)
		}

		// 3. Non-strict run still gets them injected normally.
		nonStrictCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 43})
		gotNonStrict := resolve(nonStrictCtx, role, nil)
		if !hasTool(gotNonStrict, "add_task_scope") || !hasTool(gotNonStrict, "add_company_scope") {
			t.Fatalf("%s non-strict run missing scope tools", role)
		}
	}
}

func makeStubOrderTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "stub " + name,
		Schema:      map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func TestAugmentToolsDeterministicOrderAcross20Runs(t *testing.T) {
	pg := openSQLiteCatalogDB(t)
	if _, err := pg.Exec(`INSERT INTO agents(id, key, name, role, builtin, enabled) VALUES (1, 'worker', 'Worker', 'worker', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	seedTools(pg)

	preserveTestAgentHooks(t)
	wireTools(pg, nil)
	wireAgentAugment(pg, t.TempDir(), func() ([]actool.CoreTool, map[string][]string) {
		// Build a fresh Go map on every call so Go's randomized map iteration
		// order would immediately scramble output if deferredBinds were unsorted.
		deferredBinds := map[string][]string{
			"z_defer": {"worker"},
			"a_defer": {"worker"},
			"m_defer": {"worker"},
			"c_defer": {"worker"},
			"k_defer": {"worker"},
			"b_defer": {"worker"},
			"x_defer": {"worker"},
			"e_defer": {"worker"},
			"q_defer": {"worker"},
			"h_defer": {"worker"},
			"p_other": {"planner"},
		}
		ht := []actool.CoreTool{
			makeStubOrderTool("z_defer"),
			makeStubOrderTool("a_defer"),
			makeStubOrderTool("m_defer"),
			makeStubOrderTool("c_defer"),
			makeStubOrderTool("k_defer"),
			makeStubOrderTool("b_defer"),
			makeStubOrderTool("x_defer"),
			makeStubOrderTool("e_defer"),
			makeStubOrderTool("q_defer"),
			makeStubOrderTool("h_defer"),
			makeStubOrderTool("p_other"),
		}
		return ht, deferredBinds
	})

	ts := agent.NewToolSet(nil, "w0")
	wantDeferred := "a_defer,b_defer,c_defer,e_defer,h_defer,k_defer,m_defer,q_defer,x_defer,z_defer"

	var refToolSeq, refDefSeq, refGlobalSeq string
	for i := 0; i < 20; i++ {
		base := append(ts.WorkerTools(), actool.DefaultTools()...)
		tools, def, cleanup := agent.AugmentTools(context.Background(), "worker", base)
		cleanup()

		toolNames := make([]string, len(tools))
		for j, tl := range tools {
			toolNames[j] = tl.Name()
		}
		gotTools := strings.Join(toolNames, ",")
		gotDef := strings.Join(def.Deferred, ",")
		gotGlobal := strings.Join(def.GlobalNames, ",")

		if gotDef != wantDeferred {
			t.Fatalf("run %d deferred order = %q, want strictly sorted %q", i, gotDef, wantDeferred)
		}
		if gotGlobal != wantDeferred {
			t.Fatalf("run %d global deferred order = %q, want strictly sorted %q", i, gotGlobal, wantDeferred)
		}
		if i == 0 {
			refToolSeq, refDefSeq, refGlobalSeq = gotTools, gotDef, gotGlobal
			continue
		}
		if gotTools != refToolSeq || gotDef != refDefSeq || gotGlobal != refGlobalSeq {
			t.Fatalf("run %d non-deterministic tool ordering!\n tools : %s vs %s\n defer : %s vs %s\n global: %s vs %s",
				i, gotTools, refToolSeq, gotDef, refDefSeq, gotGlobal, refGlobalSeq)
		}
	}
}
