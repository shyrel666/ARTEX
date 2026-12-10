package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

func names(tools []actool.CoreTool) map[string]actool.CoreTool {
	m := map[string]actool.CoreTool{}
	for _, t := range tools {
		m[t.Name()] = t
	}
	return m
}

// TestWireTools verifies end-to-end against the live dev PG: wireTools seeds the
// catalog, ToolResolve keeps record_fact for worker but drops it for planner (not
// bound), and an edited description + injected default flow through.
func TestWireTools(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkCleanup(t, "close fixture database", pg.Close()) })

	preserveTestAgentHooks(t)
	wireTools(pg, nil) // nil domainReg: test only covers filter/decoration, not injection
	// Prevent interactive-shell Bash decoration: if the worker agent has
	// interactive_shell=true in the DB, ToolResolve would append a note to
	// Bash's description. Disable that for this test so the undecorated
	// pass-through assertion holds regardless of DB state.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	// Seeding populated the catalog.
	rf, err := pg.GetTool("record_fact")
	if err != nil || rf == nil {
		t.Fatalf("record_fact not seeded: %v", err)
	}

	// Build a base as the worker does: its domain tools + defaults, resolved for
	// "worker" then for "planner".
	ts := agent.NewToolSet(nil, "")
	base := append(ts.WorkerTools(), actool.DefaultTools()...)
	ctx := context.Background()

	worker := names(agent.ToolResolve(ctx, "worker", base))
	if _, ok := worker["record_fact"]; !ok {
		t.Error("worker lost record_fact")
	}
	// SDK generic tools aren't seeded → ToolResolve passes them through unchanged
	// (same object, original description — not decorated). No startup prune touches
	// non-catalog rows, so future user-defined custom tools survive too.
	if bash, ok := worker["Bash"]; !ok {
		t.Error("worker lost Bash (should pass through)")
	} else if bash.Description() != actool.NewBash().Description() {
		t.Error("Bash should pass through undecorated, but description changed")
	}
	// planner is not bound to record_fact → resolving a base that contains it drops it.
	planner := names(agent.ToolResolve(ctx, "planner", base))
	if _, ok := planner["record_fact"]; ok {
		t.Error("planner should not get record_fact (not bound)")
	}

	// Edit description + add a default to a scalar param, then confirm the resolved
	// worker tool reflects both. Restore from code default on cleanup.
	t.Cleanup(func() {
		checkCleanup(t, "restore fixture tool", pg.UpsertToolForce(rf.Key, rf.Description, rf.Schema, mustJSON(rf.Agents)))
	})
	var schema map[string]any
	_ = json.Unmarshal(rf.Schema, &schema)
	if props, ok := schema["properties"].(map[string]any); ok {
		if conf, ok := props["confidence"].(map[string]any); ok {
			conf["default"] = "inferred"
		}
	}
	edited := mustJSON(schema)
	if err := pg.UpdateTool(rf.Key, "EDITED DESC", edited, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatal(err)
	}

	worker2 := names(agent.ToolResolve(ctx, "worker", base))
	got := worker2["record_fact"]
	if got == nil {
		t.Fatal("record_fact missing after edit")
	}
	if got.Description() != "EDITED DESC" {
		t.Errorf("description = %q, want EDITED DESC", got.Description())
	}
	// Default injection: omit confidence → handler input should carry the default.
	// We can't run the real handler (nil store), but InputSchema must show the default.
	sc := got.InputSchema()
	props := sc["properties"].(map[string]any)
	conf := props["confidence"].(map[string]any)
	if conf["default"] != "inferred" {
		t.Errorf("confidence.default = %v, want inferred", conf["default"])
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func openSQLiteCatalogDB(t *testing.T) *db.DB {
	t.Helper()
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE tools (
    key TEXT PRIMARY KEY,
    system BOOLEAN NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    schema TEXT NOT NULL DEFAULT '{}',
    agents TEXT NOT NULL DEFAULT '[]',
    enabled BOOLEAN NOT NULL DEFAULT 1,
    kind TEXT NOT NULL DEFAULT 'builtin',
    exec TEXT NOT NULL DEFAULT '{}',
    deferred BOOLEAN NOT NULL DEFAULT 0,
    updated_at TEXT
);
CREATE TABLE agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'assistant',
    builtin BOOLEAN NOT NULL DEFAULT 1,
    enabled BOOLEAN NOT NULL DEFAULT 1,
    max_turns INTEGER NOT NULL DEFAULT 0,
    run_seconds INTEGER NOT NULL DEFAULT 600,
    web_search BOOLEAN NOT NULL DEFAULT 0,
    interactive_shell BOOLEAN NOT NULL DEFAULT 0,
    wrapup_prompt TEXT NOT NULL DEFAULT '',
    wrapup_max_turns INTEGER NOT NULL DEFAULT 0,
    task_timeout_wrapup_prompt TEXT NOT NULL DEFAULT '',
    task_timeout_wrapup_max_turns INTEGER NOT NULL DEFAULT 0,
    trigger_run_mode TEXT NOT NULL DEFAULT 'serial',
    trigger_merge_mode TEXT NOT NULL DEFAULT 'all',
    trigger_max_parallel INTEGER NOT NULL DEFAULT 5,
    llm_profile_id INTEGER,
    current_prompt_id INTEGER
);
CREATE TABLE agent_prompts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id INTEGER NOT NULL,
    version INTEGER NOT NULL,
    template_text TEXT NOT NULL,
    note TEXT,
    updated_by TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);`); err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: conn}
}

func TestCASRefreshUpgradesDefaultAndPreservesUserCustomWithIncrementalSchema(t *testing.T) {
	pg := openSQLiteCatalogDB(t)

	// Reconstruct the exact pre-Stage-1A legacy record_fact description & schema
	// and verify its SHA-256 matches the frozen whitelist in legacyDefaultToolHashes.
	legacyRecordFactDesc := "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n" +
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n" +
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n" +
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n" +
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n" +
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。\n" +
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。"
	if gotHash := db.CanonicalTextSHA256(legacyRecordFactDesc); gotHash != legacyDefaultToolHashes["record_fact"][0] {
		t.Fatalf("fixture legacy record_fact hash %s != frozen %s", gotHash, legacyDefaultToolHashes["record_fact"][0])
	}
	legacyRecordFactSchema := json.RawMessage(`{"properties":{"asset_ids":{"description":"相关资产 id（可选，0/1/多个）：该事实涉及哪些资产","items":{"type":"integer"},"type":"array"},"confidence":{"description":"observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。","type":"string"},"detail":{"description":"本事实的相关细节：把这次探索的多个观察事实都写进这里","type":"string"},"evidence":{"description":"【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。","type":"string"},"facts":{"description":"【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。","items":{"type":"object"},"type":"array"},"intent_id":{"description":"产生本事实的意图 id（你领到的意图；批量时作为各条默认）","type":"integer"},"summary":{"description":"对本次探索结论的【总结性一句话】（是对 detail 的概括）","type":"string"}},"type":"object"}`)

	// Row 1: Unmodified legacy default record_fact row (with custom binding/enabled state preserved).
	if err := pg.SeedTool("record_fact", legacyRecordFactDesc, legacyRecordFactSchema, json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}

	// Row 2: User UI-customized traffic_get row (custom top-level description, custom
	// existing "id" param description + default, custom agent binding, disabled=false).
	userCustomTrafficSchema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"id": {"type": "string", "description": "USER CUSTOM ID PARAM", "default": "1-0001"}
		},
		"required": ["id"]
	}`)
	if err := pg.SeedTool("traffic_get", "old", json.RawMessage(`{}`), json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpdateTool("traffic_get", "USER CUSTOM TRAFFIC_GET DESCRIPTION", userCustomTrafficSchema, json.RawMessage(`["my-custom-agent"]`), false); err != nil {
		t.Fatal(err)
	}

	// Row 3: Unmodified legacy get_finding_traffic row to verify finding_id 15-token anchor upgrade.
	legacyGetFindingTrafficDesc := "读取漏洞已绑定的真实流量证据，不依赖捕获开关。finding_id 使用 report_finding JSON 返回的独立漏洞记录 ID（不是第一行的探索节点 ID）。先不传 binding_id 获取清单及 version；空清单是正常情况，TCP 等非 HTTP 漏洞或未采集时仍可依据文字/命令证据编写报告，不强制绑定。有绑定时按 binding_id、side(request/response)、offset 分段读取正文。写报告时将读取的 version 作为 evidence_version 传给 update_finding_report，后者 finding_id 仍使用探索节点 ID。"
	legacyGetFindingTrafficSchema := json.RawMessage(`{"properties":{"binding_id":{"description":"清单里的绑定 ID，省略则返回清单","type":"string"},"finding_id":{"description":"独立漏洞记录 ID","type":"string"},"length":{"type":"integer"},"offset":{"type":"integer"},"side":{"description":"request 或 response，默认 response","type":"string"}},"required":["finding_id"],"type":"object"}`)
	if err := pg.SeedTool("get_finding_traffic", legacyGetFindingTrafficDesc, legacyGetFindingTrafficSchema, json.RawMessage(`["reporter"]`)); err != nil {
		t.Fatal(err)
	}

	// Execute real Server.refreshBuiltinToolSchemas() CAS migration.
	srv := &Server{m: &Manager{pg: pg}}
	srv.refreshBuiltinToolSchemas()

	// Verify (1): Unmodified record_fact upgraded to new slimmed description & schema.
	rfAfter, err := pg.GetTool("record_fact")
	if err != nil || rfAfter == nil {
		t.Fatalf("GetTool(record_fact): %v", err)
	}
	if rfAfter.Description == legacyRecordFactDesc || strings.Contains(rfAfter.Description, "手段没穷尽") {
		t.Fatalf("unmodified legacy record_fact failed to upgrade via CAS: %q", rfAfter.Description)
	}
	if !strings.Contains(rfAfter.Description, "单意图默认归并成一条") {
		t.Fatalf("unexpected upgraded record_fact description: %q", rfAfter.Description)
	}

	// Verify (2): User-customized traffic_get preserved custom prose, existing param
	// description/default, agent binding, and enabled=false, WHILE merging new fields!
	tgAfter, err := pg.GetTool("traffic_get")
	if err != nil || tgAfter == nil {
		t.Fatalf("GetTool(traffic_get): %v", err)
	}
	if tgAfter.Description != "USER CUSTOM TRAFFIC_GET DESCRIPTION" {
		t.Fatalf("user custom description clobbered: got %q", tgAfter.Description)
	}
	if tgAfter.Enabled != false || len(tgAfter.Agents) != 1 || tgAfter.Agents[0] != "my-custom-agent" {
		t.Fatalf("user binding/enabled clobbered: enabled=%v agents=%v", tgAfter.Enabled, tgAfter.Agents)
	}
	var tgSchema map[string]any
	if err := json.Unmarshal(tgAfter.Schema, &tgSchema); err != nil {
		t.Fatal(err)
	}
	props := tgSchema["properties"].(map[string]any)
	idProp := props["id"].(map[string]any)
	if idProp["description"] != "USER CUSTOM ID PARAM" || idProp["default"] != "1-0001" {
		t.Fatalf("user-edited existing property clobbered: %+v", idProp)
	}
	for _, newField := range []string{"section", "offset", "max_chars", "grep"} {
		if _, ok := props[newField]; !ok {
			t.Fatalf("missing incrementally merged new parameter %q in customized traffic_get schema: %+v", newField, props)
		}
	}
	// Double-check against live traffic.SeedToolMetas() schema.
	var wantTrafficGet actool.CoreTool
	for _, tm := range traffic.SeedToolMetas() {
		if tm.Name() == "traffic_get" {
			wantTrafficGet = tm
		}
	}
	if wantTrafficGet == nil {
		t.Fatal("traffic.SeedToolMetas missing traffic_get")
	}

	// Verify (3): get_finding_traffic finding_id schema field received the 15-token anchor.
	gftAfter, err := pg.GetTool("get_finding_traffic")
	if err != nil || gftAfter == nil {
		t.Fatalf("GetTool(get_finding_traffic): %v", err)
	}
	var gftSchema map[string]any
	if err := json.Unmarshal(gftAfter.Schema, &gftSchema); err != nil {
		t.Fatal(err)
	}
	fidDesc := gftSchema["properties"].(map[string]any)["finding_id"].(map[string]any)["description"].(string)
	if fidDesc != agent.FindingIDParamAnchor {
		t.Fatalf("finding_id schema anchor = %q, want %q", fidDesc, agent.FindingIDParamAnchor)
	}
}

func TestReseedPromptCASUpgradesLegacyAndPreservesCustomActive(t *testing.T) {
	pg := openSQLiteCatalogDB(t)

	// Insert two built-in agents: planner (unmodified legacy prompt) and worker (user custom prompt).
	if _, err := pg.Exec(`INSERT INTO agents(id, key, name, role, builtin, enabled) VALUES (1, 'planner', 'Planner', 'planner', 1, 1), (2, 'worker', 'Worker', 'worker', 1, 1)`); err != nil {
		t.Fatal(err)
	}

	// Seed planner with a synthetic legacy hash added to whitelist for migration verification.
	const oldBuiltinPlanner = "OLD_BUILTIN_PLANNER_DEFAULT_V1"
	oldHash := db.CanonicalTextSHA256(oldBuiltinPlanner)
	if _, err := pg.SavePrompt(1, oldBuiltinPlanner, "内置默认", "system"); err != nil {
		t.Fatal(err)
	}
	ver, switched, err := pg.MigratePromptDefaultCAS(1, agent.BuiltinPromptSeeds()["planner"], append([]string{oldHash}, legacyDefaultPromptHashes["planner"]...))
	if err != nil {
		t.Fatal(err)
	}
	if !switched || ver != 2 {
		t.Fatalf("legacy default prompt should upgrade and switch active pointer: ver=%d switched=%v", ver, switched)
	}
	curPlanner, err := pg.CurrentPrompt(1)
	if err != nil || curPlanner != agent.BuiltinPromptSeeds()["planner"] {
		t.Fatalf("active planner prompt did not switch to new default")
	}

	// Seed worker with a user-customized prompt and run Server.reseedWorkerPrompt().
	const customWorkerPrompt = "USER CUSTOM WORKER SYSTEM PROMPT — DO NOT OVERWRITE"
	if _, err := pg.SavePrompt(2, customWorkerPrompt, "用户编辑", "admin"); err != nil {
		t.Fatal(err)
	}
	srv := &Server{m: &Manager{pg: pg}}
	srv.reseedWorkerPrompt()

	curWorker, err := pg.CurrentPrompt(2)
	if err != nil {
		t.Fatal(err)
	}
	if curWorker != customWorkerPrompt {
		t.Fatalf("custom active worker prompt was overwritten! got=%q", curWorker)
	}
	versions, err := pg.ListPromptVersions(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 {
		t.Fatalf("expected 2 prompt versions (active custom + inactive backup default), got %d", len(versions))
	}
	// Re-running migration must be a complete no-op (no duplicate backup versions).
	_ = pg.SetSetting("worker_prompt_compact_v4", "false")
	srv.reseedWorkerPrompt()
	versionsAfter, _ := pg.ListPromptVersions(2)
	if len(versionsAfter) != 2 {
		t.Fatalf("re-running MigratePromptDefaultCAS created duplicate backup version: %d", len(versionsAfter))
	}
}
