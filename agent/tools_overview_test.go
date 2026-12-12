package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pgtest"
	"github.com/Autumn-27/norma/llm"
	_ "modernc.org/sqlite"
)

func TestOverviewTextBudgetIsFairAndUTF8Safe(t *testing.T) {
	if got := relatedOverviewBudgetForSources(1); got != relatedOverviewMaxTextPerSource {
		t.Fatalf("single source budget=%d want=%d", got, relatedOverviewMaxTextPerSource)
	}
	perSource := relatedOverviewBudgetForSources(db.MaxTaskSourceCount)
	if perSource*db.MaxTaskSourceCount > relatedOverviewTotalTextRunes {
		t.Fatalf("aggregate budget exceeded: per_source=%d", perSource)
	}

	budget := overviewTextBudget{remaining: 5}
	got := budget.take(strings.Repeat("中", 10), 20)
	if !utf8.ValidString(got) {
		t.Fatalf("budget truncation produced invalid UTF-8: %q", got)
	}
	if utf8.RuneCountInString(got) != 5 || !budget.truncated || budget.remaining != 0 {
		t.Fatalf("unexpected truncation: got=%q budget=%+v", got, budget)
	}
	if tail := budget.take("more", 20); tail != "" {
		t.Fatalf("exhausted budget returned more text: %q", tail)
	}
}

func TestFormatGraphOverviewForPromptPreservesAllFieldsWithoutMutatingInput(t *testing.T) {
	raw := map[string]any{
		"task":          map[string]any{"description": "Shiro 综合渗透", "goal": "获取 RCE"},
		"frontier_open": 1,
		"open_intents": []map[string]any{
			{"id": int64(77), "state": "open", "summary": "探测 /admin 未授权", "parents": []int64{12, 15}, "asset_ids": []any{int64(5), int64(6)}},
		},
		"running_intents": []map[string]any{
			{"id": int64(78), "state": "running", "summary": "爆破 Shiro key", "parents": []int64{12}},
		},
		"recent_done_intents": []map[string]any{
			{"id": int64(88), "state": "exhausted", "summary": "测试 /login 反序列化", "parents": []int64{12}, "yields": []int64{101}},
		},
		"recent_facts": []map[string]any{
			{"id": int64(101), "state": "confirmed", "confidence": "observed", "from_intent": int64(12), "summary": "识别 X 站点 Shiro 1.2.4"},
		},
		"finding_list": []map[string]any{
			{"id": int64(205), "from_intent": int64(88), "summary": "Shiro RememberMe RCE"},
		},
		"assets": map[string]any{
			"total":   2,
			"by_type": map[string]int{"endpoint": 1, "service": 1},
			"items": []map[string]any{
				{"id": int64(5), "type": "service", "label": "https://target.example.com:8443", "coverage": "covered"},
				{"id": int64(6), "type": "endpoint", "label": "POST https://target.example.com:8443/login", "coverage": "uncovered"},
			},
		},
	}

	rendered := formatGraphOverviewForPrompt(raw)
	if rendered == "" {
		t.Fatal("formatGraphOverviewForPrompt returned empty string")
	}

	// Input Go map must remain []map[string]any (unmutated for callers/tests).
	if _, ok := raw["open_intents"].([]map[string]any); !ok {
		t.Fatalf("formatGraphOverviewForPrompt mutated input map: %T", raw["open_intents"])
	}
	assetsIn := raw["assets"].(map[string]any)
	if _, ok := assetsIn["items"].([]map[string]any); !ok {
		t.Fatalf("formatGraphOverviewForPrompt mutated assets.items: %T", assetsIn["items"])
	}

	for _, want := range []string{
		`#77 [open|p:#12,#15|assets:5,6] 探测 /admin 未授权`,
		`#78 [running|p:#12] 爆破 Shiro key`,
		`#88 [exhausted|p:#12→y:#101] 测试 /login 反序列化`,
		`#101 [confirmed|observed|from:#12] 识别 X 站点 Shiro 1.2.4`,
		`#205 [from:#88] Shiro RememberMe RCE`,
		`#5 [service|covered] https://target.example.com:8443`,
		`#6 [endpoint|uncovered] POST https://target.example.com:8443/login`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("compact prompt overview missing %q:\n%s", want, rendered)
		}
	}

	// Verify 0-asset and >30-asset summary shapes render cleanly without items.
	zeroRendered := formatGraphOverviewForPrompt(map[string]any{
		"assets": map[string]any{"total": 0},
	})
	if !strings.Contains(zeroRendered, `"total":0`) || strings.Contains(zeroRendered, `"items"`) {
		t.Fatalf("unexpected 0-asset render: %s", zeroRendered)
	}
	overLimitRendered := formatGraphOverviewForPrompt(map[string]any{
		"assets": map[string]any{"total": 31, "by_type": map[string]int{"endpoint": 31}},
	})
	if !strings.Contains(overLimitRendered, `"total":31`) || strings.Contains(overLimitRendered, `"items"`) {
		t.Fatalf("unexpected 31-asset render: %s", overLimitRendered)
	}
}

func TestGraphOverviewDataIncludesTaskAssetOverviewAndHonorsCoverageDisabled(t *testing.T) {
	d := openIsolatedTestDB(t)

	tk, err := d.CreateTask("graph overview assets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	as := d.Assets()
	epURL := fmt.Sprintf("https://gov%d.invalid/api/check", tk.ID)
	epID, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    epURL,
		Method: "POST",
		TaskID: tk.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	exp := d.Exploration(tk.ExplorationID)
	// Anchor OriginFactID() -> must remain uncovered (not false covered).
	if origID, err := exp.OriginFactID(); err == nil && origID > 0 {
		_ = exp.Anchor(origID, epID)
	}

	tsx := NewToolSet(exp, "planner")
	tsx.SetTaskID(tk.ID)
	tsx.SetAssetStore(as, as.Companies())

	ovData := tsx.graphOverviewData()
	assetsView, ok := ovData["assets"].(map[string]any)
	if !ok {
		t.Fatalf("graphOverviewData missing assets map: %+v", ovData)
	}
	items, ok := assetsView["items"].([]map[string]any)
	if !ok || len(items) == 0 {
		t.Fatalf("expected inline items in graphOverviewData.assets: %+v", assetsView)
	}
	foundUncovered := false
	for _, it := range items {
		if it["id"] == epID {
			if it["coverage"] != "uncovered" {
				t.Fatalf("expected ep #%d coverage=uncovered with origin anchor, got %v", epID, it["coverage"])
			}
			foundUncovered = true
		}
	}
	if !foundUncovered {
		t.Fatalf("endpoint #%d missing from assets overview items: %+v", epID, items)
	}

	// ToolSet.SetCoverageEnabled(false) must override item coverage to "unknown"
	// and omit visible coverage summary labels from assets.
	tsx.SetCoverageEnabled(false)
	ovDisabled := tsx.graphOverviewData()
	disabledAssets := ovDisabled["assets"].(map[string]any)
	if _, exists := disabledAssets["coverage_label"]; exists {
		t.Fatalf("SetCoverageEnabled(false) unexpectedly exposed assets.coverage_label: %+v", disabledAssets)
	}
	disabledItems := disabledAssets["items"].([]map[string]any)
	for _, it := range disabledItems {
		if it["coverage"] != "unknown" {
			t.Fatalf("SetCoverageEnabled(false) left coverage=%v on item %+v", it["coverage"], it)
		}
	}
}

const overviewFixtureIP = "198.51.100.11"

func TestGraphOverviewIsolationPreservesCollidingAssets(t *testing.T) {
	// Simulate a shared database in an outer schema, including the exact fixture keys.
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	outer, _ := pgtest.IsolatedSchema(t, dsn)
	t.Setenv("ARTEX_PG_DSN", outer)
	d, err := db.Open(outer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	tk, err := d.CreateTask("existing assets", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.UpsertIP(db.UpsertIPReq{IP: overviewFixtureIP, TaskID: tk.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertEndpoint(db.UpsertEndpointReq{
		URL: "http://" + overviewFixtureIP + ":18081/api/a", Method: "GET", TaskID: tk.ID,
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var rows string
		if err := d.QueryRow(`SELECT jsonb_agg(a ORDER BY a.id)::text FROM assets a`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := snapshot()
	t.Run("overview", TestGraphOverviewDataDisambiguatesAnchoredVsVisibleAssetCoverage)
	if snapshot() != before {
		t.Fatal("overview fixture changed pre-existing assets or their task associations")
	}
}

func TestGraphOverviewDataDisambiguatesAnchoredVsVisibleAssetCoverage(t *testing.T) {
	d := openIsolatedTestDB(t)

	strict := true
	tk, err := d.CreateTaskWithOptions("strict 5/5 vs 5/6 disambiguation", "goal", db.TaskCreateOptions{
		StrictScope: &strict,
	})
	if err != nil {
		t.Fatal(err)
	}

	as := d.Assets()
	ipStr := overviewFixtureIP
	ipID, err := as.UpsertIP(db.UpsertIPReq{IP: ipStr, TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	svcID, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    fmt.Sprintf("http://%s:18081", ipStr),
		IP:     ipStr,
		TaskID: tk.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ep1, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: fmt.Sprintf("http://%s:18081/api/a", ipStr), Method: "GET", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: fmt.Sprintf("http://%s:18081/api/b", ipStr), Method: "GET", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}
	ep3, err := as.UpsertEndpoint(db.UpsertEndpointReq{URL: fmt.Sprintf("http://%s:18081/static/app.js", ipStr), Method: "GET", TaskID: tk.ID})
	if err != nil {
		t.Fatal(err)
	}

	exp := d.Exploration(tk.ExplorationID)
	// Anchor the 5 real assets to an observed fact while leaving linkHostAssets' derived root_domain unanchored and task_scope empty.
	if _, err := exp.AddNode(db.KindFact, map[string]any{"summary": "实测覆盖 5 项核心资产", "confidence": "observed"}, 0, "confirmed", "work#1", []int64{ipID, svcID, ep1, ep2, ep3}); err != nil {
		t.Fatal(err)
	}

	tsx := NewToolSet(exp, "planner")
	tsx.SetTaskID(tk.ID)
	tsx.SetAssetStore(as, as.Companies())

	ovData := tsx.graphOverviewData()
	covView, ok := ovData["coverage"].(map[string]any)
	if !ok {
		t.Fatalf("missing coverage map: %+v", ovData)
	}
	assetsView, ok := ovData["assets"].(map[string]any)
	if !ok {
		t.Fatalf("missing assets map: %+v", ovData)
	}
	if covView["scoped_or_anchored_ratio"] != "5/5" || covView["coverage_basis"] != "scope_or_anchored_assets" {
		t.Fatalf("unexpected coverage block (want 5/5 scope_or_anchored_assets): %+v", covView)
	}
	if assetsView["visible_coverage_ratio"] != "5/6" || assetsView["coverage_basis"] != "all_visible_assets" || assetsView["visible_uncovered"] != 1 {
		t.Fatalf("unexpected assets block (want 5/6 all_visible_assets with 1 uncovered): %+v", assetsView)
	}

	rendered := renderGraphOverview(ovData)
	for _, want := range []string{
		"声明范围及图谱锚定资产覆盖 5/5",
		"全量可见资产覆盖 5/6",
		"1 条未覆盖",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered graph overview missing %q:\n%s", want, rendered)
		}
	}
}

func TestGraphOverviewLargeAssetCoverageConcurrentSnapshot(t *testing.T) {
	d := openIsolatedTestDB(t)
	tk, err := d.CreateTask("concurrent asset inventory", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	exp := d.Exploration(tk.ExplorationID)
	ts := NewToolSet(exp, "planner")
	ts.SetTaskID(tk.ID)
	ts.SetAssetStore(as, as.Companies())

	// One covered asset stays visible. Toggle the last, uncovered asset between reads.
	var toggleID int64
	for i := 0; i < 32; i++ {
		id, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: fmt.Sprintf("overview%d.invalid", i), TaskID: tk.ID})
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if _, err := exp.AddNode(db.KindFact, map[string]any{"summary": "observed"}, 0, "confirmed", "work#1", []int64{id}); err != nil {
				t.Fatal(err)
			}
		}
		toggleID = id
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	ready := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := d.Exec(`UPDATE assets SET task_ids = CASE WHEN $1 = ANY(task_ids)
				THEN '{}'::bigint[] ELSE ARRAY[$1]::bigint[] END WHERE id = $2`, tk.ID, toggleID); err != nil {
				t.Error(err)
				return
			}
			if i == 0 {
				close(ready)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	select {
	case <-ready:
	case <-done:
		t.Fatal("asset writer stopped before the first update")
	}
	for i := 0; i < 40; i++ {
		assets, ok := ts.graphOverviewData()["assets"].(map[string]any)
		if !ok {
			t.Fatal("missing asset overview")
		}
		total, _ := assets["total"].(int)
		covered, _ := assets["visible_covered"].(int)
		uncovered, _ := assets["visible_uncovered"].(int)
		if (total != 31 && total != 32) || covered != 1 || covered+uncovered != total ||
			assets["visible_coverage_ratio"] != fmt.Sprintf("%d/%d", covered, total) {
			t.Fatalf("inconsistent snapshot at read %d: %+v", i, assets)
		}
	}
}

func TestMarshalCompactAssetsForWorkerStripsEmptyAndTruncatesHugeArrays(t *testing.T) {
	port := 8443
	status := 200
	params := make([]map[string]any, 22)
	for i := range params {
		params[i] = map[string]any{"location": "query", "name": fmt.Sprintf("p%d", i)}
	}
	openPorts := make([]map[string]any, 25)
	for i := range openPorts {
		openPorts[i] = map[string]any{"port": 1000 + i, "service": "tcp"}
	}
	assets := []*db.Asset{
		{
			ID:                9,
			Type:              "endpoint",
			TaskIDs:           []int64{1, 2, 3},
			RootDomain:        "example.com",
			CSegment:          "10.0.0.0/24",
			LastSeen:          "2026-12-09T00:00:00Z",
			TaskSource:        "company",
			TaskSourceSummary: "long noisy source summary",
			FaviconMMH3:       "11223344",
			URL:               "https://app.example.com:8443/api/login",
			Method:            "POST",
			Port:              &port,
			StatusCode:        &status,
			Technologies:      []string{"Shiro", "Spring"},
			Params:            params,
			OpenPorts:         openPorts,
		},
	}

	got := marshalCompactAssetsForWorker(assets)
	for _, unwanted := range []string{"task_ids", "root_domain", "c_segment", "last_seen", "task_source", "favicon_mmh3"} {
		if strings.Contains(got, unwanted) {
			t.Fatalf("compact asset projection leaked noisy field %q:\n%s", unwanted, got)
		}
	}
	for _, wanted := range []string{
		`"params_total":22`,
		`"open_ports_total":25`,
		`完整参数调 list_assets(ids=[9])`,
		`"url":"https://app.example.com:8443/api/login"`,
		`"method":"POST"`,
	} {
		if !strings.Contains(got, wanted) {
			t.Fatalf("compact asset projection missing %q:\n%s", wanted, got)
		}
	}
}

type workerSchemaCaptureProvider struct {
	tools []llm.ToolSchema
}

func (p *workerSchemaCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.tools = append([]llm.ToolSchema(nil), req.Tools...)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "已完成本意图探测。"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *workerSchemaCaptureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.tools = append([]llm.ToolSchema(nil), req.Tools...)
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("已完成本意图探测。")},
	}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func openExplorationSQLiteFixture(t *testing.T) *db.DB {
	t.Helper()
	conn, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	conn.SetMaxOpenConns(1)
	if _, err := conn.Exec(`
CREATE TABLE explorations (
    id INTEGER PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    round_no INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE tasks (
    id INTEGER PRIMARY KEY,
    exploration_id INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    paused BOOLEAN NOT NULL DEFAULT 0,
    strict_scope BOOLEAN NOT NULL DEFAULT 0,
    deleted_at TIMESTAMP
);
CREATE TABLE task_relations (
    task_id INTEGER NOT NULL,
    source_task_id INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (task_id, source_task_id)
);
CREATE TABLE task_constraints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exploration_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE exploration_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exploration_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    payload BLOB NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'open',
    owner TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL DEFAULT '',
    blocked_reason TEXT,
    delete_reason TEXT,
    content_version INTEGER NOT NULL DEFAULT 0,
    cold_since_round INTEGER,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
);
CREATE TABLE exploration_edges (
    exploration_id INTEGER NOT NULL,
    src_id INTEGER NOT NULL,
    dst_id INTEGER NOT NULL,
    rel TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (exploration_id, src_id, rel, dst_id)
);
CREATE TABLE exploration_anchors (
    node_id INTEGER NOT NULL,
    asset_id INTEGER NOT NULL,
    PRIMARY KEY (node_id, asset_id)
);
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER,
    node_id INTEGER,
    vulnclass TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    worker TEXT NOT NULL DEFAULT '',
    asset_ids BLOB NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'pending',
    report TEXT NOT NULL DEFAULT '',
    evidence_version INTEGER NOT NULL DEFAULT 0,
    report_evidence_version INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);`); err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: conn}
}

func TestWorkerLocalBriefShrinksOver75PercentAndWorkerDropsTodoWrite(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve, ToolAugment, FindingTrafficBindingEnabled
	t.Cleanup(func() {
		ToolResolve, ToolAugment, FindingTrafficBindingEnabled = oldResolve, oldAugment, oldPolicy
	})
	ToolResolve = nil
	ToolAugment = nil
	FindingTrafficBindingEnabled = nil

	pg := openExplorationSQLiteFixture(t)
	// Seed main exploration (id=1, task=10) and direct source exploration (id=2, task=20).
	if _, err := pg.Exec(`
INSERT INTO explorations(id, description, goal) VALUES
    (1, '内网跨资产综合渗透', '获取 payment.target.local 后台 RCE'),
    (2, '前期外围测绘任务', '收集全网子域与历史凭据');
INSERT INTO tasks(id, exploration_id, description, goal, status) VALUES
    (10, 1, '内网跨资产综合渗透', '获取 payment.target.local 后台 RCE', 'running'),
    (20, 2, '前期外围测绘任务', '收集全网子域与历史凭据', 'done');
INSERT INTO task_relations(task_id, source_task_id) VALUES (10, 20);`); err != nil {
		t.Fatal(err)
	}

	ts := pg.Exploration(1)
	srcTS := pg.Exploration(2)

	insertNode := func(expID int64, kind, state string, priority int, payload map[string]any, anchorAssetID int64) int64 {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		res, err := pg.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin) VALUES ($1, $2, $3, $4, $5, 'test')`,
			expID, kind, raw, priority, state)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		if anchorAssetID > 0 {
			if _, err := pg.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2)`, id, anchorAssetID); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}

	// Goal & Hint on main task
	insertNode(1, db.KindGoal, "open", 0, map[string]any{"text": "拿到 payment.target.local RCE"}, 0)
	insertNode(1, db.KindHint, "active", 0, map[string]any{"text": "优先利用 SSO 泄漏的凭据横向登录"}, 0)

	// 30 unrelated open_intents on other hosts (bloats full graphOverviewData)
	for i := 0; i < 30; i++ {
		insertNode(1, db.KindIntent, "open", 10, map[string]any{
			"summary":   fmt.Sprintf("测试无关子站点 unrelated-%02d.other.corp 的常规目录枚举与参数 fuzzing 方向详情填充-%s", i, strings.Repeat("X", 120)),
			"asset_ids": []int64{int64(500 + i)},
		}, int64(500+i))
	}
	// 18 unrelated facts on other hosts
	for i := 0; i < 18; i++ {
		insertNode(1, db.KindFact, "confirmed", 0, map[string]any{
			"summary":    fmt.Sprintf("unrelated-%02d.other.corp 静态站点仅返回 404 默认页-%s", i, strings.Repeat("Y", 120)),
			"confidence": "observed",
			"asset_ids":  []int64{int64(500 + i)},
		}, int64(500+i))
	}

	// 40KB+ of unrelated source-task facts/intents + 1 host-matching source-task fact
	for i := 0; i < 15; i++ {
		insertNode(2, db.KindFact, "confirmed", 0, map[string]any{
			"summary":    fmt.Sprintf("外围无关资产 legacy-%02d.unrelated.org 历史记录-%s", i, strings.Repeat("Z", 380)),
			"confidence": "observed",
		}, 0)
		insertNode(2, db.KindIntent, "done", 0, map[string]any{
			"summary": fmt.Sprintf("外围已完成探测意图 #%02d-%s", i, strings.Repeat("W", 360)),
		}, 0)
	}
	insertNode(2, db.KindFact, "confirmed", 0, map[string]any{
		"summary":    "历史任务发现 payment.target.local 开放 /actuator/env 备份端点",
		"confidence": "observed",
	}, 0)
	_ = srcTS

	// Cross-asset parent fact (#parentFactID) on sso.corp.local containing credentials in detail + evidence!
	parentFactID := insertNode(1, db.KindFact, "confirmed", 0, map[string]any{
		"summary":    "从 sso.corp.local 提取到跨服务管理员 JWT 密钥与后台凭据",
		"detail":     "admin_user=svc_payment_admin; jwt_hmac_secret=K9f#mP2$vL8@qR5!zX; token=eyJhbGciOiJIUzI1NiJ9.PAYMENT_ADMIN",
		"evidence":   "curl -s https://sso.corp.local/debug/vars -> JWT_SECRET=K9f#mP2$vL8@qR5!zX",
		"confidence": "observed",
		"asset_ids":  []int64{88},
	}, 88)

	// 2 same-host historical facts + 1 running sibling intent on target asset #77 (payment.target.local)
	insertNode(1, db.KindFact, "confirmed", 0, map[string]any{
		"summary":    "payment.target.local:8443 运行 Spring Boot 2.7 + JWT 鉴权过滤器",
		"confidence": "observed",
		"asset_ids":  []int64{77},
	}, 77)
	insertNode(1, db.KindFact, "confirmed", 0, map[string]any{
		"summary":    "payment.target.local /api/v1/pay 拒绝无 Bearer 头请求 (401)",
		"confidence": "observed",
		"asset_ids":  []int64{77},
	}, 77)
	siblingID := insertNode(1, db.KindIntent, "running", 5, map[string]any{
		"summary":   "并发检查 https://payment.target.local:8443/swagger-ui 静态文档泄露",
		"asset_ids": []int64{77},
	}, 77)

	// Claimed intent (#claimedID) targeting asset #77 (https://payment.target.local:8443), derived_from parentFactID!
	claimedID := insertNode(1, db.KindIntent, "running", 10, map[string]any{
		"summary":   "使用上游 SSO 密钥伪造管理员 JWT 访问 https://payment.target.local:8443/actuator 并验证 RCE",
		"asset_ids": []int64{77},
	}, 77)
	if err := ts.Link(parentFactID, db.RelDerivedFrom, claimedID); err != nil {
		t.Fatal(err)
	}
	claimedNode, err := ts.GetNode(claimedID)
	if err != nil || claimedNode == nil {
		t.Fatalf("GetNode(claimed): %v", err)
	}

	tsx := NewToolSet(ts, "work#1")
	tsx.SetTaskID(10)

	// Compare legacy full overview vs new WorkerLocalBrief!
	legacyData := tsx.graphOverviewData()
	delete(legacyData, "coverage")
	legacyBytes, err := json.Marshal(legacyData)
	if err != nil {
		t.Fatal(err)
	}

	localData := tsx.workerLocalBriefData(claimedNode)
	localRendered := renderWorkerLocalBrief(localData)
	localBytes, err := json.Marshal(localData)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Must include cross-asset parent fact's full detail & evidence inline!
	for _, must := range []string{
		"jwt_hmac_secret=K9f#mP2$vL8@qR5!zX",
		"curl -s https://sso.corp.local/debug/vars",
		"Spring Boot 2.7 + JWT 鉴权过滤器",
		"/api/v1/pay 拒绝无 Bearer 头请求",
		fmt.Sprintf("#%d [running", siblingID),
		"/actuator/env 备份端点",
	} {
		if !strings.Contains(localRendered, must) {
			t.Fatalf("WorkerLocalBrief missing expected relevant clue %q:\n%s", must, localRendered)
		}
	}

	// 2. Must NOT include unrelated open_intents or unrelated 40KB source-task facts!
	for _, excluded := range []string{
		"unrelated-05.other.corp",
		"legacy-05.unrelated.org",
		`"open_intents"`,
		`"cold_digests"`,
	} {
		if strings.Contains(localRendered, excluded) {
			t.Fatalf("WorkerLocalBrief still leaked pruned global noise %q:\n%s", excluded, localRendered)
		}
	}

	// 3. Size reduction vs legacy whole-graph overview must exceed 75%!
	reductionPct := 100.0 * (1.0 - float64(len(localBytes))/float64(len(legacyBytes)))
	if reductionPct <= 75.0 {
		t.Fatalf("WorkerLocalBrief reduction = %.1f%% (local=%d bytes vs legacy=%d bytes); want >75%% reduction",
			reductionPct, len(localBytes), len(legacyBytes))
	}

	// 4. Execute Worker and verify Schemas() sent to provider no longer contain TodoWrite!
	prov := &workerSchemaCaptureProvider{}
	wk := NewWorker(prov, "claude-worker-s15", t.TempDir(), nil, 128000, 2)
	_, _, err = wk.Execute(t.Context(), "work#1", 10, nil, ts, claimedNode, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Worker.Execute: %v", err)
	}
	if len(prov.tools) == 0 {
		t.Fatal("Worker did not send tool schemas to provider")
	}
	for _, sc := range prov.tools {
		if sc.Name == "TodoWrite" {
			t.Fatalf("Worker Schemas() still contains TodoWrite after Todos=nil")
		}
	}
}
