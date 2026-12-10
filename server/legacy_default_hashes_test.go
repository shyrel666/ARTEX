package server

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func assertHexSHA256List(t *testing.T, scope, key string, list []string) {
	t.Helper()
	if len(list) == 0 {
		t.Fatalf("%s[%q] has no frozen legacy hashes", scope, key)
	}
	for _, h := range list {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 32 {
			t.Fatalf("%s[%q] contains invalid sha256 %q", scope, key, h)
		}
	}
}

var stage3AModifiedTools = map[string]bool{
	"list_assets":    true,
	"graph_overview": true,
}

func TestLegacyDefaultHashesFrozenBeforeEdits(t *testing.T) {
	type toolSnap struct {
		desc   string
		schema map[string]any
	}
	catalog := map[string]toolSnap{}
	for _, sd := range agent.BuiltinToolSeeds() {
		catalog[sd.Key] = toolSnap{desc: sd.Desc, schema: sd.Schema}
	}
	for _, tr := range traffic.SeedToolMetas() {
		catalog[tr.Name()] = toolSnap{desc: tr.Description(), schema: tr.InputSchema()}
	}
	s := &Server{}
	for _, ot := range s.orchestrationTools() {
		catalog[ot.Name()] = toolSnap{desc: ot.Description(), schema: ot.InputSchema()}
	}
	for _, pt := range s.platformTools() {
		catalog[pt.Name()] = toolSnap{desc: pt.Description(), schema: pt.InputSchema()}
	}

	for key, snap := range catalog {
		descHashes := legacyDefaultToolHashes[key]
		schemaHashes := legacyDefaultToolSchemaHashes[key]
		assertHexSHA256List(t, "legacyDefaultToolHashes", key, descHashes)
		assertHexSHA256List(t, "legacyDefaultToolSchemaHashes", key, schemaHashes)

		curDescHash := db.CanonicalTextSHA256(snap.desc)
		rawSchema, err := json.Marshal(snap.schema)
		if err != nil {
			t.Fatalf("marshal schema %s: %v", key, err)
		}
		curSchemaHash, ok := db.CanonicalJSONSHA256(rawSchema)
		if !ok {
			t.Fatalf("canonicalize schema %s failed", key)
		}

		if !stage3AModifiedTools[key] {
			if !slices.Contains(descHashes, curDescHash) {
				t.Errorf("unmodified tool %q desc hash %s missing from legacyDefaultToolHashes", key, curDescHash)
			}
			if !slices.Contains(schemaHashes, curSchemaHash) {
				t.Errorf("unmodified tool %q schema hash %s missing from legacyDefaultToolSchemaHashes", key, curSchemaHash)
			}
		}
	}

	stage3AModifiedPrompts := map[string]bool{
		"planner": true,
	}

	prompts := agent.BuiltinPromptSeeds()
	for key, tmpl := range prompts {
		pHashes := legacyDefaultPromptHashes[key]
		assertHexSHA256List(t, "legacyDefaultPromptHashes", key, pHashes)
		curHash := db.CanonicalTextSHA256(tmpl)
		if !stage3AModifiedPrompts[key] && !slices.Contains(pHashes, curHash) {
			t.Errorf("unmodified builtin prompt %q hash %s missing from legacyDefaultPromptHashes", key, curHash)
		}
	}
	assertHexSHA256List(t, "legacyDefaultPromptHashes", "reporter", legacyDefaultPromptHashes["reporter"])
}

func TestLegacyDefaultHashesUpgradeListAssetsFromStage1(t *testing.T) {
	const curListAssetsScopeSentence = "任务内查询本任务可见资产（非严格范围下为本任务关联资产与本任务/直接源任务声明范围资产的并集；严格范围下仅限本任务有效范围资产，无有效范围时回退初始关联种子）。"

	var (
		listAssetsDesc, graphOverviewDesc           string
		listAssetsSchemaMap, graphOverviewSchemaMap map[string]any
		hasListAssets, hasGraphOverview             bool
	)
	for _, sd := range agent.BuiltinToolSeeds() {
		switch sd.Key {
		case "list_assets":
			listAssetsDesc, listAssetsSchemaMap, hasListAssets = sd.Desc, sd.Schema, true
		case "graph_overview":
			graphOverviewDesc, graphOverviewSchemaMap, hasGraphOverview = sd.Desc, sd.Schema, true
		}
	}
	if !hasListAssets || !hasGraphOverview {
		t.Fatal("list_assets or graph_overview missing from builtin catalog")
	}

	preS3ListAssets := strings.Replace(listAssetsDesc,
		curListAssetsScopeSentence,
		"只返回【本任务及直接关联任务】测试范围内的资产。", 1)
	if preS3ListAssets == listAssetsDesc || db.CanonicalTextSHA256(preS3ListAssets) != stage3AListAssetsPreS3DescHash {
		t.Fatalf("list_assets pre-Stage-3 fixture hash=%s want=%s", db.CanonicalTextSHA256(preS3ListAssets), stage3AListAssetsPreS3DescHash)
	}
	ef1b2d9bListAssets := strings.Replace(listAssetsDesc,
		curListAssetsScopeSentence,
		"任务内仅查询已关联本任务的资产，有声明范围时再按本任务范围限制。", 1)
	if ef1b2d9bListAssets == listAssetsDesc || db.CanonicalTextSHA256(ef1b2d9bListAssets) != stage3AListAssetsEf1b2d9bDescHash {
		t.Fatalf("list_assets ef1b2d9b fixture hash=%s want=%s", db.CanonicalTextSHA256(ef1b2d9bListAssets), stage3AListAssetsEf1b2d9bDescHash)
	}
	listAssetsSchema, err := json.Marshal(listAssetsSchemaMap)
	if err != nil {
		t.Fatal(err)
	}
	if hash, ok := db.CanonicalJSONSHA256(listAssetsSchema); !ok || hash != stage3AListAssetsPreviousSchemaHash {
		t.Fatal("list_assets schema differs from pre-Stage-3A default")
	}

	stage1GraphOverview := "(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。注：Planner 每轮唤醒已自动预取该快照，无需重复调用。"
	if db.CanonicalTextSHA256(stage1GraphOverview) != stage1GraphOverviewDescHash {
		t.Fatalf("graph_overview Stage 1 fixture hash=%s want=%s", db.CanonicalTextSHA256(stage1GraphOverview), stage1GraphOverviewDescHash)
	}
	graphOverviewSchema, err := json.Marshal(graphOverviewSchemaMap)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name              string
		beforeListAssets  string
		afterListAssets   string
		beforeGraphOv     string
		afterGraphOv      string
		assetScopeAlready bool
	}{
		{"from_stage1_defaults", preS3ListAssets, listAssetsDesc, stage1GraphOverview, graphOverviewDesc, false},
		{"from_ef1b2d9b_defaults", ef1b2d9bListAssets, listAssetsDesc, stage1GraphOverview, graphOverviewDesc, true},
		{"preserves_custom_prose", "custom list assets", "custom list assets", "custom graph overview", "custom graph overview", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg := openSQLiteCatalogDB(t)
			if err := pg.SetSetting("tool_schema_refresh_v8_stage1_cas", "true"); err != nil {
				t.Fatal(err)
			}
			if tc.assetScopeAlready {
				if err := pg.SetSetting("tool_list_assets_scope_stage3_cas", "true"); err != nil {
					t.Fatal(err)
				}
			}
			if err := pg.SeedTool("list_assets", tc.beforeListAssets, listAssetsSchema, json.RawMessage(`["worker"]`)); err != nil {
				t.Fatal(err)
			}
			if err := pg.SeedTool("graph_overview", tc.beforeGraphOv, graphOverviewSchema, json.RawMessage(`["planner"]`)); err != nil {
				t.Fatal(err)
			}
			srv := &Server{m: &Manager{pg: pg}}
			srv.refreshBuiltinToolSchemas()

			laTool, err := pg.GetTool("list_assets")
			if err != nil || laTool == nil {
				t.Fatalf("GetTool(list_assets): %v", err)
			}
			if laTool.Description != tc.afterListAssets || !slices.Equal(laTool.Agents, []string{"worker"}) {
				t.Fatalf("unexpected migrated list_assets: description=%q, agents=%v", laTool.Description, laTool.Agents)
			}
			goTool, err := pg.GetTool("graph_overview")
			if err != nil || goTool == nil {
				t.Fatalf("GetTool(graph_overview): %v", err)
			}
			if goTool.Description != tc.afterGraphOv || !slices.Equal(goTool.Agents, []string{"planner"}) {
				t.Fatalf("unexpected migrated graph_overview: description=%q, agents=%v", goTool.Description, goTool.Agents)
			}
			for _, flag := range []string{"tool_list_assets_scope_stage3_cas", "tool_schema_refresh_v9_stage3a_cas"} {
				if value, _, err := pg.GetSetting(flag); err != nil || value != "true" {
					t.Fatalf("migration flag %s = %q, err=%v", flag, value, err)
				}
			}
		})
	}
}

func TestLegacyDefaultHashesUpgradePlannerPromptFromStage1(t *testing.T) {
	curPlanner := agent.BuiltinPromptSeeds()["planner"]
	stage1Step1 := `1. **完整态势已附在本提示下方**（就是 graph_overview 的预取快照，无需再调它）：task（原始标题+目标/根节点）、goals+状态、open/running/recent_done 意图、facts（探索事实数，与漏洞是两类）、recent_facts、finding_list 及 coverage（含本任务与只读关联范围的粗略资产测试占比参考，非已测完依据；通常无需调 list_untested_assets，按任务推进即可）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；**资产图全局共享**（多任务同一份，资产计数是全局在范围内的、非本任务独有）——出现非本任务相关的资产时忽略。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：采信前先 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：list_facts（分页，最新在前，默认 20，可 q 过滤、before 翻页，带 total/has_more）、list_findings（全部漏洞）、node_detail(id)（完整证据/详情；列表/recent_facts 只给摘要）、list_assets（pull：q 搜索、type/company_id/task_id 过滤、分页，或 id/ids 直取）、asset_neighbors。资产全局共享，别默认拉全量。`

	curStep1 := `1. **完整态势已附在本提示下方**（就是 graph_overview 的预取快照，无需再调它）：task（原始标题+目标/根节点）、goals+状态、assets（本任务可见资产摘要：≤30 条直接单行内联「#id [type|coverage] 主标识」，>30 条给总数与类型分布）、open/running/recent_done 意图、facts（探索事实数，与漏洞是两类）、recent_facts、finding_list 及 coverage（含本任务与只读关联范围的粗略资产测试占比参考，非已测完依据；通常无需调 list_untested_assets，按任务推进即可）。
   - **范围**：探索节点（goals/意图/facts/findings）只含本任务；assets 摘要与 list_assets 已按本任务可见边界过滤（非严格模式为本任务关联资产与本任务/直接源任务声明范围资产的并集，严格模式仅限本任务有效范围）。
   - **血缘**：每个意图带 parents（上游：派生自哪些事实/意图）和 yields（下游：产生了哪些事实/发现），recent_facts 每条带 from_intent；据此理解"哪些事实来自哪个方向、能否综合出新方向"。
   - **否定/存疑观察**（recent_facts 里"端口关闭/不可注入"等）是 worker 的观察、不是定论：若上方【本次触发本轮的实际变动】已直推该事实的详情与证据，直接据此核验，无需重复调 node_detail / get_worker_output；仅被截断或未附的历史节点再调 node_detail(id) 看 evidence——evidence 扎实、confidence=observed 且手段已穷尽的才视为该方向暂时封住；evidence 缺失、只是"看起来像/只探一次"、或 confidence=inferred 的，按【尚未探明】处理，若在范围内且无其它意图覆盖，默认派一条复核意图去证实或推翻（**同一否定方向至多复核一次**；复核后仍为否定、且证据合理，就尊重该结论、不再派）。
   - **要更深细节才按需调**：assets 已内联 ≤30 条主标识与覆盖状态时，除非需查 params/technologies/auth 等扩展字段或 >30 条检索，否则无需再调 list_assets；更多历史细节按需调 list_facts、list_findings、node_detail(id)、get_worker_output。`

	stage1Planner := strings.Replace(curPlanner, curStep1, stage1Step1, 1)
	if stage1Planner == curPlanner || db.CanonicalTextSHA256(stage1Planner) != stage1PlannerPromptHash {
		t.Fatalf("Stage 1 planner prompt fixture hash=%s want=%s", db.CanonicalTextSHA256(stage1Planner), stage1PlannerPromptHash)
	}

	for _, tc := range []struct {
		name         string
		before       string
		after        string
		wantVersions int
	}{
		{"upgrade_stage1_default", stage1Planner, curPlanner, 2},
		{"preserve_user_custom", "USER CUSTOM PLANNER PROMPT", "USER CUSTOM PLANNER PROMPT", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pg := openSQLiteCatalogDB(t)
			if _, err := pg.Exec(`INSERT INTO agents(id, key, name, role, builtin, enabled) VALUES (1, 'planner', 'Planner', 'planner', 1, 1)`); err != nil {
				t.Fatal(err)
			}
			// Simulate an existing DB that already ran Stage 1's v3 prompt flag.
			if err := pg.SetSetting("planner_prompt_compact_realistic_v3", "true"); err != nil {
				t.Fatal(err)
			}
			if _, err := pg.SavePrompt(1, tc.before, "initial", "system"); err != nil {
				t.Fatal(err)
			}
			srv := &Server{m: &Manager{pg: pg}}
			srv.reseedPlannerPrompt()

			gotActive, err := pg.CurrentPrompt(1)
			if err != nil {
				t.Fatal(err)
			}
			if gotActive != tc.after {
				t.Fatalf("active planner prompt mismatch: got len=%d want len=%d", len(gotActive), len(tc.after))
			}
			versions, err := pg.ListPromptVersions(1)
			if err != nil || len(versions) != tc.wantVersions {
				t.Fatalf("prompt versions = %d (err=%v), want %d", len(versions), err, tc.wantVersions)
			}
			if val, _, err := pg.GetSetting("planner_prompt_stage3a_push_assets_v4"); err != nil || val != "true" {
				t.Fatalf("planner_prompt_stage3a_push_assets_v4 = %q, err=%v", val, err)
			}
		})
	}
}
