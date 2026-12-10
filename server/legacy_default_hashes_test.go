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

// stage1AModifiedTools lists the exact built-in tools whose description or schema
// is updated in Stage 1A (S1-1 / S1-2). Every UNMODIFIED tool MUST still match its
// frozen pre-Stage-1A hash; every MODIFIED tool MUST have its pre-Stage-1A hash
// preserved in legacyDefaultToolHashes / legacyDefaultToolSchemaHashes.
var stage1AModifiedTools = map[string]bool{
	"traffic_get":          true,
	"graph_overview":       true,
	"record_fact":          true,
	"insert_assets":        true,
	"get_finding_traffic":  true,
	"bind_finding_traffic": true,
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

		if !stage1AModifiedTools[key] {
			if key != "list_assets" && !slices.Contains(descHashes, curDescHash) {
				t.Errorf("unmodified tool %q desc hash %s missing from legacyDefaultToolHashes", key, curDescHash)
			}
			if !slices.Contains(schemaHashes, curSchemaHash) {
				t.Errorf("unmodified tool %q schema hash %s missing from legacyDefaultToolSchemaHashes", key, curSchemaHash)
			}
		}
	}

	stage1ModifiedPrompts := map[string]bool{
		"planner": true,
	}

	prompts := agent.BuiltinPromptSeeds()
	for key, tmpl := range prompts {
		pHashes := legacyDefaultPromptHashes[key]
		assertHexSHA256List(t, "legacyDefaultPromptHashes", key, pHashes)
		curHash := db.CanonicalTextSHA256(tmpl)
		if !stage1ModifiedPrompts[key] && !slices.Contains(pHashes, curHash) {
			t.Errorf("unmodified builtin prompt %q hash %s missing from legacyDefaultPromptHashes", key, curHash)
		}
	}
	assertHexSHA256List(t, "legacyDefaultPromptHashes", "reporter", legacyDefaultPromptHashes["reporter"])
}

func TestLegacyDefaultHashesUpgradeListAssetsFromStage1(t *testing.T) {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "list_assets" {
			continue
		}
		old := strings.Replace(seed.Desc,
			"任务内仅查询已关联本任务的资产，有声明范围时再按本任务范围限制。",
			"只返回【本任务及直接关联任务】测试范围内的资产。", 1)
		if old == seed.Desc || db.CanonicalTextSHA256(old) != stage3AListAssetsPreviousDescHash {
			t.Fatal("list_assets fixture differs from pre-Stage-3A default")
		}
		schema, err := json.Marshal(seed.Schema)
		if err != nil {
			t.Fatal(err)
		}
		if hash, ok := db.CanonicalJSONSHA256(schema); !ok || hash != stage3AListAssetsPreviousSchemaHash {
			t.Fatal("list_assets schema differs from pre-Stage-3A default")
		}

		for _, tc := range []struct{ name, before, after string }{
			{"default", old, seed.Desc},
			{"custom", "custom list assets", "custom list assets"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pg := openSQLiteCatalogDB(t)
				if err := pg.SetSetting("tool_schema_refresh_v8_stage1_cas", "true"); err != nil {
					t.Fatal(err)
				}
				if err := pg.SeedTool(seed.Key, tc.before, schema, json.RawMessage(`["worker"]`)); err != nil {
					t.Fatal(err)
				}
				srv := &Server{m: &Manager{pg: pg}}
				srv.refreshBuiltinToolSchemas()
				tool, err := pg.GetTool(seed.Key)
				if err != nil || tool == nil {
					t.Fatalf("GetTool(list_assets): %v", err)
				}
				if tool.Description != tc.after || !slices.Equal(tool.Agents, []string{"worker"}) {
					t.Fatalf("unexpected migrated list_assets: description=%q, agents=%v", tool.Description, tool.Agents)
				}
				if value, _, err := pg.GetSetting("tool_list_assets_scope_stage3_cas"); err != nil || value != "true" {
					t.Fatalf("Stage 3 migration flag = %q, err=%v", value, err)
				}
			})
		}
		return
	}
	t.Fatal("list_assets missing from builtin catalog")
}
