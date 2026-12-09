package server

import (
	"encoding/hex"
	"encoding/json"
	"slices"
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
			if !slices.Contains(descHashes, curDescHash) {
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
