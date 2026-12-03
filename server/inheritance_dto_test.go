package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestInheritedDTOProvenance(t *testing.T) {
	createdAt := time.Date(2026, time.August, 19, 12, 0, 0, 0, time.UTC)
	node := &db.Node{
		ID:           41,
		Kind:         db.KindFinding,
		Payload:      json.RawMessage(`{"vulnclass":"xss","severity":"high","summary":"source finding"}`),
		State:        "confirmed",
		CreatedAt:    createdAt,
		SourceTaskID: 7,
		Inherited:    true,
	}

	nodeDTO := taskNodeDTO(node)
	if !nodeDTO.Inherited || nodeDTO.SourceTaskID != "7" {
		t.Fatalf("node provenance lost: %+v", nodeDTO)
	}
	finding := findingDTOsForOwner("7", "source", []*db.Node{node}, nil, nil)
	if len(finding) != 1 || !finding[0].Inherited || finding[0].SourceTaskID != "7" || finding[0].TaskID != "7" {
		t.Fatalf("finding provenance lost: %+v", finding)
	}

	intentID := int64(44)
	activity := activityDTO(db.Activity{
		ID:           45,
		NodeID:       &intentID,
		CreatedAt:    createdAt,
		SourceTaskID: 7,
		Inherited:    true,
	})
	if !activity.Inherited || activity.SourceTaskID != "7" || activity.IntentID != "44" {
		t.Fatalf("activity provenance lost: %+v", activity)
	}
	assetRef := coverageAssetRefDTO(db.AssetRef{
		ID: 46, Kind: db.KindFact, State: "confirmed", Summary: "source fact", SourceTaskID: 7, Inherited: true,
	})
	if !assetRef.Inherited || assetRef.SourceTaskID != "7" {
		t.Fatalf("asset ref provenance lost: %+v", assetRef)
	}
}

func TestInheritedIntentResultOnlyAllowsHistory(t *testing.T) {
	for _, state := range []string{"done", "blocked", "exhausted", "stopped"} {
		if !inheritedIntentResult(state) {
			t.Errorf("terminal state %q should be inherited history", state)
		}
	}
	for _, state := range []string{"open", "running", ""} {
		if inheritedIntentResult(state) {
			t.Errorf("live state %q must not enter inherited history", state)
		}
	}
}

func TestInheritedGraphSnapshotFiltersLiveIntentsAndEdges(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFact, State: "confirmed"},
		{ID: 2, Kind: db.KindIntent, State: "running"},
		{ID: 3, Kind: db.KindIntent, State: "done"},
		{ID: 4, Kind: db.KindFinding, State: "confirmed"},
	}
	edges := []db.Edge{
		{From: 1, Rel: db.RelDerivedFrom, To: 2},
		{From: 1, Rel: db.RelDerivedFrom, To: 3},
		{From: 3, Rel: db.RelYields, To: 4},
	}

	gotNodes, gotEdges := inheritedGraphSnapshot(nodes, edges, 77)
	if len(gotNodes) != 3 {
		t.Fatalf("expected fact, terminal intent and finding; got %+v", gotNodes)
	}
	for _, node := range gotNodes {
		if node.ID == 2 {
			t.Fatal("running inherited intent leaked into graph snapshot")
		}
		if !node.Inherited || node.SourceTaskID != 77 {
			t.Fatalf("source provenance missing: %+v", node)
		}
	}
	if len(gotEdges) != 2 {
		t.Fatalf("edge referencing hidden live intent was not removed: %+v", gotEdges)
	}
	for _, edge := range gotEdges {
		if edge.From == 2 || edge.To == 2 {
			t.Fatalf("live intent id leaked through edge: %+v", edge)
		}
	}
}

func TestFindingProvenanceInTask(t *testing.T) {
	task := &Task{ID: "10", SourceTaskIDs: []int64{7, 8}}

	local := int64(10)
	if source, inherited, allowed := findingProvenanceInTask(task, &local); !allowed || inherited || source != "" {
		t.Fatalf("local finding: source=%q inherited=%v allowed=%v", source, inherited, allowed)
	}
	sourceID := int64(7)
	if source, inherited, allowed := findingProvenanceInTask(task, &sourceID); !allowed || !inherited || source != "7" {
		t.Fatalf("direct source finding: source=%q inherited=%v allowed=%v", source, inherited, allowed)
	}
	unrelated := int64(6)
	if _, _, allowed := findingProvenanceInTask(task, &unrelated); allowed {
		t.Fatal("unrelated finding must not be readable through task context")
	}
	if _, _, allowed := findingProvenanceInTask(task, nil); allowed {
		t.Fatal("detached finding must not be readable through task context")
	}
}

func TestInheritedGraphOmitsUnverifiableDigests(t *testing.T) {
	good := json.RawMessage(`{"format_version":1,"member_ids":{"facts":[1]},"body":"checked"}`)
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFact, State: "confirmed"},
		{ID: 2, Kind: db.KindDigest, State: db.StateDigestActive, Payload: good},
		{ID: 3, Kind: db.KindDigest, State: db.StateDigestSuperseded, Payload: json.RawMessage(`{"body":"unknown format"}`)},
		{ID: 4, Kind: db.KindDigest, State: db.StateDigestSuperseded, Payload: json.RawMessage(`{"format_version":1,"member_ids":{"facts":[1]},"anchor_ids":[999]}`)},
	}
	edges := []db.Edge{{From: 2, Rel: db.RelCovers, To: 1}, {From: 3, Rel: db.RelDerivedFrom, To: 4}}
	got, links := inheritedGraphSnapshot(nodes, edges, 77)
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 2 || len(links) != 1 || links[0] != edges[0] {
		t.Fatalf("unverified digest or edge visible: nodes=%v edges=%v", got, links)
	}
	got, links = inheritedGraphSnapshot(nodes, append(edges, make([]db.Edge, 4999)...), 77)
	if len(got) != 1 || got[0].ID != 1 || len(links) != 0 {
		t.Fatal("digest survived a truncated covers edge page")
	}
}

func TestExplorationGraphHidesDigestsAfterSourceIntentReopens(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	s := &Server{m: &Manager{pg: pg, tasks: map[string]*Task{}}}
	create := func(sources ...int64) *Task {
		t.Helper()
		task, err := s.m.CreateTaskWithOptions("graph visibility fixture", "fixture", db.TaskCreateOptions{SourceTaskIDs: sources})
		if err != nil {
			t.Fatal(err)
		}
		return task
	}
	owner := create()
	ownerID, err := owner.Store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(ownerID)
	child := create(ownerID)
	childID, err := child.Store.TaskID()
	if err != nil {
		t.Fatal(err)
	}
	defer pg.DeleteTask(childID)
	node := func(kind, state string, payload map[string]any) int64 {
		t.Helper()
		id, err := owner.Store.AddNode(kind, payload, 0, state, "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	intent := node(db.KindIntent, "blocked", map[string]any{"text": "fixture intent"})
	fact := node(db.KindFact, "confirmed", map[string]any{"summary": "fixture fact"})
	active := node(db.KindDigest, db.StateDigestActive, map[string]any{
		"format_version": db.DigestFormatVersion, "body": "member summary fixture",
		"member_ids": map[string]any{"intents": []int64{intent}},
	})
	if err := owner.Store.Link(active, db.RelCovers, intent); err != nil {
		t.Fatal(err)
	}
	// Superseded digests no longer have covers edges. Their stored anchors
	// can still identify a source intent and account for text in the body.
	old := node(db.KindDigest, db.StateDigestSuperseded, map[string]any{
		"format_version": db.DigestFormatVersion, "body": "anchor summary fixture",
		"member_ids": map[string]any{"facts": []int64{fact}}, "anchor_ids": []int64{intent},
	})
	if err := owner.Store.Link(old, db.RelDerivedFrom, fact); err != nil {
		t.Fatal(err)
	}
	check := func(reader *Task, visible bool) {
		t.Helper()
		w := httptest.NewRecorder()
		s.explorationGraph(w, httptest.NewRequest("GET", "/api/exploration/graph?task="+reader.ID, nil))
		var graph struct {
			Nodes []TaskNodeDTO
			Edges []EdgeDTO
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &graph) != nil {
			t.Fatalf("graph response %d: %s", w.Code, w.Body)
		}
		got := map[string]bool{}
		for _, n := range graph.Nodes {
			got[n.ID] = true
		}
		if !got[i64s(fact)] {
			t.Fatal("visible source fact omitted")
		}
		for _, id := range []int64{intent, active, old} {
			if got[i64s(id)] != visible {
				t.Fatalf("node %d visibility = %t, want %t", id, got[i64s(id)], visible)
			}
		}
		for _, e := range graph.Edges {
			if !got[e.Src] || !got[e.Dst] {
				t.Fatalf("edge exposed a private endpoint: %+v", e)
			}
		}
		for _, body := range []string{"member summary fixture", "anchor summary fixture"} {
			if strings.Contains(w.Body.String(), body) != visible {
				t.Fatalf("digest body visibility for %q, want %t", body, visible)
			}
		}
	}
	check(child, true)
	if ok, err := owner.Store.ReopenIntent(intent); err != nil || !ok {
		t.Fatalf("reopen fixture: ok=%t err=%v", ok, err)
	}
	check(child, false)
	check(owner, true)
}
