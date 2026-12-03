package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestInheritedDigestRequiresVisibleMembersAndAnchors(t *testing.T) {
	for _, anchor := range []bool{false, true} {
		for _, state := range []string{"open", "running", "paused", "done"} {
			nodes := map[int64]*db.Node{1: {ID: 1, Kind: db.KindFact, State: "confirmed"}, 2: {ID: 2, Kind: db.KindIntent, State: state}}
			b := block{Members: []int64{1, 2}}
			if anchor {
				b.Members = []int64{1}
				b.Anchors = []int64{2}
			}
			raw, err := json.Marshal(digestPayload("source body", b, nodes, 1, ""))
			if err != nil {
				t.Fatal(err)
			}
			snap := db.DigestSnapshot{Nodes: []*db.Node{nodes[1], nodes[2], {ID: 3, Kind: db.KindDigest, State: db.StateDigestActive, Payload: raw}}}
			for _, m := range b.Members {
				snap.Edges = append(snap.Edges, db.Edge{From: 3, Rel: db.RelCovers, To: m})
			}
			if len(compatibleDigests(snap, false).active) != 1 {
				t.Fatalf("unexpected change to local visibility for state=%s anchor=%t", state, anchor)
			}
			got := compatibleDigests(snap, true)
			if (len(got.active) == 1) != (state == "done") || state != "done" && len(got.covered) != 0 {
				t.Fatalf("inherited visibility for state=%s anchor=%t: digests=%d covered=%v", state, anchor, len(got.active), got.covered)
			}
		}
	}
}

func TestLinkedOverviewEdgesDoNotIdentifyPrivateNodes(t *testing.T) {
	snapshot := db.DigestSnapshot{
		Nodes: []*db.Node{
			{ID: 1, Kind: db.KindIntent, State: "open"}, {ID: 2, Kind: db.KindIntent, State: "done"},
			{ID: 3, Kind: db.KindFact, State: "confirmed"}, {ID: 4, Kind: db.KindDigest, State: db.StateDigestSuperseded},
		},
		Edges: []db.Edge{
			{From: 1, Rel: db.RelDerivedFrom, To: 2}, {From: 99, Rel: db.RelDerivedFrom, To: 2},
			{From: 2, Rel: db.RelYields, To: 4}, {From: 2, Rel: db.RelYields, To: 3},
		},
	}
	edges := compatibleDigests(snapshot, true).linkedEdges
	if len(edges) != 1 || edges[0] != snapshot.Edges[3] {
		t.Fatalf("inherited edges = %+v", edges)
	}
}
