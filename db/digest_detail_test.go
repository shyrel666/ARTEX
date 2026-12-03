package db

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestNodeDetailWithSources(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	newExploration := func(name string) *ExplorationStore {
		t.Helper()
		id, err := d.CreateExploration(name, "read digest details")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := d.Exec(`DELETE FROM explorations WHERE id=$1`, id); err != nil {
				t.Error(err)
			}
		})
		return d.Exploration(id)
	}
	addFact := func(store *ExplorationStore, summary string) int64 {
		t.Helper()
		id, err := store.AddNode(KindFact, map[string]any{
			"summary": summary, "confidence": "high", "evidence": "full evidence",
		}, 0, "confirmed", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	store := newExploration("digest owner")
	covered := addFact(store, "covered by edge")
	recorded := addFact(store, "recorded in payload")
	anchor := addFact(store, "anchor")
	unrelated := addFact(store, "different edge")
	foreign := addFact(newExploration("unrelated exploration"), "foreign anchor")
	digestID, err := store.AddNode(KindDigest, map[string]any{
		"format_version": DigestFormatVersion,
		"body":           "digest body",
		"member_ids":     map[string]any{"facts": []int64{recorded}},
		"anchor_ids":     []int64{anchor, foreign},
	}, 0, StateDigestActive, "compactor", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(digestID, RelCovers, covered); err != nil {
		t.Fatal(err)
	}
	if err := store.Link(digestID, "derived_from", unrelated); err != nil {
		t.Fatal(err)
	}

	detail, err := store.NodeDetailWithSources(t.Context(), digestID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.Node == nil || detail.Node.ID != digestID || !slices.Equal(detail.Covers, []int64{covered}) {
		t.Fatalf("digest %d: node=%+v covers=%v, want covers [%d]", digestID, detail.Node, detail.Covers, covered)
	}
	wantSummaries := map[int64]string{covered: "covered by edge", recorded: "recorded in payload", anchor: "anchor"}
	if len(detail.Related) != len(wantSummaries) {
		t.Fatalf("related nodes=%v, want only %v", detail.Related, wantSummaries)
	}
	for id, summary := range wantSummaries {
		n := detail.Related[id]
		if n == nil || n.ID != id || n.Kind != KindFact || n.State != "confirmed" {
			t.Fatalf("related node %d: %+v", id, n)
		}
		var fields map[string]any
		if err := json.Unmarshal(n.Payload, &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 2 || fields["summary"] != summary || fields["confidence"] != "high" {
			t.Fatalf("related node %d payload=%v, want only its summary and confidence", id, fields)
		}
	}
	if outside, err := store.NodeDetailWithSources(t.Context(), foreign); err != nil || outside.Node != nil {
		t.Fatalf("unrelated exploration node was visible: node=%+v err=%v", outside.Node, err)
	}

	t.Run("source intent visibility applies to members and anchors", func(t *testing.T) {
		source, err := d.CreateTask("digest source", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer d.DeleteTask(source.ID)
		child, err := d.CreateTaskWithOptions("linked reader", "fixture", TaskCreateOptions{SourceTaskIDs: []int64{source.ID}})
		if err != nil {
			t.Fatal(err)
		}
		defer d.DeleteTask(child.ID)
		owner := d.Exploration(source.ExplorationID)
		reader := d.Exploration(child.ExplorationID)
		intentID := mustIntent(t, owner, "source intent")
		factID := addFact(owner, "member")
		for _, asAnchor := range []bool{false, true} {
			refs := map[string]any{
				"format_version": DigestFormatVersion,
				"body":           "historical body",
				"member_ids":     map[string]any{"intents": []int64{intentID}},
			}
			if asAnchor {
				refs["member_ids"] = map[string]any{"facts": []int64{factID}}
				refs["anchor_ids"] = []int64{intentID}
			}
			id, err := owner.AddNode(KindDigest, refs, 0, StateDigestSuperseded, "fixture", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.SetIntentState(intentID, "blocked"); err != nil {
				t.Fatal(err)
			}
			if detail, err := reader.NodeDetailWithSources(t.Context(), id); err != nil || detail.Node == nil {
				t.Fatalf("terminal source reference hidden: detail=%+v err=%v", detail, err)
			}
			if reopened, err := owner.ReopenIntent(intentID); err != nil || !reopened {
				t.Fatalf("reopen=%t err=%v", reopened, err)
			}
			if detail, err := reader.NodeDetailWithSources(t.Context(), id); err != nil || detail.Node != nil {
				t.Fatalf("digest with live source reference visible: detail=%+v err=%v", detail, err)
			}
			if detail, err := owner.NodeDetailWithSources(t.Context(), id); err != nil || detail.Node == nil {
				t.Fatalf("owner digest hidden: detail=%+v err=%v", detail, err)
			}
		}
	})

	t.Run("cancellation while waiting for a connection", func(t *testing.T) {
		d.SetMaxOpenConns(1)
		conn, err := d.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := store.NodeDetailWithSources(ctx, digestID)
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("blocked digest read returned %v, want deadline exceeded", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("blocked digest read did not return after context cancellation")
		}
	})
}
