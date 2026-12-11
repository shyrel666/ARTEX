package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
)

type digestTestProvider func(context.Context) error

func (p digestTestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return nil
}

func (p digestTestProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("fixture digest")}}
	return msg, "end_turn", llm.Usage{}, p(ctx)
}

func digestFixture(t *testing.T) (*db.DB, *db.ExplorationStore, int64, int64) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("digest fixture", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, task.ExplorationID)
	})
	store := d.Exploration(task.ExplorationID)
	a := addDigestTestNode(t, store, db.KindFact, "confirmed")
	b := addDigestTestNode(t, store, db.KindFact, "confirmed")
	if err := store.Link(a, db.RelDerivedFrom, b); err != nil {
		t.Fatal(err)
	}
	return d, store, a, b
}

func addDigestTestNode(t *testing.T, store *db.ExplorationStore, kind, state string) int64 {
	t.Helper()
	id, err := store.AddNode(kind, map[string]any{"summary": "fixture node"}, 0, state, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMinorCompactionKeepsPaidDigestAfterCancellation(t *testing.T) {
	_, store, a, b := digestFixture(t)
	x := addDigestTestNode(t, store, db.KindFact, "confirmed")
	y := addDigestTestNode(t, store, db.KindFact, "confirmed")
	if err := store.Link(x, db.RelDerivedFrom, y); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	c := NewCompactor(digestTestProvider(func(ctx context.Context) error {
		calls++
		if calls == 2 {
			cancel()
			return ctx.Err()
		}
		return nil
	}), "fixture")
	c.params.R = 0
	if _, err := c.maintain(ctx, store); err != nil {
		t.Fatal(err)
	}
	c.compact(ctx, store, false)
	covered, err := store.CoveredMembers()
	if err != nil || calls != 2 || len(covered) != 2 || covered[a] == 0 || covered[b] != covered[a] {
		t.Fatalf("after cancellation: calls=%d covered=%v err=%v", calls, covered, err)
	}
	if active := c.compact(t.Context(), store, false); active != 2 || calls != 3 {
		t.Fatalf("after retry: active=%d calls=%d; want two digests and only one additional call", active, calls)
	}
}

func TestColdDigestReconciliation(t *testing.T) {
	for _, mode := range []string{"model failure", "member removed", "member changed", "paused", "db failure", "success"} {
		t.Run(mode, func(t *testing.T) {
			d, store, a, b := digestFixture(t)
			old := addDigestTestNode(t, store, db.KindDigest, db.StateDigestActive)
			if err := store.Link(old, db.RelCovers, a); err != nil {
				t.Fatal(err)
			}
			p := digestTestProvider(func(ctx context.Context) error {
				var err error
				switch mode {
				case "model failure":
					return errors.New("fixture provider failure")
				case "member removed":
					_, err = d.ExecContext(ctx, `DELETE FROM exploration_nodes WHERE id=$1`, b)
				case "member changed":
					_, err = d.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$1::jsonb, content_version=content_version+1 WHERE id=$2`,
						`{"summary":"updated fixture node"}`, b)
				case "paused":
					_, err = d.ExecContext(ctx, `UPDATE tasks SET paused=true WHERE exploration_id=$1`, store.ID())
				}
				if err != nil {
					t.Fatalf("could not mutate the compaction fixture: %v", err)
				}
				return nil
			})
			c := NewCompactor(p, "fixture")
			c.params.R = 0
			if _, err := c.maintain(t.Context(), store); err != nil {
				t.Fatal(err)
			}
			if mode == "db failure" {
				write := db.DigestWrite{Payload: map[string]any{"body": "fixture"}, Members: []int64{-1}}
				if err := store.CommitDigests(t.Context(), []int64{old}, []db.DigestWrite{write}, func(db.DigestSnapshot) bool { return true }); err == nil {
					t.Fatal("expected missing member to abort the transaction")
				}
			} else {
				c.compact(t.Context(), store, true)
			}
			active, err := store.ActiveDigests()
			if err != nil || len(active) != 1 {
				t.Fatalf("active digests = %+v, %v", active, err)
			}
			want := []int64{a}
			if mode == "success" {
				want = []int64{a, b}
				if active[0].ID == old {
					t.Fatal("original digest survived a valid replacement")
				}
			} else if active[0].ID != old {
				t.Fatal("failed reconciliation retired the original digest")
			}
			members, err := store.DigestMembers(active[0].ID)
			if err != nil || !slices.Equal(members, want) {
				t.Fatalf("covered members = %v, %v; want %v", members, err, want)
			}
		})
	}
}

func TestColdCompactionCancellationDrainsOperation(t *testing.T) {
	_, store, _, _ := digestFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started, released := make(chan struct{}), make(chan struct{})
	c := NewCompactor(digestTestProvider(func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}), "fixture")
	c.n, c.params.R = 2, 0
	c.SetTaskOperation(func() func() { return func() { close(released) } })
	c.OnPlannerRound(ctx, store)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("compaction did not start")
	}
	select {
	case <-released:
		t.Fatal("operation released before provider stopped")
	default:
	}
	cancel()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("compaction did not drain after cancellation")
	}
	active, err := store.ActiveDigests()
	if err != nil || len(active) != 0 {
		t.Fatalf("cancelled compaction wrote an active digest: %+v, %v", active, err)
	}
}

func TestColdCompactionSkipsIneligibleTask(t *testing.T) {
	for _, tc := range []struct {
		name, status   string
		paused, queued bool
	}{
		{name: "done", status: "done"},
		{name: "failed", status: "failed"},
		{name: "timeout", status: "timeout"},
		{name: "paused", status: "created", paused: true},
		{name: "legacy paused", status: "paused"},
		{name: "queued", status: "running", queued: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, store, _, _ := digestFixture(t)
			c := NewCompactor(digestTestProvider(func(context.Context) error {
				t.Error("ineligible task sent a compaction model request")
				return nil
			}), "fixture")
			c.n, c.params.R = 2, 0
			// Age an eligible block before changing task state so the background
			// path would have work to submit if it missed the check.
			if _, err := c.maintain(t.Context(), store); err != nil {
				t.Fatal(err)
			}
			unstamped := addDigestTestNode(t, store, db.KindFact, "confirmed")
			if _, err := d.Exec(`UPDATE tasks SET status=$1, paused=$2, queued=$3 WHERE exploration_id=$4`, tc.status, tc.paused, tc.queued, store.ID()); err != nil {
				t.Fatal(err)
			}
			if err := store.CheckDigestEligibility(t.Context()); !errors.Is(err, db.ErrDigestTaskIneligible) || !errors.Is(err, db.ErrDigestStale) {
				t.Fatalf("unexpected ineligible task error: %v", err)
			}
			before, err := store.DigestSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			c.SetTaskOperation(func() func() {
				t.Error("ineligible task registered background compaction")
				return nil
			})
			c.OnPlannerRound(t.Context(), store)
			c.compact(t.Context(), store, true)
			after, err := store.DigestSnapshot(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if after.Round != before.Round || after.Stamps[unstamped] != nil || len(after.Stamps) != len(before.Stamps) {
				t.Fatalf("ineligible task changed its round or stamps: round %d -> %d, stamps %d -> %d", before.Round, after.Round, len(before.Stamps), len(after.Stamps))
			}
		})
	}
}

func TestColdCompactionAcceptsActiveStatuses(t *testing.T) {
	for _, status := range []string{"created", "running"} {
		t.Run(status, func(t *testing.T) {
			d, store, _, _ := digestFixture(t)
			if _, err := d.Exec(`UPDATE tasks SET status=$1, paused=false, queued=false WHERE exploration_id=$2`, status, store.ID()); err != nil {
				t.Fatal(err)
			}
			if err := store.CheckDigestEligibility(t.Context()); err != nil {
				t.Fatalf("active status %q rejected: %v", status, err)
			}
		})
	}
}

func TestColdCompactionIneligibleDiagnosticOncePerExploration(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	c := NewCompactor(nil, "fixture")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	c.reportDBError(canceled, 101, "eligibility", db.ErrDigestTaskIneligible)
	c.reportDBError(t.Context(), 101, "commit", db.ErrDigestStale)
	c.reportDBError(t.Context(), 101, "maintain", db.ErrDigestTaskIneligible)
	c.reportDBError(t.Context(), 101, "eligibility", db.ErrDigestTaskIneligible)
	c.reportDBError(t.Context(), 102, "commit", db.ErrDigestTaskIneligible)

	log.SetOutput(previous)
	got := logs.String()
	if strings.Count(got, "exp=101 ") != 1 || !strings.Contains(got, "maintain exp=101 skipped: persisted task is ineligible for compaction") {
		t.Fatalf("exploration 101 should log only the first active task refusal: %q", got)
	}
	if strings.Count(got, "exp=102 ") != 1 || !strings.Contains(got, "commit exp=102 skipped: persisted task is ineligible for compaction") {
		t.Fatalf("exploration 102 should receive its own diagnostic: %q", got)
	}
}

func TestColdCompactionReconcilesIncompatibleDigestBelowMajorThreshold(t *testing.T) {
	t.Run("origin fact covered regenerates clean digest", func(t *testing.T) {
		_, store, a, b := digestFixture(t)
		origin := addDigestTestNode(t, store, db.KindFact, db.StateOrigin)
		legacy := addDigestTestNode(t, store, db.KindDigest, db.StateDigestActive)
		for _, member := range []int64{origin, a, b} {
			if err := store.Link(legacy, db.RelCovers, member); err != nil {
				t.Fatal(err)
			}
		}

		done := make(chan struct{})
		c := NewCompactor(digestTestProvider(func(context.Context) error { return nil }), "fixture")
		c.params.R = 0
		// Default thresholds c.m=8, c.n=20: active=1 and uncompressed=0 are far below both.
		c.SetTaskOperation(func() func() { return func() { close(done) } })
		c.OnPlannerRound(t.Context(), store)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("incompatible digest below major threshold did not reconcile")
		}

		active, err := store.ActiveDigests()
		if err != nil || len(active) != 1 || active[0].ID == legacy {
			t.Fatalf("expected regenerated active digest, got %+v err=%v", active, err)
		}
		members, err := store.DigestMembers(active[0].ID)
		if err != nil || !slices.Equal(members, []int64{a, b}) {
			t.Fatalf("regenerated members=%v err=%v, want [%d %d]", members, err, a, b)
		}
	})

	t.Run("deleted intent covered retires stale digest without LLM call", func(t *testing.T) {
		d, store, a, b := digestFixture(t)
		if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, b); err != nil {
			t.Fatal(err)
		}
		deleted := addDigestTestNode(t, store, db.KindIntent, db.StateIntentDeleted)
		legacy := addDigestTestNode(t, store, db.KindDigest, db.StateDigestActive)
		for _, member := range []int64{deleted, a} {
			if err := store.Link(legacy, db.RelCovers, member); err != nil {
				t.Fatal(err)
			}
		}

		done := make(chan struct{})
		c := NewCompactor(digestTestProvider(func(context.Context) error {
			t.Error("retiring stale digest with no remaining >=2 block should not call LLM")
			return nil
		}), "fixture")
		c.params.R = 0
		c.SetTaskOperation(func() func() { return func() { close(done) } })
		c.OnPlannerRound(t.Context(), store)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("stale digest covering deleted intent did not retire")
		}

		active, err := store.ActiveDigests()
		if err != nil || len(active) != 0 {
			t.Fatalf("expected stale digest to be retired, got %+v err=%v", active, err)
		}
	})

	t.Run("compatible digest below threshold does not re-compact", func(t *testing.T) {
		_, store, a, b := digestFixture(t)
		payload := digestPayload("verified body", block{Members: []int64{a, b}}, nil, 1, "")
		valid, err := store.AddNode(db.KindDigest, payload, 0, db.StateDigestActive, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, member := range []int64{a, b} {
			if err := store.Link(valid, db.RelCovers, member); err != nil {
				t.Fatal(err)
			}
		}
		c := NewCompactor(digestTestProvider(func(context.Context) error {
			t.Error("compatible digest below threshold triggered compaction")
			return nil
		}), "fixture")
		c.params.R = 0
		c.SetTaskOperation(func() func() {
			t.Error("compatible digest below threshold launched background operation")
			return nil
		})
		c.OnPlannerRound(t.Context(), store)
	})

	t.Run("matching signature cannot verify legacy body", func(t *testing.T) {
		_, store, a, b := digestFixture(t)
		origin := addDigestTestNode(t, store, db.KindFact, db.StateOrigin)
		snapshot, err := store.DigestSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		members := []int64{a, b}
		group := block{Members: members}
		// The old writer retained the original body and signed the final, shorter block.
		payload := digestPayload(fmt.Sprintf("includes origin fact #%d", origin), group, nil, 1, blockSignature(group, snapshot.Versions))
		delete(payload, "format_version")
		old, err := store.AddNode(db.KindDigest, payload, 0, db.StateDigestActive, "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range members {
			if err := store.Link(old, db.RelCovers, id); err != nil {
				t.Fatal(err)
			}
		}
		c := NewCompactor(digestTestProvider(func(context.Context) error { return nil }), "fixture")
		c.params.R = 0
		state, err := c.maintain(t.Context(), store)
		if err != nil || !state.incompatible {
			t.Fatalf("legacy digest was not flagged for reconciliation: %+v, %v", state, err)
		}
		c.compact(t.Context(), store, true)
		active, err := store.ActiveDigests()
		if err != nil || len(active) != 1 || active[0].ID == old {
			t.Fatalf("expected replacement for legacy digest #%d: %+v, %v", old, active, err)
		}
		nodes := newCompactionView(snapshot).nodes
		if !digestCompatible(active[0], members, nodes) || !strings.Contains(string(active[0].Payload), "fixture digest") {
			t.Fatalf("replacement lacks verified fresh body: %s", active[0].Payload)
		}
	})
}

func TestColdDigestReadFiltersIncompatibleDigestsAndCoverage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })

	srcTask, err := d.CreateTask("completed source task", "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, srcTask.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, srcTask.ExplorationID)
	})
	srcStore := d.Exploration(srcTask.ExplorationID)

	originFact := addDigestTestNode(t, srcStore, db.KindFact, db.StateOrigin)
	originSibling := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")
	deletedIntent := addDigestTestNode(t, srcStore, db.KindIntent, db.StateIntentDeleted)
	deletedSiblingFact := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")
	deletedSiblingDone := addDigestTestNode(t, srcStore, db.KindIntent, "done")
	anchorSibling1 := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")
	anchorSibling2 := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")
	clean1 := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")
	clean2 := addDigestTestNode(t, srcStore, db.KindFact, "confirmed")

	snapshot, err := srcStore.DigestSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sourceNodes := newCompactionView(snapshot).nodes
	addDigest := func(version int, body string, anchors []int64, members ...int64) int64 {
		payload := digestPayload(body, block{Members: members, Anchors: anchors}, sourceNodes, 1, "")
		if version == 0 {
			delete(payload, "format_version")
		} else {
			payload["format_version"] = version
		}
		id, err := srcStore.AddNode(db.KindDigest, payload, 0, db.StateDigestActive, "compactor", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			if err := srcStore.Link(id, db.RelCovers, m); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}

	legacyOrigin := addDigest(db.DigestFormatVersion, "stale origin digest", nil, originFact, originSibling)
	legacyDeleted := addDigest(db.DigestFormatVersion, "stale deleted intent digest", nil, deletedIntent, deletedSiblingFact, deletedSiblingDone)
	legacyAnchor := addDigest(db.DigestFormatVersion, "stale deleted anchor digest", []int64{deletedIntent}, anchorSibling1, anchorSibling2)
	legacyBody := addDigest(0, "origin fact pruned from members", nil, originSibling, deletedSiblingFact)
	cleanDigest := addDigest(db.DigestFormatVersion, "clean compatible digest", nil, clean1, clean2)

	// Mark the source task completed so no planner round will ever run on it again.
	if _, err := d.Exec(`UPDATE tasks SET status='done', paused=false WHERE id=$1`, srcTask.ID); err != nil {
		t.Fatal(err)
	}

	// Direct read helpers filter out incompatible digests and their coverage.
	hidden := hiddenMembersFor(srcStore)
	for _, visibleID := range []int64{originFact, originSibling, deletedSiblingFact, deletedSiblingDone, anchorSibling1, anchorSibling2} {
		if hidden(visibleID) {
			t.Fatalf("node #%d covered only by incompatible digest must not be hidden", visibleID)
		}
	}
	for _, foldedID := range []int64{clean1, clean2} {
		if !hidden(foldedID) {
			t.Fatalf("node #%d covered by compatible digest should be hidden", foldedID)
		}
	}
	cds, more := coldDigestsRecent(srcStore, 10)
	if len(more) != 0 || len(cds) != 1 || cds[0]["id"] != cleanDigest {
		t.Fatalf("coldDigestsRecent=%+v more=%v, want only compatible digest #%d", cds, more, cleanDigest)
	}

	// Current task overview on the completed/paused task itself filters them out.
	srcTools := NewToolSet(srcStore, "planner")
	srcTools.SetTaskID(srcTask.ID)
	srcOverview := srcTools.graphOverviewData()
	srcDigests, _ := srcOverview["cold_digests"].([]map[string]any)
	if len(srcDigests) != 1 || srcDigests[0]["id"] != cleanDigest {
		t.Fatalf("source overview cold_digests=%+v, want only #%d", srcDigests, cleanDigest)
	}

	// Child task inheriting the completed source task also filters incompatible
	// digests and still exposes valid facts/intents in related_tasks.
	childTask, err := d.CreateTaskWithOptions("child task", "child goal", db.TaskCreateOptions{
		SourceTaskIDs: []int64{srcTask.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, childTask.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, childTask.ExplorationID)
	})
	childTools := NewToolSet(d.Exploration(childTask.ExplorationID), "planner")
	childTools.SetTaskID(childTask.ID)
	childOverview := childTools.graphOverviewData()
	related, _ := childOverview["related_tasks"].([]map[string]any)
	if len(related) != 1 {
		t.Fatalf("related_tasks len=%d, want 1", len(related))
	}
	relDigests, _ := related[0]["cold_digests"].([]map[string]any)
	if len(relDigests) != 1 || relDigests[0]["id"] != cleanDigest {
		t.Fatalf("related_tasks cold_digests=%+v, want only #%d", relDigests, cleanDigest)
	}
	relFacts, _ := related[0]["recent_facts"].([]map[string]any)
	seenFact := map[int64]bool{}
	for _, f := range relFacts {
		if id, ok := f["id"].(int64); ok {
			seenFact[id] = true
		}
	}
	for _, wantID := range []int64{originSibling, deletedSiblingFact, anchorSibling1, anchorSibling2} {
		if !seenFact[wantID] {
			t.Fatalf("related_tasks recent_facts missing #%d (got %+v)", wantID, relFacts)
		}
	}
	for _, foldedID := range []int64{clean1, clean2} {
		if seenFact[foldedID] {
			t.Fatalf("related_tasks recent_facts leaked folded node #%d", foldedID)
		}
	}
	relIntents, _ := related[0]["recent_intent_results"].([]map[string]any)
	seenIntent := map[int64]bool{}
	for _, it := range relIntents {
		if id, ok := it["id"].(int64); ok {
			seenIntent[id] = true
		}
	}
	if !seenIntent[deletedSiblingDone] {
		t.Fatalf("related_tasks recent_intent_results missing #%d (got %+v)", deletedSiblingDone, relIntents)
	}

	// expand_digest and node_detail refuse incompatible active digests and still read compatible ones.
	expand := childTools.expandDigest()
	detail := childTools.nodeDetail()
	srcDetail := srcTools.nodeDetail()
	t.Run("caller cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		request := []byte(fmt.Sprintf(`{"id":%d}`, cleanDigest))
		if _, err := expand.Call(ctx, request, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("expand_digest returned %v, want context.Canceled", err)
		}
		if _, err := detail.Call(ctx, request, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("node_detail returned %v, want context.Canceled", err)
		}
	})
	for _, badID := range []int64{legacyOrigin, legacyDeleted, legacyAnchor, legacyBody} {
		res := callReadJSON(t, expand, fmt.Sprintf(`{"id":%d}`, badID)).(map[string]any)
		if _, hasErr := res["error"]; !hasErr {
			t.Fatalf("expand_digest(%d) succeeded for incompatible active digest: %+v", badID, res)
		}
		if r, err := detail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, badID)), nil); err != nil || !r.IsError {
			t.Fatalf("child node_detail(%d) succeeded for incompatible active digest: res=%+v err=%v", badID, r, err)
		}
		if r, err := srcDetail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, badID)), nil); err != nil || !r.IsError {
			t.Fatalf("source node_detail(%d) succeeded for incompatible active digest: res=%+v err=%v", badID, r, err)
		}
	}
	okRes := callReadJSON(t, expand, fmt.Sprintf(`{"id":%d}`, cleanDigest)).(map[string]any)
	if _, hasErr := okRes["error"]; hasErr {
		t.Fatalf("expand_digest(%d) failed for compatible digest: %+v", cleanDigest, okRes)
	}
	if r, err := detail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, cleanDigest)), nil); err != nil || r.IsError || !strings.Contains(r.Flatten(), "clean compatible digest") {
		t.Fatalf("child node_detail(%d) failed for compatible active digest: res=%+v err=%v", cleanDigest, r, err)
	}

	// Retired (superseded) incompatible digests must stay blocked in both expand_digest and
	// node_detail, while retired compatible digests (with verifiable payload member_ids)
	// remain historically readable.
	addRetiredDigest := func(version int, body string, facts, intents, anchors []int64) int64 {
		payload := map[string]any{"body": body}
		if version != 0 {
			payload["format_version"] = version
		}
		if len(facts) > 0 || len(intents) > 0 {
			payload["member_ids"] = map[string]any{"facts": facts, "intents": intents}
		}
		if len(anchors) > 0 {
			payload["anchor_ids"] = anchors
		}
		id, err := srcStore.AddNode(db.KindDigest, payload, 0, db.StateDigestSuperseded, "compactor", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	retiredOrigin := addRetiredDigest(db.DigestFormatVersion, "retired stale origin body", []int64{originFact, originSibling}, nil, nil)
	retiredDeleted := addRetiredDigest(db.DigestFormatVersion, "retired stale deleted body", []int64{deletedSiblingFact}, []int64{deletedIntent}, nil)
	retiredAnchor := addRetiredDigest(db.DigestFormatVersion, "retired stale anchor body", []int64{anchorSibling1, anchorSibling2}, nil, []int64{deletedIntent})
	retiredNoMembers := addRetiredDigest(db.DigestFormatVersion, "retired unverifiable body", nil, nil, nil)
	retiredLegacy := addRetiredDigest(0, "origin fact pruned from members", []int64{clean1, clean2}, nil, nil)
	retiredCompatible := addRetiredDigest(db.DigestFormatVersion, "retired compatible historical body", []int64{clean1, clean2}, nil, nil)

	for _, badID := range []int64{retiredOrigin, retiredDeleted, retiredAnchor, retiredNoMembers, retiredLegacy} {
		res := callReadJSON(t, expand, fmt.Sprintf(`{"id":%d}`, badID)).(map[string]any)
		if _, hasErr := res["error"]; !hasErr {
			t.Fatalf("expand_digest(%d) leaked retired incompatible digest: %+v", badID, res)
		}
		if r, err := detail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, badID)), nil); err != nil || !r.IsError {
			t.Fatalf("child node_detail(%d) leaked retired incompatible digest: res=%+v err=%v", badID, r, err)
		}
		if r, err := srcDetail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, badID)), nil); err != nil || !r.IsError {
			t.Fatalf("source node_detail(%d) leaked retired incompatible digest: res=%+v err=%v", badID, r, err)
		}
	}
	histExpand := callReadJSON(t, expand, fmt.Sprintf(`{"id":%d}`, retiredCompatible)).(map[string]any)
	if _, hasErr := histExpand["error"]; hasErr || histExpand["body"] != "retired compatible historical body" || histExpand["state"] != db.StateDigestSuperseded {
		t.Fatalf("expand_digest(%d) failed for compatible retired digest: %+v", retiredCompatible, histExpand)
	}
	if members, _ := histExpand["members"].([]any); len(members) != 2 {
		t.Fatalf("expand_digest(%d) historical members=%v, want 2", retiredCompatible, histExpand["members"])
	}
	if r, err := detail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, retiredCompatible)), nil); err != nil || r.IsError || !strings.Contains(r.Flatten(), "retired compatible historical body") {
		t.Fatalf("child node_detail(%d) failed for compatible retired digest: res=%+v err=%v", retiredCompatible, r, err)
	}
	if r, err := srcDetail.Call(t.Context(), []byte(fmt.Sprintf(`{"id":%d}`, retiredCompatible)), nil); err != nil || r.IsError || !strings.Contains(r.Flatten(), "retired compatible historical body") {
		t.Fatalf("source node_detail(%d) failed for compatible retired digest: res=%+v err=%v", retiredCompatible, r, err)
	}
}

func TestDigestCompatibleHandlesActiveAndSupersededDigests(t *testing.T) {
	nodes := map[int64]*db.Node{
		1: {ID: 1, Kind: db.KindFact, State: db.StateOrigin},
		2: {ID: 2, Kind: db.KindIntent, State: db.StateIntentDeleted},
		3: {ID: 3, Kind: db.KindFact, State: "confirmed"},
		4: {ID: 4, Kind: db.KindFact, State: "confirmed"},
		5: {ID: 5, Kind: db.KindIntent, State: "done"},
		6: {ID: 6, Kind: db.KindFact, State: "confirmed"},
	}
	valid := []int64{3, 4}
	for _, tc := range []struct {
		name, state              string
		version                  int
		members, anchors, covers []int64
		want                     bool
	}{
		{"active", db.StateDigestActive, db.DigestFormatVersion, valid, nil, valid, true},
		{"active without covers", db.StateDigestActive, db.DigestFormatVersion, valid, nil, nil, false},
		{"active without recorded members", db.StateDigestActive, db.DigestFormatVersion, nil, nil, valid, false},
		{"active covers different members", db.StateDigestActive, db.DigestFormatVersion, valid, nil, []int64{3, 5}, false},
		{"mixed member kinds", db.StateDigestActive, db.DigestFormatVersion, []int64{5, 6}, nil, []int64{5, 6}, true},
		{"historical", db.StateDigestSuperseded, db.DigestFormatVersion, []int64{3, 4, 5}, nil, nil, true},
		{"origin member", db.StateDigestSuperseded, db.DigestFormatVersion, []int64{1, 3}, nil, nil, false},
		{"deleted member", db.StateDigestSuperseded, db.DigestFormatVersion, []int64{3, 2}, nil, nil, false},
		{"deleted anchor", db.StateDigestSuperseded, db.DigestFormatVersion, valid, []int64{2}, nil, false},
		{"no members", db.StateDigestSuperseded, db.DigestFormatVersion, nil, nil, nil, false},
		{"unversioned active", db.StateDigestActive, 0, valid, nil, valid, false},
		{"unversioned historical", db.StateDigestSuperseded, 0, valid, nil, nil, false},
		{"unknown format", db.StateDigestActive, db.DigestFormatVersion + 1, valid, nil, valid, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := digestPayload("fixture", block{Members: tc.members, Anchors: tc.anchors}, nodes, 1, "")
			if tc.version == 0 {
				delete(p, "format_version")
				p["body"] = "includes origin fact #1, removed from final members"
			} else {
				p["format_version"] = tc.version
			}
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			d := &db.Node{ID: 99, Kind: db.KindDigest, State: tc.state, Payload: raw}
			if got := digestCompatible(d, tc.covers, nodes); got != tc.want {
				t.Fatalf("digestCompatible = %t, want %t", got, tc.want)
			}
		})
	}
	t.Run("malformed member type", func(t *testing.T) {
		payload := fmt.Sprintf(`{"format_version":%d,"member_ids":{"facts":[3,4],"intents":"bad"}}`, db.DigestFormatVersion)
		d := &db.Node{ID: 99, Kind: db.KindDigest, State: db.StateDigestActive, Payload: []byte(payload)}
		if digestCompatible(d, valid, nodes) {
			t.Fatal("accepted partially decoded member IDs")
		}
	})
}

func makeBatchToolExchange(id, name, inputJSON, output string) []llm.Message {
	return []llm.Message{
		{
			Role: llm.RoleAssistant,
			Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    id,
				Name:  name,
				Input: json.RawMessage(inputJSON),
			}},
		},
		{
			Role: llm.RoleUser,
			Content: []llm.ContentBlock{
				llm.ToolResultText(id, output, false),
			},
		},
	}
}

func snapshotMessagesJSON(t *testing.T, msgs []llm.Message) string {
	t.Helper()
	b, err := json.Marshal(msgs)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBatchCompactorHysteresis24KZeroPrematureSlidingWindow(t *testing.T) {
	summaryCalls := 0
	bc := newArtexBatchCompactorWithSummarizer(compaction.Config{ContextWindow: 200000}, func(ctx context.Context, _ []llm.Message) (string, error) {
		summaryCalls++
		return "<summary>should not summarize below autoThreshold</summary>", nil
	})

	// Seed conversation with non-compactable context (~90K tokens = 360,000 chars) so
	// total tokens sit around ~125K (> 60% of 200K = 115,200 microThreshold where
	// norma's native sliding-window MicroCompact would otherwise fire every turn!).
	msgs := []llm.Message{
		llm.UserText(strings.Repeat("B", 360000)),
	}

	// Add 3 older compactable tool calls (~6,000 tokens = 24,000 chars each -> 18,000 pending tokens < 24,000)
	// plus keepRecent=4 recent tool calls (~2,000 tokens = 8,000 chars each).
	spilledPath := `D:\Pycharm Project\ARTEX\work\tasks\1\i5\cmd-output\output-170000-1.txt`
	msgs = append(msgs, makeBatchToolExchange(
		"old_1", "Bash", `{"command":"nmap -sV 10.10.10.5"}`,
		strings.Repeat("N", 24000)+"\n\n... <persisted-output>[Output too large: full 65000 bytes / 900 lines.Full output saved to  "+spilledPath+" </persisted-output>",
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"old_2", "traffic_get", `{"id":"tr_88","section":"resp","offset":0}`,
		strings.Repeat("T", 24000),
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"old_3", "ExecuteExtraTool", `{"tool_name":"mcp__jadx__decompile","params":{"cls":"a.b.C"}}`,
		strings.Repeat("J", 24000),
	)...)
	for i := 1; i <= batchKeepRecent; i++ {
		msgs = append(msgs, makeBatchToolExchange(
			fmt.Sprintf("recent_%d", i),
			"node_detail",
			fmt.Sprintf(`{"id":%d}`, 100+i),
			strings.Repeat("R", 8000),
		)...)
	}

	// Pending pool outside keepRecent=4 is ~18,000 tokens (< 24,000), while total
	// context (~154K scaled / lastInputTokens=125,000) is well above 60% (115,200).
	// Pre() MUST perform 0 mutations (inner sliding-window MicroCompact must NOT run).
	beforeSnap := snapshotMessagesJSON(t, msgs)
	outBelow := bc.Pre(t.Context(), msgs, 125000)
	if afterSnap := snapshotMessagesJSON(t, outBelow); afterSnap != beforeSnap {
		t.Fatalf("Pre() mutated history while pending pool < 24K tokens (even at 125K > 60%% window)")
	}
	if summaryCalls != 0 {
		t.Fatalf("unexpected summary calls = %d", summaryCalls)
	}

	// Push 3 more compactable tool calls into the tail so recent_1..recent_3 (6,000 tokens)
	// slide into the older pool alongside old_1..old_3 (18,000 tokens) => >= 24,000 pending tokens!
	msgs = append(msgs, makeBatchToolExchange(
		"recent_5", "get_worker_trace", `{"intent_id":42,"query":"eyJ"}`, strings.Repeat("W", 20000),
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"recent_6", "list_findings", `{"severity":"high"}`, strings.Repeat("F", 20000),
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"recent_7", "list_assets", `{"type":"endpoint","domain":"example.com"}`, strings.Repeat("A", 8000),
	)...)

	outCleared := bc.Pre(t.Context(), msgs, 135000)
	// Verify all 6 older compactable results were batch-archived in ONE pass,
	// preserving <persisted-output> path (with spaces!) and key input handles,
	// while the 4 most recent (recent_4..recent_7) remain 100% untouched.
	archivedByID := map[string]string{}
	for _, m := range outCleared {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				archivedByID[b.ToolUseID] = blocksText(b.Content)
			}
		}
	}
	for _, oldID := range []string{"old_1", "old_2", "old_3", "recent_1", "recent_2", "recent_3"} {
		txt := archivedByID[oldID]
		if !strings.HasPrefix(txt, batchArchivedPrefix) {
			t.Fatalf("%s expected batch archive handle, got prefix: %.120q", oldID, txt)
		}
		if strings.Contains(txt, "\n") {
			t.Fatalf("%s archive handle must be strictly 1 line, got:\n%s", oldID, txt)
		}
	}
	if !strings.Contains(archivedByID["old_1"], spilledPath) || !strings.Contains(archivedByID["old_1"], "nmap -sV 10.10.10.5") {
		t.Fatalf("old_1 handle lost persisted-output path or command key arg: %s", archivedByID["old_1"])
	}
	if !strings.Contains(archivedByID["old_2"], `"tr_88"`) || !strings.Contains(archivedByID["old_2"], `"resp"`) {
		t.Fatalf("old_2 traffic_get handle lost key input args: %s", archivedByID["old_2"])
	}
	if !strings.Contains(archivedByID["old_3"], `"mcp__jadx__decompile"`) {
		t.Fatalf("old_3 ExecuteExtraTool handle lost tool_name: %s", archivedByID["old_3"])
	}
	for _, keptID := range []string{"recent_4", "recent_5", "recent_6", "recent_7"} {
		if strings.HasPrefix(archivedByID[keptID], batchArchivedPrefix) || strings.Contains(archivedByID[keptID], "cleared") {
			t.Fatalf("kept recent result %s must remain intact, got: %.120q", keptID, archivedByID[keptID])
		}
	}

	// Next turn with no new 24K buildup -> 0 further rewrites (idempotent stability).
	snapAfterBatch := snapshotMessagesJSON(t, outCleared)
	outNext := bc.Pre(t.Context(), outCleared, 95000)
	if snapshotMessagesJSON(t, outNext) != snapAfterBatch {
		t.Fatal("subsequent turn below 24K pending pool must perform 0 rewrites")
	}
}

type mockReactiveCompactionProvider struct {
	calls          int
	summaryReasons []string
	failFirst413   bool
}

func (p *mockReactiveCompactionProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: usage.InputTokens}}, nil)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Text()}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: llm.Usage{OutputTokens: usage.OutputTokens}}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *mockReactiveCompactionProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if req.Thinking == "disabled" {
		p.summaryReasons = append(p.summaryReasons, llmrec.CallReasonFrom(ctx))
		return llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("<analysis>ok</analysis><summary>condensed context preserving findings</summary>")},
		}, "end_turn", llm.Usage{InputTokens: 500, OutputTokens: 60}, nil
	}
	if p.failFirst413 {
		p.failFirst413 = false
		return llm.Message{}, "", llm.Usage{}, errors.New("anthropic: status 413: prompt is too long: 210000 tokens > 200000 maximum")
	}
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("recovered after compaction")},
	}, "end_turn", llm.Usage{InputTokens: 1200, OutputTokens: 20}, nil
}

func TestBatchCompactorDelegatesAutoCompactReactive413AndReinjectSkills(t *testing.T) {
	// 1. Proactive AutoCompact when total tokens remain >= autoThreshold, verifying
	// compact_boundary insertion, reinjectSkills verbatim preservation, and call_reason="auto_compact_summary".
	provAuto := &mockReactiveCompactionProvider{}
	bcAuto := newArtexBatchCompactor(compaction.Config{ContextWindow: 32000, MaxOutputTokens: 4000, KeepRecent: 4}, provAuto, 4000, true)

	skillMsg := llm.SkillInvocationMessage("app-static-audit", "/skills/app-static-audit", "MANDATORY SOP: run triage_package.py first")
	var msgs []llm.Message
	msgs = append(msgs, llm.UserText("audit target apk"))
	msgs = append(msgs, skillMsg)
	for i := 0; i < 10; i++ {
		msgs = append(msgs,
			llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(fmt.Sprintf("step %d: %s", i, strings.Repeat("X", 9000)))}},
			llm.UserText(fmt.Sprintf("continue %d: %s", i, strings.Repeat("Y", 3000))),
		)
	}

	compacted := bcAuto.Pre(t.Context(), msgs, 0)
	bIdx := llm.LastBoundaryIndex(compacted)
	if bIdx < 0 {
		t.Fatal("expected AutoCompact to insert a compact_boundary when above autoThreshold")
	}
	meta, ok := llm.ParseBoundaryMeta(compacted[bIdx])
	if !ok || meta.Trigger != "auto" {
		t.Fatalf("boundary meta = %+v (ok=%v), want trigger=auto", meta, ok)
	}
	if !slices.Contains(meta.ActiveSkills, "app-static-audit") {
		t.Fatalf("expected app-static-audit in ActiveSkills, got %+v", meta.ActiveSkills)
	}
	apiMsgs := llm.MessagesForAPI(compacted)
	foundReinjectedSkill := false
	for _, m := range apiMsgs {
		if strings.Contains(m.Text(), "MANDATORY SOP: run triage_package.py first") {
			foundReinjectedSkill = true
			break
		}
	}
	if !foundReinjectedSkill {
		t.Fatal("reinjectSkills failed to preserve invoked skill after AutoCompact boundary")
	}
	if len(provAuto.summaryReasons) != 1 || provAuto.summaryReasons[0] != "auto_compact_summary" {
		t.Fatalf("AutoCompact summary call_reason = %v, want [auto_compact_summary]", provAuto.summaryReasons)
	}

	// 2. Reactive 413 recovery inside a real agentcore.Session loop!
	prov413 := &mockReactiveCompactionProvider{failFirst413: true}
	opts := agentcore.Options{
		Provider:               prov413,
		SystemPrompt:           []string{"test reactive 413"},
		PermissionMode:         permission.ModeBypass,
		DisableBackgroundTasks: true,
		NonStreaming:           true,
		Compaction:             compactionConfig(200000),
	}
	applyBatchCompactor(&opts)
	if opts.Compaction != nil {
		t.Fatal("applyBatchCompactor must set opts.Compaction = nil")
	}
	if _, ok := opts.Compactor.(*artexBatchCompactor); !ok {
		t.Fatalf("opts.Compactor = %T, want *artexBatchCompactor", opts.Compactor)
	}

	sess := agentcore.NewSession(opts)
	defer sess.Close()
	prov413.failFirst413 = false
	for i := 0; i < 6; i++ {
		for _, err := range sess.Prompt(t.Context(), fmt.Sprintf("preload turn %d %s", i, strings.Repeat("P", 400))) {
			if err != nil {
				t.Fatalf("preload %d: %v", i, err)
			}
		}
	}
	prov413.failFirst413 = true
	var finalText string
	for ev, err := range sess.Prompt(t.Context(), "trigger 413 reactive recovery") {
		if err != nil {
			t.Fatalf("413 reactive prompt failed: %v", err)
		}
		if ev.Terminal != nil {
			finalText = ev.Terminal.Text
		}
	}
	if finalText != "recovered after compaction" {
		t.Fatalf("finalText = %q, want 'recovered after compaction'", finalText)
	}
	rIdx := llm.LastBoundaryIndex(sess.Messages())
	if rIdx < 0 {
		t.Fatal("expected Reactive 413 recovery to insert a compact_boundary")
	}
	rMeta, _ := llm.ParseBoundaryMeta(sess.Messages()[rIdx])
	if rMeta.Trigger != "reactive" {
		t.Fatalf("reactive boundary trigger = %q, want reactive", rMeta.Trigger)
	}
	if len(prov413.summaryReasons) == 0 || prov413.summaryReasons[len(prov413.summaryReasons)-1] != "auto_compact_summary" {
		t.Fatalf("Reactive summary call_reason = %v, want auto_compact_summary", prov413.summaryReasons)
	}
}

func TestBatchCompactorCoexistsWithEnableNoa(t *testing.T) {
	workDir := t.TempDir()
	prov := &mockReactiveCompactionProvider{}

	// Case 1: noa disabled -> artexBatchCompactor installed, opts.Compaction cleared, 0 agentcore warnings.
	var warnsOff []string
	optsOff := agentcore.Options{
		Provider:               prov,
		Compaction:             compactionConfig(128000),
		DisableBackgroundTasks: true,
		OnWarn:                 func(msg string) { warnsOff = append(warnsOff, msg) },
	}
	applyWorkerSystemPromptAndNoa(&optsOff, "static worker role", DeferredInfo{}, "dynamic intent", func() bool { return false }, workDir, "exp1-worker-i1")
	if optsOff.Compaction != nil {
		t.Fatal("noa disabled: opts.Compaction must be nil after applyBatchCompactor")
	}
	if _, ok := optsOff.Compactor.(*artexBatchCompactor); !ok {
		t.Fatalf("noa disabled: opts.Compactor = %T, want *artexBatchCompactor", optsOff.Compactor)
	}
	sOff := agentcore.NewSession(optsOff)
	_ = sOff.Close()
	if len(warnsOff) != 0 {
		t.Fatalf("noa disabled produced unexpected warnings: %v", warnsOff)
	}

	// Case 2: noa enabled -> enableNoa owns opts.Compactor, applyBatchCompactor does not override it, 0 warnings.
	var warnsOn []string
	optsOn := agentcore.Options{
		Provider:               prov,
		Compaction:             compactionConfig(128000),
		DisableBackgroundTasks: true,
		OnWarn:                 func(msg string) { warnsOn = append(warnsOn, msg) },
	}
	applyWorkerSystemPromptAndNoa(&optsOn, "static worker role", DeferredInfo{}, "dynamic intent", func() bool { return true }, workDir, "exp1-worker-i2")
	if optsOn.Compaction != nil {
		t.Fatal("noa enabled: opts.Compaction must be nil")
	}
	if optsOn.Compactor == nil {
		t.Fatal("noa enabled: opts.Compactor must be non-nil")
	}
	if _, isBatch := optsOn.Compactor.(*artexBatchCompactor); isBatch {
		t.Fatal("noa enabled: artexBatchCompactor must NOT override noa's Compactor")
	}
	sOn := agentcore.NewSession(optsOn)
	_ = sOn.Close()
	if len(warnsOn) != 0 {
		t.Fatalf("noa enabled produced unexpected warnings: %v", warnsOn)
	}
}

func TestBatchCompactorPreferredToolArgKeysMatchRealSchemas(t *testing.T) {
	bc := newArtexBatchCompactorWithSummarizer(compaction.Config{ContextWindow: 200000}, func(context.Context, []llm.Message) (string, error) {
		return "<summary>unused</summary>", nil
	})
	var msgs []llm.Message
	msgs = append(msgs, llm.UserText("verify archived key args"))
	msgs = append(msgs, makeBatchToolExchange(
		"trace_one", "get_worker_trace",
		`{"intent_id":42,"q":"eyJhbGci","step_ids":[3,7]}`,
		strings.Repeat("W", 36000),
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"trace_all", "search_all_worker_traces",
		`{"q":"rememberMe="}`,
		strings.Repeat("S", 36000),
	)...)
	msgs = append(msgs, makeBatchToolExchange(
		"assets_dsl", "list_assets",
		`{"dsl":"technology=shiro","id":9,"ids":[9,10],"type":"endpoint"}`,
		strings.Repeat("A", 36000),
	)...)
	for i := 1; i <= batchKeepRecent; i++ {
		msgs = append(msgs, makeBatchToolExchange(
			fmt.Sprintf("tail_%d", i), "node_detail", fmt.Sprintf(`{"id":%d}`, i), "recent",
		)...)
	}

	out := bc.Pre(t.Context(), msgs, 120000)
	byID := map[string]string{}
	for _, m := range out {
		for _, b := range m.Content {
			if b.Type == llm.BlockToolResult {
				byID[b.ToolUseID] = blocksText(b.Content)
			}
		}
	}

	for _, tc := range []struct {
		id    string
		wants []string
	}{
		{"trace_one", []string{`intent_id=42`, `q="eyJhbGci"`, `step_ids=[3,7]`}},
		{"trace_all", []string{`q="rememberMe="`}},
		{"assets_dsl", []string{`dsl="technology=shiro"`, `id=9`, `ids=[9,10]`, `type="endpoint"`}},
	} {
		got := byID[tc.id]
		if !strings.HasPrefix(got, batchArchivedPrefix) {
			t.Fatalf("%s was not archived: %q", tc.id, got)
		}
		for _, w := range tc.wants {
			if !strings.Contains(got, w) {
				t.Fatalf("%s archived handle missing %q: %s", tc.id, w, got)
			}
		}
	}
}
