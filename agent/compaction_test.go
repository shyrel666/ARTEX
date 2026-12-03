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
	"github.com/Autumn-27/norma/llm"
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
