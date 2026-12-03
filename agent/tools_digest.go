package agent

// cold-digest §6: graph_overview folding + the restore tools.
//
//	coldDigestsRecent — builds the folded cold region for graph_overview:
//	  cold_digests (flat {id, body, member_count}), newest-member first, capped.
//	expand_digest(id)  — level-1 restore: a digest's member compact list.

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// digestMemberEntry renders a member from the snapshot used to validate the digest.
func digestMemberEntry(n *db.Node) map[string]any {
	m := compactNode(n)
	if c := nodeConfidence(n); c != "" {
		m["confidence"] = c
	}
	return m
}

type compatibleDigestView struct {
	active      []*db.Node
	covers      map[int64][]int64
	covered     map[int64]int64
	hot         map[int64]bool
	linkedEdges []db.Edge
}

// loadCompatibleDigestView reads one consistent snapshot of an exploration's
// active digests, coverage, and live hot-set, dropping any legacy digest that
// still covers or anchors on ineligible nodes (e.g. origin facts or deleted
// intents). Because completed or paused tasks no longer run planner rounds,
// filtering at read time guarantees both current and related-task overviews
// ignore incompatible digests and expose their valid members directly.
func loadCompatibleDigestView(store *db.ExplorationStore, inherited bool) compatibleDigestView {
	if store == nil {
		return compatibleDigestView{}
	}
	snapshot, err := store.DigestSnapshot(context.Background())
	if err != nil {
		return compatibleDigestView{}
	}
	return compatibleDigests(snapshot, inherited)
}

func compatibleDigests(snapshot db.DigestSnapshot, inherited bool) compatibleDigestView {
	view := newCompactionView(snapshot)
	out := compatibleDigestView{
		covers:  make(map[int64][]int64, len(view.active)),
		covered: map[int64]int64{},
		hot:     view.graph.hotSet(),
	}
	// Even an anchor can contribute text to the body. Drop the whole digest
	// when a member or anchor has since become private to the source task.
	if inherited {
		for id, n := range view.nodes {
			if !n.VisibleToLinkedTask() {
				delete(view.nodes, id)
			}
		}
	}
	for _, d := range view.active {
		members := view.covers[d.ID]
		if !digestCompatible(d, members, view.nodes) {
			continue
		}
		out.active = append(out.active, d)
		out.covers[d.ID] = members
		for _, memberID := range members {
			if _, seen := out.covered[memberID]; !seen {
				out.covered[memberID] = d.ID
			}
		}
	}
	if inherited {
		visible := func(id int64) bool {
			n := view.nodes[id]
			if n == nil {
				return false
			}
			_, checkedDigest := out.covers[id]
			return n.Kind != db.KindDigest || checkedDigest
		}
		for _, edge := range snapshot.Edges {
			if visible(edge.From) && visible(edge.To) {
				out.linkedEdges = append(out.linkedEdges, edge)
				if len(out.linkedEdges) == 5000 {
					break
				}
			}
		}
	}
	return out
}

func (v compatibleDigestView) hidden(id int64) bool {
	if len(v.covered) == 0 {
		return false
	}
	_, c := v.covered[id]
	return c && !v.hot[id]
}

// coldDigestsRecentFromView builds the capped cold_digests list from a
// pre-filtered compatibleDigestView so a caller computing both hidden members
// and cold digests only snapshots the store once.
func coldDigestsRecentFromView(view compatibleDigestView, cap int) (shown []map[string]any, moreIDs []int64) {
	if len(view.active) == 0 {
		return nil, nil
	}
	type dg struct {
		id        int64
		entry     map[string]any
		freshness int64 // max member id (ids are monotonic ≈ creation time)
	}
	items := make([]dg, 0, len(view.active))
	for _, d := range view.active {
		var p struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(d.Payload, &p)
		ms := view.covers[d.ID] // sorted asc → last = freshest
		var fresh int64
		if len(ms) > 0 {
			fresh = ms[len(ms)-1]
		}
		items = append(items, dg{
			id:        d.ID,
			entry:     map[string]any{"id": d.ID, "body": p.Body, "member_count": len(ms)},
			freshness: fresh,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].freshness > items[j].freshness })
	for i, it := range items {
		if i < cap {
			shown = append(shown, it.entry)
		} else {
			moreIDs = append(moreIDs, it.id)
		}
	}
	return shown, moreIDs
}

// coldDigestsRecent returns a store's compatible active digests as flat bodies
// for graph_overview, ordered by the recency of their freshest member (max
// member id ≈ latest cooled node — a digest near the live frontier is likelier
// relevant), and capped at `cap`. Overflow digest ids are returned separately
// (moreIDs) so they stay reachable via expand_digest even when not shown inline
// — cold_digests is the only exit for folded cold nodes. Shared by the current
// task overview and the read-only related-task overview (§2 cross-task reuse).
func coldDigestsRecent(store *db.ExplorationStore, cap int) (shown []map[string]any, moreIDs []int64) {
	return coldDigestsRecentFromView(loadCompatibleDigestView(store, false), cap)
}

// hiddenMembersFor returns a predicate telling whether a member is hidden (folded
// into a compatible active digest AND still cold) in the given store — so a
// source task's overview folds exactly the way that task folds itself (§2
// cross-task: "当前任务什么展示逻辑，关联任务就什么逻辑"). A revived (now hot)
// covered member is NOT hidden (§6 render-time revival check). Returns a
// never-hidden predicate when the store has no compatible digests.
func hiddenMembersFor(store *db.ExplorationStore) func(int64) bool {
	return loadCompatibleDigestView(store, false).hidden
}

// expandDigest returns a digest's covered members as a compact list (§6.1). It is
// a distinct tool from node_detail because it returns a LIST of members, not one
// node's full detail.
func (t *ToolSet) expandDigest() actool.CoreTool {
	return t.writeExpTool("expand_digest",
		"展开一个 cold digest：返回它折叠的成员紧凑列表（id/summary/state/confidence），与概览 recent_facts/recent_done_intents 同形状。要某条完整细节/证据用 node_detail(member_id)。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id": map[string]any{"type": "integer", "description": "digest 节点 id（来自概览 cold_digests）"},
			},
			"required": []any{"id"},
		},
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(raw, &in)
			detail, err := t.ts.NodeDetailWithSources(ctx, in.ID)
			if err != nil {
				return actool.Result{}, err
			}
			n := detail.Node
			if n == nil || n.Kind != db.KindDigest {
				return jsonResult(map[string]any{"error": fmt.Sprintf("#%d 不是 digest 节点（本任务或直接关联任务里都没找到）", in.ID)})
			}
			if !digestCompatible(n, detail.Covers, detail.Related) {
				return jsonResult(map[string]any{"error": fmt.Sprintf("#%d 是不兼容的旧 digest，已过滤；相关原始节点直接展示在概览中", in.ID)})
			}
			members := detail.Covers
			if len(members) == 0 {
				members = digestMemberIDs(n)
				slices.Sort(members)
				members = slices.Compact(members)
			}
			var p struct {
				Body string `json:"body"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			list := make([]map[string]any, 0, len(members))
			for _, m := range members {
				entry := digestMemberEntry(detail.Related[m])
				if n.Inherited {
					inheritedMap(entry, n.SourceTaskID)
				}
				list = append(list, entry)
			}
			out := map[string]any{
				"id":      in.ID,
				"state":   n.State,
				"body":    p.Body,
				"members": list,
			}
			if n.Inherited {
				inheritedMap(out, n.SourceTaskID)
			}
			return jsonResult(out)
		})
}
