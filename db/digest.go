package db

// cold-digest §1/§2.3/§5: persistence for cold-node compression — the round
// counter, cold_since_round stamps, content versions, digest nodes and the
// covers edges that are the source of truth for "which digest folds node X".

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var ErrDigestStale = errors.New("task or graph changed during compaction")

// ErrDigestTaskIneligible distinguishes a task-state refusal from a stale graph.
// It remains a stale condition for callers that only need to know to abort.
var ErrDigestTaskIneligible = fmt.Errorf("%w: persisted task is ineligible", ErrDigestStale)

const digestTaskQuery = `SELECT id FROM tasks WHERE exploration_id=$1
	AND status IN ('created','running')
	AND NOT paused AND NOT queued AND archived_at IS NULL AND deleted_at IS NULL`

type digestTaskQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *ExplorationStore) checkDigestTask(ctx context.Context, q digestTaskQueryer, query string) error {
	var taskID int64
	err := q.QueryRowContext(ctx, query, s.expID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDigestTaskIneligible
	}
	return err
}

// CheckDigestEligibility verifies task state before a compaction model call.
func (s *ExplorationStore) CheckDigestEligibility(ctx context.Context) error {
	return s.checkDigestTask(ctx, s.db, digestTaskQuery)
}

// BumpRound advances this exploration's planner-round counter and returns the
// new value (§2.3) when the owning task is eligible for compaction.
func (s *ExplorationStore) BumpRound(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := s.checkDigestTask(ctx, tx, digestTaskQuery+" FOR SHARE"); err != nil {
		return 0, err
	}
	var r int64
	if err := tx.QueryRowContext(ctx, `UPDATE explorations SET round_no = round_no + 1 WHERE id=$1 RETURNING round_no`, s.expID).Scan(&r); err != nil {
		return 0, err
	}
	return r, tx.Commit()
}

// StampOp is one cold_since_round change: Set stamps Round; !Set clears it.
type StampOp struct {
	ID    int64
	Set   bool
	Round int64
}

// ApplyStampOps writes a batch of cold_since_round changes in one transaction.
func (s *ExplorationStore) ApplyStampOps(ctx context.Context, ops []StampOp) error {
	if len(ops) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.checkDigestTask(ctx, tx, digestTaskQuery+" FOR SHARE"); err != nil {
		return err
	}
	for _, o := range ops {
		if o.Set {
			if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET cold_since_round=$1 WHERE id=$2 AND exploration_id=$3`, o.Round, o.ID, s.expID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET cold_since_round=NULL WHERE id=$1 AND exploration_id=$2`, o.ID, s.expID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// DigestSnapshot is one consistent read of the inputs to cold-node compaction.
type DigestSnapshot struct {
	Round    int64
	Nodes    []*Node
	Edges    []Edge
	Versions map[int64]int
	Stamps   map[int64]*int64
}

// DigestFormatVersion identifies bodies generated from the same members and
// anchors that were checked at commit time.
const DigestFormatVersion = 1

// DigestReferences are the persisted IDs used to validate and expand a digest.
type DigestReferences struct {
	FormatVersion int     `json:"format_version"`
	AnchorIDs     []int64 `json:"anchor_ids"`
	MemberIDs     struct {
		Facts   []int64 `json:"facts"`
		Intents []int64 `json:"intents"`
	} `json:"member_ids"`
}

func (r DigestReferences) Members() []int64 {
	ids := make([]int64, 0, len(r.MemberIDs.Facts)+len(r.MemberIDs.Intents))
	ids = append(ids, r.MemberIDs.Facts...)
	return append(ids, r.MemberIDs.Intents...)
}

// NodeDetail includes the references needed to check a digest in the same
// snapshot as its body. Related nodes carry only their state and compact data.
type NodeDetail struct {
	Node    *Node
	Covers  []int64
	Related map[int64]*Node
}

// NodeDetailWithSources reads a visible node and any digest references in one
// repeatable-read snapshot. All related-node reads stay in the owner's exploration.
func (s *ExplorationStore) NodeDetailWithSources(ctx context.Context, id int64) (NodeDetail, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return NodeDetail{}, err
	}
	defer tx.Rollback()

	row := tx.QueryRowContext(ctx, `
WITH visible(exploration_id, source_task_id) AS (
    SELECT $1::bigint, 0::bigint
    UNION ALL
    SELECT source.exploration_id, source.id`+directSourcesFrom+`
)
SELECT `+nodeCols+`, exploration_id, source_task_id,
       CASE WHEN n.kind='digest' THEN ARRAY_TO_JSON(ARRAY(
           SELECT dst_id FROM exploration_edges
           WHERE exploration_id=n.exploration_id AND src_id=n.id AND rel='covers'
           ORDER BY dst_id
       )) END
FROM exploration_nodes n JOIN visible USING (exploration_id)
WHERE n.id=$2`, s.expID, id)
	var ownerExp, sourceTask int64
	var coversJSON []byte
	n, err := scanNode(row, &ownerExp, &sourceTask, &coversJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeDetail{}, nil
	}
	if err != nil {
		return NodeDetail{}, err
	}
	if sourceTask != 0 {
		if !n.VisibleToLinkedTask() {
			return NodeDetail{}, nil
		}
		markInheritedNode(n, sourceTask)
	}
	detail := NodeDetail{Node: n}
	if n.Kind == KindDigest {
		if err := json.Unmarshal(coversJSON, &detail.Covers); err != nil {
			return NodeDetail{}, err
		}
		if err := detail.loadRelated(ctx, tx, ownerExp); err != nil {
			return NodeDetail{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return NodeDetail{}, err
	}
	return detail, nil
}

func (d *NodeDetail) loadRelated(ctx context.Context, tx *sql.Tx, ownerExp int64) error {
	var refs DigestReferences
	if json.Unmarshal(d.Node.Payload, &refs) != nil || refs.FormatVersion != DigestFormatVersion {
		return nil // The reader rejects unverifiable bodies without expanding their references.
	}
	ids := append(refs.Members(), refs.AnchorIDs...)
	ids = append(ids, d.Covers...)
	rows, err := tx.QueryContext(ctx, `
SELECT id, kind, state, jsonb_build_object('summary', payload->'summary', 'confidence', payload->'confidence')
FROM exploration_nodes WHERE exploration_id=$1 AND id=ANY($2::bigint[])`, ownerExp, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	d.Related = make(map[int64]*Node)
	for rows.Next() {
		var n Node
		if err := rows.Scan(&n.ID, &n.Kind, &n.State, &n.Payload); err != nil {
			return err
		}
		if d.Node.Inherited && !n.VisibleToLinkedTask() {
			// Its body can paraphrase this member or anchor.
			*d = NodeDetail{}
			return nil
		}
		d.Related[n.ID] = &n
	}
	return rows.Err()
}

func (s *ExplorationStore) DigestSnapshot(ctx context.Context) (DigestSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return DigestSnapshot{}, err
	}
	defer tx.Rollback()
	view, err := s.digestSnapshot(ctx, tx, false)
	if err != nil {
		return DigestSnapshot{}, err
	}
	return view, tx.Commit()
}

func (s *ExplorationStore) digestSnapshot(ctx context.Context, tx *sql.Tx, lock bool) (DigestSnapshot, error) {
	var lockNode, lockEdge string
	if lock {
		// Lock the exploration and nodes against edits and FK-backed inserts.
		// Lock existing edges too so removals cannot change the verified graph.
		lockNode, lockEdge = " FOR UPDATE", " FOR SHARE"
	}
	view := DigestSnapshot{Versions: map[int64]int{}, Stamps: map[int64]*int64{}}
	if err := tx.QueryRowContext(ctx, `SELECT round_no FROM explorations WHERE id=$1`+lockNode, s.expID).Scan(&view.Round); err != nil {
		return view, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, state, payload, content_version, cold_since_round
		FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id`+lockNode, s.expID)
	if err != nil {
		return view, err
	}
	defer rows.Close()
	for rows.Next() {
		n := &Node{}
		var version int
		var stamp *int64
		if err := rows.Scan(&n.ID, &n.Kind, &n.State, &n.Payload, &version, &stamp); err != nil {
			return view, err
		}
		view.Nodes = append(view.Nodes, n)
		view.Versions[n.ID] = version
		if stamp != nil {
			view.Stamps[n.ID] = stamp
		}
	}
	if err := rows.Err(); err != nil {
		return view, err
	}
	edges, err := tx.QueryContext(ctx, `SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1`+lockEdge, s.expID)
	if err != nil {
		return view, err
	}
	defer edges.Close()
	for edges.Next() {
		var e Edge
		if err := edges.Scan(&e.From, &e.Rel, &e.To); err != nil {
			return view, err
		}
		view.Edges = append(view.Edges, e)
	}
	return view, edges.Err()
}

// ActiveDigests returns the exploration's live digest nodes (state='active'),
// oldest first.
func (s *ExplorationStore) ActiveDigests() ([]*Node, error) {
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes
		WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id`, s.expID, KindDigest, StateDigestActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

// CoveredMembers maps member id → covering digest id, for ACTIVE digests only
// (§6.1 point 1). A node with no entry is not currently folded. Should a member
// carry covers edges from two digests (a torn major write), the lowest digest id
// wins deterministically — callers dedupe on this.
func (s *ExplorationStore) CoveredMembers() (map[int64]int64, error) {
	rows, err := s.db.Query(`
SELECT e.dst_id, e.src_id
FROM exploration_edges e
JOIN exploration_nodes d ON d.id=e.src_id AND d.exploration_id=e.exploration_id
WHERE e.exploration_id=$1 AND e.rel=$2 AND d.kind=$3 AND d.state=$4
ORDER BY e.src_id`, s.expID, RelCovers, KindDigest, StateDigestActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var member, digest int64
		if err := rows.Scan(&member, &digest); err != nil {
			return nil, err
		}
		if _, seen := out[member]; !seen { // first (lowest digest id) wins
			out[member] = digest
		}
	}
	return out, rows.Err()
}

// DigestMembers returns the member ids a digest covers (covers edges), sorted.
func (s *ExplorationStore) DigestMembers(digestID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT dst_id FROM exploration_edges
		WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, digestID, RelCovers)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, rows.Err()
}

type DigestWrite struct {
	Payload map[string]any
	Members []int64
}

// CommitDigests verifies a fresh graph in the write transaction and updates
// active coverage atomically. The validation callback performs no I/O.
func (s *ExplorationStore) CommitDigests(ctx context.Context, retire []int64, writes []DigestWrite, valid func(DigestSnapshot) bool) error {
	if len(retire) == 0 && len(writes) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.checkDigestTask(ctx, tx, digestTaskQuery+" FOR SHARE"); err != nil {
		return err
	}
	view, err := s.digestSnapshot(ctx, tx, true)
	if err != nil {
		return err
	}
	if !valid(view) {
		return ErrDigestStale
	}
	for _, id := range retire {
		if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_edges
			WHERE exploration_id=$1 AND src_id=$2 AND rel=$3`, s.expID, id, RelCovers); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state=$1 WHERE id=$2 AND exploration_id=$3 AND kind=$4`,
			StateDigestSuperseded, id, s.expID, KindDigest); err != nil {
			return err
		}
	}
	for _, write := range writes {
		raw, err := json.Marshal(write.Payload)
		if err != nil {
			return err
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
			VALUES ($1,$2,$3,0,$4,'compactor') RETURNING id`, s.expID, KindDigest, string(jsonbClean(raw)), StateDigestActive).Scan(&id); err != nil {
			return err
		}
		for _, memberID := range write.Members {
			if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
				VALUES ($1,$2,$3,$4)`, s.expID, id, RelCovers, memberID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// NodeAssets maps each of the given node ids → the asset ids it is anchored to
// (exploration_anchors). Used to group cold digests by asset (§6.2 index).
func (s *ExplorationStore) NodeAssets(ids []int64) (map[int64][]int64, error) {
	out := map[int64][]int64{}
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, s.expID)
	for i, id := range ids {
		placeholders[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, id)
	}
	rows, err := s.db.Query(`SELECT a.node_id, a.asset_id
		FROM exploration_anchors a
		JOIN exploration_nodes n ON n.id=a.node_id
		WHERE n.exploration_id=$1 AND a.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var node, asset int64
		if err := rows.Scan(&node, &asset); err != nil {
			return nil, err
		}
		out[node] = append(out[node], asset)
	}
	return out, rows.Err()
}
