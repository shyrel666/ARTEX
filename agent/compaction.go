package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), with a cooldown between
// runs. The commit verifies that generated bodies still describe their members.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov           llm.Provider
	model          string
	taskID         string
	params         coldParams
	n, m           int           // minor / major thresholds (§7 N=20, M=8)
	cooldown       time.Duration // min gap between compactions per task (§7 60s)
	maxDur         time.Duration // hard cap on one background compaction
	beginOperation func() func()

	mu               sync.Mutex
	running          map[int64]bool
	lastRun          map[int64]time.Time
	ineligibleLogged map[int64]bool
}

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov:             prov,
		model:            model,
		params:           defaultColdParams(),
		n:                20,
		m:                8,
		cooldown:         60 * time.Second,
		maxDur:           5 * time.Minute,
		running:          map[int64]bool{},
		lastRun:          map[int64]time.Time{},
		ineligibleLogged: map[int64]bool{},
	}
}

// SetTaskOperation wires the owning task's operation drain. A nil release
// means the task is no longer admitting work.
func (c *Compactor) SetTaskOperation(begin func() func()) {
	c.beginOperation = begin
}

// SetTaskID binds the owning task registry id so background compaction LLM calls
// always attribute usage to the exact task even when exploration id != task id.
func (c *Compactor) SetTaskID(taskID string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.taskID = strings.TrimSpace(taskID)
	c.mu.Unlock()
}

func (c *Compactor) taskIDValue() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.taskID
}

func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil || ctx.Err() != nil {
		return
	}
	clock := taskClockFrom(ctx)
	if clock.Final {
		return
	}
	state, err := c.maintain(ctx, ts)
	if err != nil {
		c.reportDBError(ctx, ts.ID(), "maintain", err)
		return
	}
	needMajor := state.active >= c.m || state.incompatible
	if !needMajor && state.uncompressed < c.n {
		return
	}
	release := func() {}
	if c.beginOperation != nil {
		release = c.beginOperation()
		if release == nil {
			return
		}
	}
	if !c.tryStart(ts.ID()) {
		release()
		return
	}
	go func() {
		defer release()
		defer c.finish(ts.ID())
		deadline := time.Now().Add(c.maxDur)
		if clock.DeadlineUnix > 0 && time.Unix(clock.DeadlineUnix, 0).Before(deadline) {
			deadline = time.Unix(clock.DeadlineUnix, 0)
		}
		bg, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if tid := c.taskIDValue(); tid != "" {
			bg = llmrec.WithTaskID(bg, tid)
		}
		bg = llmrec.WithWorker(bg, "compactor")
		bg = llmrec.WithCallReason(bg, llmrec.CallReasonColdDigest)
		if active := c.compact(bg, ts, needMajor); !needMajor && active >= c.m {
			// Minor compaction can push the segment count over the major threshold.
			c.compact(bg, ts, true)
		}
	}()
}

func (c *Compactor) reportDBError(ctx context.Context, expID int64, phase string, err error) {
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, db.ErrDigestTaskIneligible) {
		c.mu.Lock()
		logged := c.ineligibleLogged[expID]
		c.ineligibleLogged[expID] = true
		c.mu.Unlock()
		if !logged {
			log.Printf("[compaction] %s exp=%d skipped: persisted task is ineligible for compaction", phase, expID)
		}
		return
	}
	if !errors.Is(err, db.ErrDigestStale) {
		log.Printf("[compaction] %s exp=%d: %v", phase, expID, err)
	}
}

type compactionView struct {
	db.DigestSnapshot
	graph   *coldGraph
	nodes   map[int64]*db.Node
	active  []*db.Node
	covers  map[int64][]int64
	covered map[int64]bool
}

func newCompactionView(snapshot db.DigestSnapshot) compactionView {
	view := compactionView{
		DigestSnapshot: snapshot,
		nodes:          make(map[int64]*db.Node, len(snapshot.Nodes)),
		covers:         map[int64][]int64{},
		covered:        map[int64]bool{},
	}
	nodes := make([]cgNode, 0, len(snapshot.Nodes))
	for _, n := range snapshot.Nodes {
		nodes = append(nodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		view.nodes[n.ID] = n
		if n.Kind == db.KindDigest && n.State == db.StateDigestActive {
			view.active = append(view.active, n)
			view.covers[n.ID] = nil
		}
	}
	edges := make([]cgEdge, 0, len(snapshot.Edges))
	for _, e := range snapshot.Edges {
		edges = append(edges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
		if _, active := view.covers[e.From]; active && e.Rel == db.RelCovers {
			view.covers[e.From] = append(view.covers[e.From], e.To)
			view.covered[e.To] = true
		}
	}
	for _, members := range view.covers {
		slices.Sort(members)
	}
	view.graph = newColdGraph(nodes, edges)
	return view
}

type maintainState struct {
	uncompressed int
	active       int
	incompatible bool
}

func (c *Compactor) maintain(ctx context.Context, ts *db.ExplorationStore) (maintainState, error) {
	if _, err := ts.BumpRound(ctx); err != nil {
		return maintainState{}, err
	}
	snapshot, err := ts.DigestSnapshot(ctx)
	if err != nil {
		return maintainState{}, err
	}
	view := newCompactionView(snapshot)
	cold := view.graph.structuralCold(view.graph.hotSet())
	ops := computeStampOps(cold, view.Stamps, view.Round)
	if err := ts.ApplyStampOps(ctx, toDBStampOps(ops)); err != nil {
		return maintainState{}, err
	}
	applyStampsInPlace(view.Stamps, ops)
	state := maintainState{
		active:       len(view.active),
		incompatible: hasIncompatibleActiveDigest(view),
	}
	for id := range view.graph.eligibleCold(cold, view.Stamps, view.Round, c.params) {
		if !view.covered[id] {
			state.uncompressed++
		}
	}
	return state, nil
}

// digestCompatible checks the writer format and whether the recorded members
// and anchors are still eligible. A superseded digest can outlive its covers
// edges and retain its members in the payload. Live covers are sorted by ID.
func digestCompatible(d *db.Node, members []int64, nodes map[int64]*db.Node) bool {
	if d == nil {
		return false
	}
	var refs db.DigestReferences
	if err := json.Unmarshal(d.Payload, &refs); err != nil || refs.FormatVersion != db.DigestFormatVersion {
		return false
	}
	payloadMembers := refs.Members()
	if len(payloadMembers) == 0 || (d.State == db.StateDigestActive && len(members) == 0) {
		return false
	}
	if len(members) > 0 {
		slices.Sort(payloadMembers)
		if !slices.Equal(members, payloadMembers) {
			return false
		}
	}
	for _, id := range payloadMembers {
		n := nodes[id]
		if n == nil || (n.Kind != db.KindIntent && n.Kind != db.KindFact) ||
			!compactionAnchor(cgNode{ID: n.ID, Kind: n.Kind, State: n.State}) {
			return false
		}
	}
	for _, id := range refs.AnchorIDs {
		n := nodes[id]
		if n == nil || !compactionAnchor(cgNode{ID: n.ID, Kind: n.Kind, State: n.State}) {
			return false
		}
	}
	return true
}

// LinkedDigestVisible checks a source digest against the nodes visible to its
// reader. covers must include every current covers edge, sorted by member ID.
func LinkedDigestVisible(d *db.Node, covers []int64, visible map[int64]*db.Node) bool {
	return d != nil && d.Kind == db.KindDigest &&
		(d.State == db.StateDigestActive || d.State == db.StateDigestSuperseded) &&
		digestCompatible(d, covers, visible)
}

// An unverifiable active digest triggers reconciliation even below the usual
// active-digest count threshold.
func hasIncompatibleActiveDigest(view compactionView) bool {
	for _, d := range view.active {
		if !digestCompatible(d, view.covers[d.ID], view.nodes) {
			return true
		}
	}
	return false
}

func (c *Compactor) blocks(view compactionView, major bool) map[string]block {
	cold := view.graph.structuralCold(view.graph.hotSet())
	eligible := view.graph.eligibleCold(cold, view.Stamps, view.Round, c.params)
	if !major {
		for id := range view.covered {
			delete(eligible, id)
		}
	}
	blocks := map[string]block{}
	for _, b := range view.graph.group(eligible, c.params) {
		blocks[blockSignature(b, view.Versions)] = b
	}
	return blocks
}

// Minor digests commit independently. A major replacement commits as one unit.
func (c *Compactor) compact(ctx context.Context, ts *db.ExplorationStore, major bool) int {
	snapshot, err := ts.DigestSnapshot(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[compaction] read exp=%d: %v", ts.ID(), err)
		}
		return 0
	}
	view := newCompactionView(snapshot)
	blocks := c.blocks(view, major)
	reused := map[string]bool{}
	var retire []int64
	if major {
		for _, d := range view.active {
			sig, _ := digestSigGen(d)
			b, desired := blocks[sig]
			members := view.covers[d.ID]
			if desired && !reused[sig] && slices.Equal(members, b.Members) && digestCompatible(d, members, view.nodes) {
				reused[sig] = true
			} else {
				retire = append(retire, d.ID)
			}
		}
	}
	signatures := slices.Collect(maps.Keys(blocks))
	sort.Slice(signatures, func(i, j int) bool { return blocks[signatures[i]].Members[0] < blocks[signatures[j]].Members[0] })
	var writes []db.DigestWrite
	inputs := map[string]string{}
	active := 0
	for _, sig := range signatures {
		if ctx.Err() != nil {
			return 0
		}
		if reused[sig] {
			continue
		}
		b := blocks[sig]
		input := buildCompressionInput(view.graph, b, view.nodes)
		if err := ts.CheckDigestEligibility(ctx); err != nil {
			c.reportDBError(ctx, ts.ID(), "eligibility", err)
			return 0
		}
		body, err := c.compress(ctx, input)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
			}
			if major {
				return 0
			}
			continue
		}
		write := db.DigestWrite{
			Payload: digestPayload(body, b, view.nodes, c.generationFor(b, view.active), sig),
			Members: b.Members,
		}
		if !major {
			// A later timeout must not discard completed, billable summaries.
			err := ts.CommitDigests(ctx, nil, []db.DigestWrite{write}, func(snapshot db.DigestSnapshot) bool {
				fresh := newCompactionView(snapshot)
				current, ok := c.blocks(fresh, false)[sig]
				active = len(fresh.active) + 1
				return ok && buildCompressionInput(fresh.graph, current, fresh.nodes) == input
			})
			if err != nil {
				c.reportDBError(ctx, ts.ID(), "commit", err)
				return 0
			}
			continue
		}
		inputs[sig] = input
		writes = append(writes, write)
	}
	if !major {
		return active
	}
	if err := ts.CommitDigests(ctx, retire, writes, func(snapshot db.DigestSnapshot) bool {
		fresh := newCompactionView(snapshot)
		current := c.blocks(fresh, true)
		if !maps.EqualFunc(view.covers, fresh.covers, slices.Equal) || len(blocks) != len(current) {
			return false
		}
		for sig := range blocks {
			if _, ok := current[sig]; !ok {
				return false
			}
		}
		for id := range view.covers {
			if fresh.Versions[id] != view.Versions[id] {
				return false
			}
		}
		for sig, input := range inputs {
			b, ok := current[sig]
			if !ok || buildCompressionInput(fresh.graph, b, fresh.nodes) != input {
				return false
			}
		}
		active = len(fresh.active) - len(retire) + len(writes)
		return true
	}); err != nil {
		c.reportDBError(ctx, ts.ID(), "commit", err)
		return 0
	}
	return active
}

// generationFor computes a digest's重摘代次 (§1): 1 for a fresh fold; for a major
// merge, max(generation) over the active digests that overlap this block's
// members, +1.
func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	return best + 1
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// --- helpers: db ↔ coldgraph ---

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// The version identifies bodies generated from an input rechecked by CommitDigests.
// Member IDs survive retirement, when the live covers edges are removed.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"format_version": db.DigestFormatVersion,
		"body":           body,
		"member_ids":     map[string]any{"facts": facts, "intents": intents},
		"anchor_ids":     b.Anchors,
		"generation":     generation,
		"signature":      signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var refs db.DigestReferences
	if err := json.Unmarshal(n.Payload, &refs); err != nil {
		return nil
	}
	return refs.Members()
}

// --- helpers: compression input + LLM (§4) ---

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + id + kind + state + confidence), the internal blood
// edges among members, and — for a §3.1 shared-parent group — the anchor parents
// as context ("共同父 #p"), which are NOT members.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("【成员节点（要压缩的）】：\n")
	for _, m := range b.Members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = n.State
		}
		line := fmt.Sprintf("- #%d [%s/%s] %s", m, kind, state, nodeSummary(n))
		if conf := nodeConfidence(n); conf != "" {
			line += fmt.Sprintf(" (confidence=%s)", conf)
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	// internal edges among members
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d 产出/派生→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sb.WriteString("\n【成员之间的血缘边（父→子）】：\n")
		sort.Strings(edgeLines)
		sb.WriteString(strings.Join(edgeLines, "\n"))
		sb.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n")
		for _, a := range b.Anchors {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, nodeSummary(n))
		}
	}
	return sb.String()
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on; thinking disabled (a pure summarization step).
func (c *Compactor) compress(ctx context.Context, input string) (string, error) {
	if tid := c.taskIDValue(); tid != "" && llmrec.TaskIDFrom(ctx) == "" {
		ctx = llmrec.WithTaskID(ctx, tid)
	}
	if llmrec.WorkerFrom(ctx) == "" {
		ctx = llmrec.WithWorker(ctx, "compactor")
	}
	ctx = llmrec.WithCallReason(ctx, llmrec.CallReasonColdDigest)
	req := llm.CompletionRequest{
		System:    []string{compressionSystemPrompt},
		Messages:  []llm.Message{llm.UserText(input)},
		MaxTokens: 1500,
		Thinking:  "disabled",
	}
	msg, _, _, err := c.prov.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		return "", fmt.Errorf("empty body from model")
	}
	return body, nil
}

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `你在压缩一组【彼此关联】的探索节点，产出一段综合结论(body)，供规划者快速掌握"这一片已经探明了什么"。

输入是一个连通子图：
- 节点：每条是一个意图或事实的 summary（一句话），带 id、类型(intent/fact)、state、confidence(若有)。
- 关系：节点之间的血缘边（A 派生自 B / A 产出 B），说明它们如何串联。
- 若节点间没有直接血缘边、但同属一个上游意图（会另给出该上游意图作为"共同父 #p"），则按"这个意图（#p）探到了什么"来综合它们——共同父只是上下文锚、不是要压缩的成员。

据此写一段 body：
1. 综合、不罗列：顺着关系把因果串起来（哪个事实催生哪个意图、哪条意图产出了哪个结论），讲成"这一片探索得出了什么"，不要把每条 summary 抄一遍。
2. 保留区分度：彼此不同的结论分别说清，别揉成一句笼统的话。
3. 保留证据强度：带 confidence 的结论标出 observed / inferred；inferred 的否定/存疑结论要点明它只是推断、可复核，别写成定论。
4. 带上 id：每条结论后标注来源节点 id（如"…（#12,#28）"），让规划者能按 id 还原原节点。
5. 正向陈述、只写输入里有的：不脑补、不引入输入中没有的判断。
6. 长度随内容自适应：结论少就短，多且互不相同就写够——但整体显著短于所有输入 summary 的总和。

只输出 body 正文本身。`
