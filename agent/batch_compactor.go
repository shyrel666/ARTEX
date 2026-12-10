package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

const (
	batchKeepRecent             = 4
	batchHysteresisTokens       = 24000
	batchArchivedPrefix         = "[Old tool result archived:"
	normaMicroClearedMessage    = "[Old tool result content cleared]"
	callReasonAutoCompactDigest = "auto_compact_summary"
)

// batchCompactableTools extends norma's built-in compactable tool set with
// ARTEX's read-only heavy inspection tools and ExecuteExtraTool.
var batchCompactableTools = map[string]bool{
	// norma default compactable tools
	"Read":      true,
	"Bash":      true,
	"Grep":      true,
	"Glob":      true,
	"WebFetch":  true,
	"WebSearch": true,
	"web_search": true,
	"Edit":      true,
	"Write":     true,
	// ARTEX read-only heavy tools
	"traffic_get":              true,
	"traffic_blob":             true,
	"get_worker_trace":         true,
	"search_all_worker_traces": true,
	"node_detail":              true,
	"list_assets":              true,
	"list_findings":            true,
	"ExecuteExtraTool":         true,
}

// artexBatchCompactor is a zero-norma-intrusion decorator around compaction.Compactor:
//   - Shields inner's per-turn sliding-window MicroCompact (which fires every turn
//     above 60% window and invalidates prompt caches on every round);
//   - Performs hysteresis-gated batch archival (>= 24,000 pending tokens outside
//     keepRecent=4) into 1-line handles preserving <persisted-output> paths + key inputs;
//   - Delegates 100% of IsOverflow, 413 Reactive, AutoCompact summarization, and
//     reinjectSkills to inner, tagging summary calls with call_reason="auto_compact_summary".
type artexBatchCompactor struct {
	cfg   compaction.Config
	inner *compaction.Compactor
}

var _ harness.Compactor = (*artexBatchCompactor)(nil)

func normalizeCompactionCfg(cfg compaction.Config) compaction.Config {
	if cfg.ContextWindow == 0 {
		cfg.ContextWindow = 200000
	}
	if cfg.MaxOutputTokens == 0 {
		cfg.MaxOutputTokens = 8000
	}
	if cfg.KeepRecent == 0 {
		cfg.KeepRecent = 8
	}
	return cfg
}

func newArtexBatchCompactor(cfg compaction.Config, prov llm.Provider, maxOutputTokens int, nonStreaming bool) *artexBatchCompactor {
	var baseSummarizer compaction.Summarizer
	if prov != nil {
		baseSummarizer = compaction.ProviderSummarizer(prov, maxOutputTokens, nonStreaming)
	}
	return newArtexBatchCompactorWithSummarizer(cfg, baseSummarizer)
}

func newArtexBatchCompactorWithSummarizer(cfg compaction.Config, summarize compaction.Summarizer) *artexBatchCompactor {
	normCfg := normalizeCompactionCfg(cfg)
	var wrapped compaction.Summarizer
	if summarize != nil {
		wrapped = func(ctx context.Context, msgs []llm.Message) (string, error) {
			ctx = llmrec.WithCallReason(ctx, callReasonAutoCompactDigest)
			return summarize(ctx, msgs)
		}
	}
	return &artexBatchCompactor{
		cfg:   normCfg,
		inner: compaction.New(normCfg, wrapped),
	}
}

// applyBatchCompactor installs artexBatchCompactor onto opts.Compactor and clears
// opts.Compaction whenever noa has NOT already taken over opts.Compactor.
func applyBatchCompactor(opts *agentcore.Options) {
	if opts == nil || opts.Compactor != nil || opts.Compaction == nil {
		return
	}
	opts.Compactor = newArtexBatchCompactor(*opts.Compaction, opts.Provider, opts.MaxTokens, opts.NonStreaming)
	opts.Compaction = nil
}

// --- threshold math (mirrors norma/compaction 1:1) ---

func (bc *artexBatchCompactor) reservedForSummary() int {
	r := bc.cfg.MaxOutputTokens
	if r > 20000 || r == 0 {
		r = 20000
	}
	return r
}

func (bc *artexBatchCompactor) effectiveWindow() int {
	return bc.cfg.ContextWindow - bc.reservedForSummary()
}

func (bc *artexBatchCompactor) buffer() int {
	switch ew := bc.effectiveWindow(); {
	case ew >= 800000:
		return 50000
	case ew >= 400000:
		return 30000
	default:
		return 13000
	}
}

func (bc *artexBatchCompactor) autoThreshold() int {
	return bc.effectiveWindow() - bc.buffer()
}

func (bc *artexBatchCompactor) maxTurnGrowth() int {
	return bc.reservedForSummary() + 15000
}

func (bc *artexBatchCompactor) predictiveOver(tok int) bool {
	return tok+bc.maxTurnGrowth() > bc.effectiveWindow()
}

func (bc *artexBatchCompactor) count(msgs []llm.Message, lastInputTokens int) int {
	if lastInputTokens > 0 {
		return lastInputTokens
	}
	return compaction.EstimateTokens(llm.MessagesForAPI(msgs)) * 4 / 3
}

func (bc *artexBatchCompactor) IsOverflow(err error) bool {
	return bc.inner.IsOverflow(err)
}

func (bc *artexBatchCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	return bc.inner.Reactive(ctx, msgs)
}

func (bc *artexBatchCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	if bc.cfg.ContextWindow <= 0 {
		return msgs
	}
	tok := bc.count(msgs, lastInputTokens)
	needAutoBefore := tok >= bc.autoThreshold() || bc.predictiveOver(tok)

	pendingTok, clearMeta := bc.collectBatchCandidates(msgs)
	changed := false
	if len(clearMeta) > 0 && (pendingTok >= batchHysteresisTokens || (needAutoBefore && pendingTok > 0)) {
		if archived, ok := bc.batchArchive(msgs, clearMeta); ok {
			msgs = archived
			changed = true
			tok = bc.count(msgs, 0)
		}
	}

	// Only delegate to inner.Pre when total tokens still breach autoThreshold /
	// predictiveOver after batch archival, preserving native AutoCompact +
	// reinjectSkills while completely shielding inner's sliding-window MicroCompact.
	if tok >= bc.autoThreshold() || bc.predictiveOver(tok) {
		gateTok := lastInputTokens
		if changed {
			gateTok = 0
		}
		msgs = bc.inner.Pre(ctx, msgs, gateTok)
	}
	return msgs
}

type compactToolMeta struct {
	id    string
	name  string
	input json.RawMessage
}

func (bc *artexBatchCompactor) collectBatchCandidates(msgs []llm.Message) (int, map[string]compactToolMeta) {
	start := llm.LastBoundaryIndex(msgs) + 1
	if start < 0 || start >= len(msgs) {
		return 0, nil
	}
	var ordered []compactToolMeta
	for i := start; i < len(msgs); i++ {
		for _, b := range msgs[i].Content {
			if b.Type == llm.BlockToolUse && batchCompactableTools[b.Name] {
				ordered = append(ordered, compactToolMeta{
					id:    b.ID,
					name:  b.Name,
					input: b.Input,
				})
			}
		}
	}
	if len(ordered) <= batchKeepRecent {
		return 0, nil
	}
	older := ordered[:len(ordered)-batchKeepRecent]
	clearMeta := make(map[string]compactToolMeta, len(older))
	for _, m := range older {
		clearMeta[m.id] = m
	}

	pendingTokens := 0
	for i := start; i < len(msgs); i++ {
		for _, b := range msgs[i].Content {
			if b.Type != llm.BlockToolResult {
				continue
			}
			if _, ok := clearMeta[b.ToolUseID]; !ok || isBatchArchived(b.Content) {
				continue
			}
			est := compaction.EstimateTokens([]llm.Message{{Role: llm.RoleUser, Content: b.Content}})
			pendingTokens += est
		}
	}
	return pendingTokens, clearMeta
}

func (bc *artexBatchCompactor) batchArchive(msgs []llm.Message, clearMeta map[string]compactToolMeta) ([]llm.Message, bool) {
	start := llm.LastBoundaryIndex(msgs) + 1
	if start < 0 {
		start = 0
	}
	changed := false
	out := append([]llm.Message(nil), msgs...)
	for i := start; i < len(out); i++ {
		var nc []llm.ContentBlock
		for j, b := range out[i].Content {
			if b.Type != llm.BlockToolResult {
				continue
			}
			meta, ok := clearMeta[b.ToolUseID]
			if !ok || isBatchArchived(b.Content) {
				continue
			}
			rawText := blocksText(b.Content)
			handle := buildBatchArchiveHandle(meta.name, meta.input, rawText)
			// Skip replacing tiny outputs that are already no larger than the handle itself.
			if len(rawText) <= len(handle) {
				continue
			}
			if nc == nil {
				nc = append([]llm.ContentBlock(nil), out[i].Content...)
			}
			nc[j].Content = []llm.ContentBlock{llm.TextBlock(handle)}
			changed = true
		}
		if nc != nil {
			out[i].Content = nc
		}
	}
	if !changed {
		return msgs, false
	}
	return out, true
}

func isBatchArchived(blocks []llm.ContentBlock) bool {
	if len(blocks) != 1 || blocks[0].Type != llm.BlockText {
		return false
	}
	t := blocks[0].Text
	return t == normaMicroClearedMessage || strings.HasPrefix(t, batchArchivedPrefix)
}

func extractPersistedOutputPath(text string) string {
	const openTag = "<persisted-output>"
	const closeTag = "</persisted-output>"
	const savedMarker = "Full output saved to"

	start := strings.Index(text, openTag)
	if start < 0 {
		return ""
	}
	inner := text[start+len(openTag):]
	end := strings.Index(inner, closeTag)
	if end >= 0 {
		inner = inner[:end]
	}
	pos := strings.Index(inner, savedMarker)
	if pos < 0 {
		return ""
	}
	rest := inner[pos+len(savedMarker):]
	if cut := strings.Index(rest, " — "); cut >= 0 {
		rest = rest[:cut]
	}
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	return strings.TrimRight(strings.TrimSpace(rest), "]")
}

func buildBatchArchiveHandle(toolName string, rawInput json.RawMessage, resultText string) string {
	argSummary := summarizeToolKeyArgs(toolName, rawInput)
	callSig := toolName
	if argSummary != "" {
		callSig += "(" + argSummary + ")"
	}
	if savedPath := extractPersistedOutputPath(resultText); savedPath != "" {
		return fmt.Sprintf("%s %s — %d bytes; <persisted-output>Full output saved to %s</persisted-output>]",
			batchArchivedPrefix, callSig, len(resultText), savedPath)
	}
	return fmt.Sprintf("%s %s — %d bytes; re-query tool if needed]",
		batchArchivedPrefix, callSig, len(resultText))
}

var preferredToolArgKeys = map[string][]string{
	"Read":                     {"file_path", "offset", "limit"},
	"Edit":                     {"file_path"},
	"Write":                    {"file_path"},
	"Bash":                     {"command"},
	"Grep":                     {"pattern", "path"},
	"Glob":                     {"pattern", "path"},
	"WebFetch":                 {"url"},
	"WebSearch":                {"query"},
	"web_search":               {"query"},
	"traffic_get":              {"id", "section", "offset", "grep"},
	"traffic_blob":             {"hash", "offset"},
	"get_worker_trace":         {"intent_id", "query", "step_ids"},
	"search_all_worker_traces": {"query"},
	"node_detail":              {"id"},
	"list_assets":              {"ids", "type", "domain", "query"},
	"list_findings":            {"finding_id", "severity"},
	"ExecuteExtraTool":         {"tool_name"},
}

func summarizeToolKeyArgs(toolName string, rawInput json.RawMessage) string {
	if len(rawInput) == 0 {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal(rawInput, &obj); err != nil || len(obj) == 0 {
		return ""
	}
	keys := preferredToolArgKeys[toolName]
	if len(keys) == 0 {
		keys = make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > 2 {
			keys = keys[:2]
		}
	}
	var parts []string
	for _, k := range keys {
		v, ok := obj[k]
		if !ok || v == nil {
			continue
		}
		formatted := formatSingleLineArgVal(v, 72)
		if formatted == "" {
			continue
		}
		parts = append(parts, k+"="+formatted)
	}
	return strings.Join(parts, ", ")
}

func formatSingleLineArgVal(v any, maxRunes int) string {
	var s string
	switch val := v.(type) {
	case string:
		if val == "" {
			return ""
		}
		clean := strings.Join(strings.Fields(val), " ")
		if utf8.RuneCountInString(clean) > maxRunes {
			clean = string([]rune(clean)[:maxRunes]) + "…"
		}
		b, _ := json.Marshal(clean)
		s = string(b)
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return ""
		}
		s = strings.Join(strings.Fields(string(b)), " ")
		if utf8.RuneCountInString(s) > maxRunes {
			s = string([]rune(s)[:maxRunes]) + "…"
		}
	}
	return s
}
