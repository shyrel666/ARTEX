package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const (
	maxAnthropicCacheBreakpoints  = 4
	anthropicLookbackBlocksMargin = 18
)

// extCacheUnsupported remembers endpoints that reject prompt-cache extension
// fields (cache_control / prompt_cache_key) across Provider instances within
// the process. Key format: "<format>|<normalizedBaseURL>|<model>".
var extCacheUnsupported sync.Map

// cacheTransport decorates an http.RoundTripper (placed BEFORE quotaAwareTransport
// and llmrec.Capture) to inject multi-breakpoint Anthropic cache_control and
// OpenAI / Responses sticky prompt_cache_key idempotently, with transparent
// in-memory rawBytes 400 fallback and cross-instance degradation memory.
type cacheTransport struct {
	base    http.RoundTripper
	format  llm.Format
	baseURL string
	model   string
}

func newCacheTransport(base http.RoundTripper, format llm.Format, baseURL, model string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &cacheTransport{
		base:    base,
		format:  format,
		baseURL: strings.TrimSpace(baseURL),
		model:   strings.TrimSpace(model),
	}
}

func (t *cacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.Method != http.MethodPost || req.Body == nil || req.URL == nil {
		return t.base.RoundTrip(req)
	}
	wireFormat, ok := detectCacheWireFormat(req.URL.Path, t.format)
	if !ok {
		return t.base.RoundTrip(req)
	}

	// Fast exit for OpenAI / Responses when no SessionID is attached on context:
	// nothing would be injected anyway, so leave the request body untouched.
	sid := strings.TrimSpace(transcript.SessionIDFrom(req.Context()))
	if (wireFormat == "openai" || wireFormat == "openai-responses") && sid == "" {
		return t.base.RoundTrip(req)
	}

	normBase := normalizeCacheBaseURL(req.URL, t.baseURL)
	// Fast exit when model is already known from Config and this endpoint was
	// previously flagged as rejecting cache extension fields.
	if t.model != "" && isExtCacheUnsupported(cacheUnsupportedKey(wireFormat, normBase, t.model)) {
		return t.base.RoundTrip(req)
	}

	// Read the outgoing body once into rawBytes so any 400 fallback reuses exact
	// in-memory bytes without ever calling req.GetBody a second time.
	rawBytes, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(rawBytes)) == 0 {
		return t.base.RoundTrip(cloneRequestWithBody(req, rawBytes))
	}

	rewrittenBytes, modelName, changed := rewriteRequestForCache(wireFormat, normBase, t.model, sid, rawBytes)
	if !changed {
		return t.base.RoundTrip(cloneRequestWithBody(req, rawBytes))
	}

	outReq := cloneRequestWithBody(req, rewrittenBytes)
	resp, err := t.base.RoundTrip(outReq)
	if err != nil || resp == nil {
		return resp, err
	}
	if resp.StatusCode != http.StatusBadRequest {
		return resp, nil
	}

	// Drain (bounded) and explicitly close the 400 body BEFORE retrying,
	// preventing unbounded memory growth and HTTP keep-alive connection leaks.
	const maxCacheErrBodyBytes = 1 << 20
	var (
		errBody     []byte
		overCapBody bool
	)
	if resp.Body != nil {
		errBody, _ = io.ReadAll(io.LimitReader(resp.Body, maxCacheErrBodyBytes+1))
		if len(errBody) > maxCacheErrBodyBytes {
			overCapBody = true
		}
	}
	inspectBody := errBody
	if overCapBody {
		inspectBody = errBody[:maxCacheErrBodyBytes]
	}
	if !isCacheFieldRejection(inspectBody) {
		if resp.Body != nil {
			if overCapBody {
				origBody := resp.Body
				resp.Body = struct {
					io.Reader
					io.Closer
				}{
					Reader: io.MultiReader(bytes.NewReader(errBody), origBody),
					Closer: origBody,
				}
			} else {
				_ = resp.Body.Close()
				resp.Body = io.NopCloser(bytes.NewReader(errBody))
				resp.ContentLength = int64(len(errBody))
			}
		}
		return resp, nil
	}
	if resp.Body != nil {
		if overCapBody {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		}
		_ = resp.Body.Close()
	}

	// Memorize unsupported endpoint and transparently resend once with untouched rawBytes.
	effModel := modelName
	if effModel == "" {
		effModel = t.model
	}
	markExtCacheUnsupported(cacheUnsupportedKey(wireFormat, normBase, effModel))
	cleanReq := cloneRequestWithBody(req, rawBytes)
	return t.base.RoundTrip(cleanReq)
}

func cloneRequestWithBody(req *http.Request, body []byte) *http.Request {
	cloned := req.Clone(req.Context())
	cloned.Body = io.NopCloser(bytes.NewReader(body))
	cloned.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	cloned.ContentLength = int64(len(body))
	cloned.TransferEncoding = nil
	return cloned
}

func detectCacheWireFormat(urlPath string, configured llm.Format) (string, bool) {
	p := strings.TrimRight(urlPath, "/")
	switch {
	case strings.HasSuffix(p, "/v1/messages") || (configured == llm.FormatAnthropic && strings.HasSuffix(p, "/messages")):
		return "anthropic", true
	case strings.HasSuffix(p, "/chat/completions"):
		return "openai", true
	case strings.HasSuffix(p, "/responses"):
		return "openai-responses", true
	default:
		return "", false
	}
}

func normalizeCacheBaseURL(reqURL *url.URL, configuredBase string) string {
	stripEndpointSuffix := func(s string) string {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		for _, suf := range []string{"/v1/messages", "/chat/completions", "/responses"} {
			if strings.HasSuffix(s, suf) {
				s = strings.TrimRight(strings.TrimSuffix(s, suf), "/")
				break
			}
		}
		return s
	}

	var u *url.URL
	if configuredBase != "" {
		if parsed, err := url.Parse(stripEndpointSuffix(configuredBase)); err == nil && parsed.Host != "" {
			u = parsed
		}
	}
	if u == nil && reqURL != nil {
		cp := *reqURL
		cp.Path = stripEndpointSuffix(cp.Path)
		cp.RawPath = ""
		cp.RawQuery = ""
		cp.Fragment = ""
		u = &cp
	}
	if u == nil {
		return stripEndpointSuffix(configuredBase)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostPort := host
	if strings.ContainsRune(host, ':') {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	basePath := stripEndpointSuffix(u.Path)
	return scheme + "://" + hostPort + basePath
}

func cacheUnsupportedKey(wireFormat, normBaseURL, model string) string {
	return wireFormat + "|" + normBaseURL + "|" + strings.TrimSpace(model)
}

func isExtCacheUnsupported(key string) bool {
	_, ok := extCacheUnsupported.Load(key)
	return ok
}

func markExtCacheUnsupported(key string) {
	extCacheUnsupported.Store(key, true)
}

func isCacheFieldRejection(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body))
	for _, marker := range []string{
		"cache_control",
		"prompt_cache_key",
		"unknown field",
		"unknown_field",
		"extra_forbidden",
		"extra inputs are not permitted",
		"unsupported_parameter",
		"unsupported parameter",
		"unrecognized request argument",
		"additional properties are not allowed",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func rewriteRequestForCache(wireFormat, normBase, fallbackModel, sessionID string, rawBytes []byte) ([]byte, string, bool) {
	dec := json.NewDecoder(bytes.NewReader(rawBytes))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return rawBytes, fallbackModel, false
	}

	modelName := fallbackModel
	if m, ok := doc["model"].(string); ok && strings.TrimSpace(m) != "" {
		modelName = strings.TrimSpace(m)
	}
	if isExtCacheUnsupported(cacheUnsupportedKey(wireFormat, normBase, modelName)) {
		return rawBytes, modelName, false
	}

	var changed bool
	switch wireFormat {
	case "anthropic":
		changed = injectAnthropicCacheBreakpoints(doc)
	case "openai", "openai-responses":
		changed = injectOpenAIPromptCacheKey(doc, sessionID)
	}
	if !changed {
		return rawBytes, modelName, false
	}
	rewritten, err := json.Marshal(doc)
	if err != nil {
		return rawBytes, modelName, false
	}
	return rewritten, modelName, true
}

func injectOpenAIPromptCacheKey(doc map[string]any, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	if existing, exists := doc["prompt_cache_key"]; exists && existing != nil {
		if s, ok := existing.(string); !ok || strings.TrimSpace(s) != "" {
			return false
		}
	}
	doc["prompt_cache_key"] = sessionID
	return true
}

func ephemeralCacheControl() map[string]any {
	return map[string]any{"type": "ephemeral"}
}

func hasCacheControl(obj map[string]any) bool {
	if obj == nil {
		return false
	}
	v, ok := obj["cache_control"]
	return ok && v != nil
}

func sliceHasAnyCacheControl(items []any) bool {
	for _, it := range items {
		if m, ok := it.(map[string]any); ok && hasCacheControl(m) {
			return true
		}
	}
	return false
}

func isEligibleAnthropicBlock(block map[string]any) bool {
	if block == nil {
		return false
	}
	typ, _ := block["type"].(string)
	if typ == "thinking" || typ == "redacted_thinking" {
		return false
	}
	if typ == "text" {
		txt, _ := block["text"].(string)
		if txt == "" {
			return false
		}
	}
	return true
}

// countExistingAnthropicBreakpoints tallies every cache_control already present
// across tools, system, and messages so upstream SDK upgrades that natively add
// breakpoints never collide or push total breakpoints above Anthropic's 4-limit.
func countExistingAnthropicBreakpoints(doc map[string]any) int {
	total := 0
	if tools, ok := doc["tools"].([]any); ok {
		for _, item := range tools {
			if m, ok := item.(map[string]any); ok && hasCacheControl(m) {
				total++
			}
		}
	}
	if sys, ok := doc["system"].([]any); ok {
		for _, item := range sys {
			if m, ok := item.(map[string]any); ok && hasCacheControl(m) {
				total++
			}
		}
	}
	if msgs, ok := doc["messages"].([]any); ok {
		for _, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if hasCacheControl(msg) {
				total++
			}
			if content, ok := msg["content"].([]any); ok {
				for _, blk := range content {
					if bm, ok := blk.(map[string]any); ok && hasCacheControl(bm) {
						total++
					}
				}
			}
		}
	}
	return total
}

func messageContentBlockCount(msg map[string]any) int {
	if msg == nil {
		return 0
	}
	switch c := msg["content"].(type) {
	case []any:
		return len(c)
	case string:
		if c != "" {
			return 1
		}
	}
	return 0
}

// ensureLastUserContentBlock returns the last eligible ContentBlock map of a
// role=="user" message (promoting string content to a 1-element text block array
// only when needed to attach cache_control).
func ensureLastUserContentBlock(msg map[string]any) map[string]any {
	if msg == nil {
		return nil
	}
	switch c := msg["content"].(type) {
	case []any:
		for i := len(c) - 1; i >= 0; i-- {
			if bm, ok := c[i].(map[string]any); ok && isEligibleAnthropicBlock(bm) {
				return bm
			}
		}
	case string:
		if c == "" {
			return nil
		}
		blk := map[string]any{"type": "text", "text": c}
		msg["content"] = []any{blk}
		return blk
	}
	return nil
}

func peekLastUserHasCacheControl(msg map[string]any) bool {
	if msg == nil {
		return false
	}
	if hasCacheControl(msg) {
		return true
	}
	if c, ok := msg["content"].([]any); ok {
		for i := len(c) - 1; i >= 0; i-- {
			if bm, ok := c[i].(map[string]any); ok && isEligibleAnthropicBlock(bm) {
				return hasCacheControl(bm)
			}
		}
	}
	return false
}

func injectAnthropicCacheBreakpoints(doc map[string]any) bool {
	total := countExistingAnthropicBreakpoints(doc)
	if total >= maxAnthropicCacheBreakpoints {
		return false
	}
	changed := false

	// 1. tools[last]
	if tools, ok := doc["tools"].([]any); ok && len(tools) > 0 && total < maxAnthropicCacheBreakpoints {
		if lastTool, ok := tools[len(tools)-1].(map[string]any); ok && !hasCacheControl(lastTool) {
			lastTool["cache_control"] = ephemeralCacheControl()
			total++
			changed = true
		}
	}

	// 2. system static block (system[0] — skipped idempotently when norma's
	// buildAnthropicSystem or upstream SDK already populated any system cache_control).
	if total < maxAnthropicCacheBreakpoints {
		switch sys := doc["system"].(type) {
		case []any:
			if len(sys) > 0 && !sliceHasAnyCacheControl(sys) {
				if firstBlk, ok := sys[0].(map[string]any); ok && isEligibleAnthropicBlock(firstBlk) {
					firstBlk["cache_control"] = ephemeralCacheControl()
					total++
					changed = true
				}
			}
		case string:
			if sys != "" {
				doc["system"] = []any{map[string]any{
					"type":          "text",
					"text":          sys,
					"cache_control": ephemeralCacheControl(),
				}}
				total++
				changed = true
			}
		}
	}

	// 3. Rolling user message anchor: last role=="user" message's final ContentBlock
	// (active from turn 1 to avoid 2.25x uncached+rewrite double billing on turn 2).
	msgs, _ := doc["messages"].([]any)
	var userIndices []int
	for i, item := range msgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		if role == "user" && messageContentBlockCount(msg) > 0 {
			userIndices = append(userIndices, i)
		}
	}
	if len(userIndices) == 0 || total >= maxAnthropicCacheBreakpoints {
		return changed
	}

	lastUserIdx := userIndices[len(userIndices)-1]
	lastUserMsg, _ := msgs[lastUserIdx].(map[string]any)
	if !peekLastUserHasCacheControl(lastUserMsg) {
		if blk := ensureLastUserContentBlock(lastUserMsg); blk != nil && !hasCacheControl(blk) {
			blk["cache_control"] = ephemeralCacheControl()
			total++
			changed = true
		}
	}

	// 4. Secondary user anchor: only when >= 2 user messages exist, the span of
	// ContentBlocks after prevUser's anchor up to lastUser's anchor exceeds 18
	// (guarding Anthropic's 20-block lookback limit), and budget (< 4) remains.
	if len(userIndices) >= 2 && total < maxAnthropicCacheBreakpoints {
		prevUserIdx := userIndices[len(userIndices)-2]
		spanBlocks := 0
		for k := prevUserIdx + 1; k <= lastUserIdx; k++ {
			if m, ok := msgs[k].(map[string]any); ok {
				spanBlocks += messageContentBlockCount(m)
			}
		}
		if spanBlocks > anthropicLookbackBlocksMargin {
			prevUserMsg, _ := msgs[prevUserIdx].(map[string]any)
			if !peekLastUserHasCacheControl(prevUserMsg) {
				if blk := ensureLastUserContentBlock(prevUserMsg); blk != nil && !hasCacheControl(blk) {
					blk["cache_control"] = ephemeralCacheControl()
					total++
					changed = true
				}
			}
		}
	}

	return changed
}
