// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey    taskCtxKey = 1
	taskEmitCtxKey    taskCtxKey = 2
	strictScopeCtxKey taskCtxKey = 3
)

// WithStrictScope tags ctx with whether the current task enforces strict scope.
func WithStrictScope(ctx context.Context, strict bool) context.Context {
	return context.WithValue(ctx, strictScopeCtxKey, strict)
}

// StrictScopeFromContext reports whether ctx belongs to a strict-scope task.
func StrictScopeFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(strictScopeCtxKey).(bool)
	return v
}

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

// TaskIDFrom returns the task associated with this tool call, if present.
func TaskIDFrom(ctx context.Context) string {
	id, _ := taskInfoFromCtx(ctx)
	return id
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
}

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

type reviewerOwner struct {
	fn Reviewer
}

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db             *db.DB
	mu             sync.RWMutex
	cached         []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools   map[string]bool // nil means not loaded yet
	pending        *pendingManager
	reviewer       Reviewer // nil = LLM fallback judge not wired
	reviewerOwners []*reviewerOwner
	baseReviewer   Reviewer
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.baseReviewer = r
	if len(i.reviewerOwners) == 0 {
		i.reviewer = r
	}
	i.mu.Unlock()
}

// BindReviewer installs a server-owned LLM fallback judge callback and returns an
// idempotent detach function that removes only this owner on server shutdown.
func (i *Interceptor) BindReviewer(r Reviewer) func() {
	if i == nil || r == nil {
		return func() {}
	}
	owner := &reviewerOwner{fn: r}
	i.mu.Lock()
	if len(i.reviewerOwners) == 0 {
		i.baseReviewer = i.reviewer
	}
	i.reviewerOwners = append(i.reviewerOwners, owner)
	i.reviewer = r
	i.mu.Unlock()
	return sync.OnceFunc(func() {
		i.mu.Lock()
		defer i.mu.Unlock()
		idx := -1
		for pos, item := range i.reviewerOwners {
			if item == owner {
				idx = pos
				break
			}
		}
		if idx < 0 {
			return
		}
		i.reviewerOwners = append(i.reviewerOwners[:idx], i.reviewerOwners[idx+1:]...)
		if len(i.reviewerOwners) > 0 {
			i.reviewer = i.reviewerOwners[len(i.reviewerOwners)-1].fn
		} else {
			i.reviewer = i.baseReviewer
		}
	})
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit", "Monitor", "ExecuteExtraTool",
}

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// NewStatic creates an in-memory Interceptor backed by fixed enabled tools and
// rules (no database required). Intended for deterministic rule evaluation and
// guard tests.
func NewStatic(enabledTools []string, rules []db.InterceptRule) (*Interceptor, error) {
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid intercept rule %d: %w", r.ID, err)
			}
			cr.re = re
		}
		compiled = append(compiled, cr)
	}
	enabled := make(map[string]bool, len(enabledTools))
	for _, name := range enabledTools {
		enabled[name] = true
	}
	return &Interceptor{
		cached:       compiled,
		enabledTools: enabled,
		pending:      newPendingManager(),
	}, nil
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next tool review will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return fmt.Errorf("invalid intercept rule %d: %w", r.ID, err)
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	names, err := i.GetEnabledTools()
	if err != nil {
		return err
	}
	enabled := make(map[string]bool, len(names))
	for _, name := range names {
		enabled[name] = true
	}
	i.cached, i.enabledTools = out, enabled
	return nil
}

func (i *Interceptor) policy() ([]compiledRule, map[string]bool, error) {
	i.mu.RLock()
	rules, enabled := i.cached, i.enabledTools
	i.mu.RUnlock()
	if enabled != nil {
		return rules, enabled, nil
	}

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			return nil, nil, err
		}
	}
	return i.cached, i.enabledTools, nil
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return nil, fmt.Errorf("invalid intercept tool settings: %w", err)
	}
	if names == nil {
		return nil, errors.New("invalid null intercept tool settings")
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	if tools == nil {
		tools = []string{}
	}
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "ask"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads fresh settings on each fallback judgement. Missing settings
// and legacy nonpositive timeouts use the built-in defaults.
func (i *Interceptor) judgeConfig() (JudgeConfig, error) {
	if i.db == nil {
		return JudgeConfig{}, nil
	}
	var loadErr error
	setting := func(key string) string {
		if loadErr != nil {
			return ""
		}
		val, _, err := i.db.GetSetting(key)
		if err != nil {
			loadErr = fmt.Errorf("read judge setting %s: %w", key, err)
		}
		return val
	}
	timeout := func(key string, def int) int {
		raw, present, err := i.db.GetSetting(key)
		if err != nil {
			loadErr = err
			return def
		}
		if !present {
			return def
		}
		return storedJudgeTimeout(raw, def)
	}
	enabled := setting(settingJudgeEnabled)
	c := JudgeConfig{
		Enabled:           enabled == "true" || enabled == "1",
		ProfileID:         int64(settingInt(setting(settingJudgeProfileID), 0)),
		TimeoutSeconds:    timeout(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        settingChoice(setting(settingJudgeFailAction), defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: timeout(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  settingChoice(setting(settingJudgeAskTimeoutAction), defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v := setting(settingJudgePrompt); strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	return c, loadErr
}

func storedJudgeTimeout(raw string, def int) int {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err == nil && seconds <= 0 {
		// Older releases saved omitted timeouts as zero and used the default
		// at runtime for any nonpositive value.
		return def
	}
	if err != nil || !ValidTimeoutSeconds(seconds) {
		// Return an invalid value the configuration editor can repair.
		return 0
	}
	return seconds
}

// Timeout values also fit the SQL INTEGER used by intercept_rules.
func ValidTimeoutSeconds(seconds int) bool {
	return seconds > 0 && int64(seconds) <= 1<<31-1
}

func settingInt(v string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func settingChoice(v, def string, allowed ...string) string {
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// ReadJudgeConfig reports storage failures to the configuration editor.
func (i *Interceptor) ReadJudgeConfig() (JudgeConfig, error) {
	return i.judgeConfig()
}

func (i *Interceptor) GetJudgeConfig() JudgeConfig {
	cfg, _ := i.judgeConfig()
	return cfg
}

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if c.TimeoutSeconds == 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds == 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	if !ValidTimeoutSeconds(c.TimeoutSeconds) || !ValidTimeoutSeconds(c.AskTimeoutSeconds) {
		return errors.New("审批超时秒数无效")
	}
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns a decision when enabled. A model failure falls back to the configured
// FailAction. Policy loading errors and cancellation are returned to the guard.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool, error) {
	return i.judge(ctx, tool, arguments, nil)
}

func (i *Interceptor) judge(ctx context.Context, tool string, arguments json.RawMessage, contextErr error) (Decision, bool, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, false, err
	}
	cfg, err := i.judgeConfig()
	if err != nil {
		return Decision{}, false, err
	}
	return i.judgeWithConfig(ctx, tool, arguments, cfg, contextErr)
}

func (i *Interceptor) judgeWithConfig(ctx context.Context, tool string, arguments json.RawMessage, cfg JudgeConfig, contextErr error) (Decision, bool, error) {
	if !cfg.Enabled {
		return Decision{}, false, nil
	}
	if !ValidTimeoutSeconds(cfg.TimeoutSeconds) || !ValidTimeoutSeconds(cfg.AskTimeoutSeconds) {
		return Decision{}, false, errors.New("审批超时配置无效")
	}
	var err error
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	var input ReviewInput
	if contextErr == nil {
		input, contextErr = BuildReviewInput(cctx, tool, arguments)
	}
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var modelInput []byte
	if contextErr != nil {
		// Incomplete current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "审查上下文不完整，需要人工确认：" + contextErr.Error()}
	} else if rv == nil {
		err = errors.New("模型审批不可用")
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err := ctx.Err(); err != nil {
		return Decision{}, false, err
	}
	if err == nil {
		err = cctx.Err()
	}
	if err != nil && out.Action != "deny" && out.Action != "ask" {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型审批失败，按失败策略处理: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "模型输出无法解析,按失败策略处理"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = "[模型] " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, "[模型]") {
		out.Message = "[模型] " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
		if contextErr != nil {
			out.TimeoutAction = "deny"
		}
	}
	return out, true, nil
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "放行"
	case "deny":
		return "拦截"
	case "ask":
		return "转人工审批"
	default:
		return action
	}
}

type ToolCall struct {
	Name  string
	Input json.RawMessage
	// EffectiveInput is set when the tool would inject configured defaults.
	EffectiveInput json.RawMessage
}

// Review applies the configured scope and rules to a tool call. Enabling a
// forwarding tool also enables review of its destination. Outer and inner
// rules still share the same priority order.
func (i *Interceptor) Review(ctx context.Context, call ToolCall, wrapper *ToolCall) (Decision, bool, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, false, err
	}
	rules, enabled, err := i.policy()
	if err != nil {
		return Decision{}, false, err
	}
	var calls []ToolCall
	wrapperEnabled := wrapper != nil && enabled[wrapper.Name]
	if enabled[call.Name] || wrapperEnabled {
		calls = append(calls, call)
	}
	if wrapperEnabled {
		calls = append(calls, *wrapper)
	}
	if len(calls) == 0 {
		return Decision{}, false, nil
	}
	inputs, err := parseToolInputs(calls)
	if err != nil {
		return Decision{Action: "deny", Message: err.Error()}, true, nil
	}
	for _, rule := range rules {
		if rule.Action == "allow" && rule.MatchTarget == "tool_input" {
			prepareGrantInputs(ctx, calls, inputs)
			break
		}
	}
	if dec, matched := matchParsedRules(rules, calls, inputs); matched {
		return dec, true, nil
	}
	if call.EffectiveInput != nil {
		// The effective input may contain private catalog defaults. A reviewer
		// cannot authorize values that must be hidden from its request.
		return i.judge(ctx, call.Name, nil, errConfiguredDefaultsHidden)
	}
	judgeInput := calls[0].Input
	if inputs[0].canonical != nil {
		judgeInput = inputs[0].canonical
	}
	return i.Judge(ctx, calls[0].Name, judgeInput)
}

var (
	errConfiguredDefaultsHidden = errors.New("有效参数包含已隐藏的配置默认值")

	// ErrInvalidToolInput indicates malformed JSON tool arguments.
	ErrInvalidToolInput = errors.New("工具输入不是有效 JSON，已拒绝执行")
	// ErrAmbiguousToolInput indicates duplicate or case-colliding JSON object keys
	// that case-insensitive Go decoders could resolve differently from exact lookup.
	ErrAmbiguousToolInput = errors.New("工具输入包含重复或大小写冲突的字段，已拒绝执行")
)

// ParseStrictJSON parses raw JSON tool input while rejecting malformed JSON,
// trailing tokens, and any object containing duplicate or case-folding colliding
// keys (matching encoding/json's strings.EqualFold struct-field resolution).
// It returns the decoded value tree and canonical JSON re-encoded from that
// same tree so review and execution observe identical inputs.
func ParseStrictJSON(raw json.RawMessage) (any, json.RawMessage, error) {
	if len(raw) > maxPolicyInput {
		return nil, nil, errors.New("工具参数超过拦截解析大小限制")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	value, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, ErrInvalidToolInput
	}
	canonical, err := marshalCanonicalJSON(value)
	if err != nil {
		return nil, nil, ErrInvalidToolInput
	}
	return value, canonical, nil
}

const maxPolicyInput = 8 << 20

func foldJSONKey(key string) string {
	return strings.Map(func(r rune) rune {
		smallest := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < smallest {
				smallest = next
			}
		}
		return smallest
	}, key)
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 256 {
		return nil, ErrInvalidToolInput
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidToolInput
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		keys := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, ErrInvalidToolInput
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, ErrInvalidToolInput
			}
			folded := foldJSONKey(key)
			if _, exists := keys[folded]; exists {
				return nil, ErrAmbiguousToolInput
			}
			keys[folded] = struct{}{}
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, ErrInvalidToolInput
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			item, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, ErrInvalidToolInput
		}
		return arr, nil
	default:
		return nil, ErrInvalidToolInput
	}
}

func marshalCanonicalJSON(value any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func parseToolInputs(calls []ToolCall) ([]parsedToolInput, error) {
	inputs := make([]parsedToolInput, len(calls))
	for n, call := range calls {
		var err error
		inputs[n], err = parseToolInput(call)
		if err != nil {
			return nil, err
		}
	}
	return inputs, nil
}

func matchRules(rules []compiledRule, calls []ToolCall) (Decision, bool) {
	inputs, err := parseToolInputs(calls)
	if err != nil {
		return Decision{Action: "deny", Message: err.Error()}, true
	}
	return matchParsedRules(rules, calls, inputs)
}

func matchParsedRules(rules []compiledRule, calls []ToolCall, inputs []parsedToolInput) (Decision, bool) {
	var manual *compiledRule
	var manualReason string
	for _, r := range rules {
		for n, call := range calls {
			if r.ToolScope != "" && r.ToolScope != call.Name {
				continue
			}
			match := ruleMatches(r, call.Name, inputs[n])
			if r.Action == "allow" && r.MatchTarget == "tool_input" {
				reason := ""
				switch {
				case r.ToolScope == "" && possibleInputGrant(r, call.Name, inputs[n]):
					reason = "输入放行规则尚未指定工具"
				case !match && possibleInputGrant(r, call.Name, inputs[n]):
					reason = "输入放行条件未覆盖实际工具参数"
				}
				if reason != "" {
					if manual == nil {
						manual, manualReason = &r, reason
					}
					continue
				}
			}
			if match {
				return ruleDecision(r), true
			}
		}
	}
	if manual != nil {
		d := ruleDecision(*manual)
		d.Action = "ask"
		d.Message = manualReason + "，需人工审批：" + manual.Name
		d.TimeoutEnabled, d.TimeoutSeconds, d.TimeoutAction = true, defaultJudgeAskTimeoutSecs, "deny"
		return d, true
	}
	return Decision{}, false
}

func ruleDecision(r compiledRule) Decision {
	msg := r.Message
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	configJSON, _ := json.Marshal(r.InterceptRule)
	return Decision{
		RuleName: r.Name, ConfigDigest: digestInput(configJSON), Action: r.Action, Message: msg,
		RuleID: r.ID, TimeoutEnabled: r.TimeoutEnabled, TimeoutSeconds: r.TimeoutSeconds, TimeoutAction: r.TimeoutAction,
	}
}

type parsedToolInput struct {
	beforeDefaults *parsedToolInput
	raw            string
	canonical      json.RawMessage
	parsed         bool
	value          any
	shellSend      *shellSendDecoded
	grantValue     any
	grantComplete  bool
}

// Detect an apparent grant from untrusted or incomplete input. The caller
// can continue evaluating restrictions and require review if none apply.
func possibleInputGrant(r compiledRule, toolName string, input parsedToolInput) bool {
	if input.beforeDefaults != nil && possibleInputGrant(r, toolName, *input.beforeDefaults) {
		return true
	}
	if len(r.MatchFields) == 0 {
		return ruleMatchesText(r, input.raw)
	}
	for _, field := range r.MatchFields {
		subjects, _ := decodedFieldSubjects(toolName, input, field)
		for _, s := range subjects {
			if ruleMatchesText(r, s) {
				return true
			}
		}
	}
	return false
}

func ruleMatches(r compiledRule, toolName string, input parsedToolInput) bool {
	switch r.MatchTarget {
	case "tool_name":
		return ruleMatchesText(r, toolName)
	case "tool_input":
		grant := r.Action == "allow"
		if input.beforeDefaults != nil {
			// An apparent input grant must not implicitly authorize added values.
			if grant {
				return false
			}
			if ruleMatches(r, toolName, *input.beforeDefaults) {
				return true
			}
		}
		if len(r.MatchFields) == 0 {
			if grant {
				return input.grantComplete && ruleMatchesText(r, input.raw)
			}
			if ruleMatchesText(r, input.raw) || (input.canonical != nil && ruleMatchesText(r, string(input.canonical))) {
				return true
			}
			if input.shellSend != nil {
				for _, s := range input.shellSend.transmitted {
					if ruleMatchesText(r, s) {
						return true
					}
				}
			}
			return matchesDecodedText(r, input.value)
		}
		if grant {
			input.value = input.grantValue
		}
		for _, field := range r.MatchFields {
			subjects, complete := decodedFieldSubjects(toolName, input, field)
			if grant && (!complete || len(subjects) == 0) {
				continue
			}
			all := true
			for _, subject := range subjects {
				match := ruleMatchesText(r, subject)
				if !grant && match {
					return true
				}
				all = all && match
			}
			if grant && all {
				return true
			}
		}
	}
	return false
}

func matchesDecodedText(r compiledRule, value any) bool {
	switch v := value.(type) {
	case string:
		return ruleMatchesText(r, v)
	case []any:
		for _, child := range v {
			if matchesDecodedText(r, child) {
				return true
			}
		}
	case map[string]any:
		for _, child := range v {
			if matchesDecodedText(r, child) {
				return true
			}
		}
	}
	return false
}

func ruleMatchesText(r compiledRule, subject string) bool {
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func parseToolInput(call ToolCall) (parsedToolInput, error) {
	if call.EffectiveInput != nil {
		before, err := parseToolInput(ToolCall{Name: call.Name, Input: call.Input})
		if err != nil {
			return parsedToolInput{}, err
		}
		after, err := parseToolInput(ToolCall{Name: call.Name, Input: call.EffectiveInput})
		if err != nil {
			return parsedToolInput{}, err
		}
		after.beforeDefaults = &before
		return after, nil
	}
	out := parsedToolInput{raw: string(call.Input)}
	value, canonical, err := ParseStrictJSON(call.Input)
	if err != nil {
		if call.Name == "shell_send" && errors.Is(err, ErrInvalidToolInput) {
			return parsedToolInput{}, errors.New("无法解析交互式终端输入")
		}
		return parsedToolInput{}, err
	}
	if canonical != nil {
		out.canonical = canonical
		out.parsed = true
		out.value = value
	}
	if call.Name == "shell_send" {
		decoded, err := decodeShellSend(canonical)
		if err != nil {
			return parsedToolInput{}, err
		}
		out.shellSend = decoded
	}
	return out, nil
}

func decodedFieldSubjects(toolName string, input parsedToolInput, field string) ([]string, bool) {
	field = strings.TrimSpace(field)
	if toolName == "shell_send" && input.shellSend != nil {
		switch {
		case strings.EqualFold(field, "transmitted"):
			return input.shellSend.transmitted, true
		case strings.EqualFold(field, "hex"):
			if input.shellSend.hex != "" {
				return []string{input.shellSend.hex}, true
			}
			return nil, false
		}
	}
	if field == "" || !input.parsed {
		return nil, false
	}
	var subjects []string
	complete := collectFieldStrings(input.value, strings.Split(field, "."), &subjects)
	return subjects, complete
}

// complete is false when any array member lacks a usable value for the path.
// Restrictive rules can match any value; a grant must cover the entire array.
func collectFieldStrings(value any, path []string, subjects *[]string) bool {
	if items, ok := value.([]any); ok {
		complete := len(items) != 0
		for _, child := range items {
			if !collectFieldStrings(child, path, subjects) {
				complete = false
			}
		}
		return complete
	}
	if len(path) > 0 {
		obj, _ := value.(map[string]any)
		for k, child := range obj {
			if strings.EqualFold(k, path[0]) {
				return collectFieldStrings(child, path[1:], subjects)
			}
		}
		return false
	}
	var s string
	switch v := value.(type) {
	case string:
		s = v
	case json.Number:
		s = v.String()
	case bool:
		s = strconv.FormatBool(v)
	default:
		return false
	}
	*subjects = append(*subjects, s)
	return true
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "拦截规则 [" + name + "] 禁止执行此工具"
	case "ask":
		return "拦截规则 [" + name + "] 要求用户审批，请等待"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	if i.db == nil {
		return
	}
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) (allowed bool) {
	if ctx.Err() != nil || i.db == nil || (dec.TimeoutEnabled && !ValidTimeoutSeconds(dec.TimeoutSeconds)) {
		return false
	}
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		return false
	}

	defer func() {
		if ctx.Err() != nil {
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "工作已取消")
			// An approval can win the DB update just as the call is cancelled.
			_ = i.db.MarkInterceptNotExecuted(pendingID)
			allowed = false
		} else if allowed {
			i.bindResult(ctx, pendingID, audit)
		}
	}()
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	saved, err := i.db.GetInterceptDetail(pendingID)
	if err != nil {
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "无法读取审批状态")
		return false
	}
	if ctx.Err() != nil || saved == nil {
		return false
	}
	if saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("工具 %s 请求审批 (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	var timeout <-chan time.Time
	if dec.TimeoutEnabled {
		timer := time.NewTimer(time.Duration(dec.TimeoutSeconds) * time.Second)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case allowed := <-ch:
		return allowed
	case <-timeout:
		if ctx.Err() != nil {
			return false
		}
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "审批超时，按超时策略处理")
		if err != nil {
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		return false
	}
}

var ErrAlreadyDecided = errors.New("审批已处理或不存在，请刷新记录")

// Decide resolves a pending request. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool) error {
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "人工拒绝执行"
	if allowed {
		action, reason = "allow", "人工允许执行"
	}
	resolved, err := i.db.ResolveIntercept(pendingID, status, action, reason)
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
