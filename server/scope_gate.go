package server

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scope"
	"github.com/Autumn-27/artex/traffic"
)

const settingDefaultStrictScope = "default_strict_scope"

// TaskProxyInfo describes the proxy endpoint and strict-scope runtime state
// resolved for one task execution.
type TaskProxyInfo struct {
	ProxyAddr        string // strict mode -> TaskGate.ProxyAddr(); otherwise -> Manager.ProxyAddr()
	CACertPath       string // strict mode -> TaskGate.CACertPath(); otherwise -> Manager.ProxyCACert()
	StrictScope      bool   // true = enforce strict scope (disables WebFetch/Monitor/web_search/scope tools)
	TrafficRecording bool   // decoupled from CACertPath: true iff traffic_* tools are registered
}

// ScopeGateStatusDTO exposes read-only strict-scope compilation telemetry to the UI
// so operators immediately notice an empty allowlist or ignored legacy fuzzy_* rules.
type ScopeGateStatusDTO struct {
	AllowCount   int      `json:"allow_count"`
	BlockCount   int      `json:"block_count"`
	CompileNotes []string `json:"compile_notes,omitempty"`
	GateActive   bool     `json:"gate_active"`
}

// DefaultStrictScope returns the persisted global default for new tasks when
// strict_scope is omitted. Missing configuration falls back to (false, nil);
// real database errors are returned so callers abort task creation rather than
// silently downgrading to non-strict mode.
func (m *Manager) DefaultStrictScope() (bool, error) {
	if m == nil || m.pg == nil {
		return false, nil
	}
	v, ok, err := m.pg.GetSetting(settingDefaultStrictScope)
	if err != nil {
		return false, fmt.Errorf("read %s setting: %w", settingDefaultStrictScope, err)
	}
	if !ok {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true, nil
	default:
		return false, nil
	}
}

func (m *Manager) taskStrictScopeChecked(taskID int64) (bool, error) {
	if m == nil || taskID <= 0 {
		return false, nil
	}
	idStr := strconv.FormatInt(taskID, 10)
	m.mu.RLock()
	t := m.tasks[idStr]
	m.mu.RUnlock()
	if t != nil {
		return t.lifecycleSnapshot().StrictScope, nil
	}
	if m.assets == nil {
		return false, fmt.Errorf("task #%d not found: %w", taskID, sql.ErrNoRows)
	}
	return m.assets.TaskStrictScope(taskID)
}

// IsTaskStrictScope reports whether taskID enforces strict scope. On any lookup
// failure (including sql.ErrNoRows for a positive taskID), it returns true
// (fail-closed) so callers do not silently fall back to direct egress.
func (m *Manager) IsTaskStrictScope(taskID int64) bool {
	strict, err := m.taskStrictScopeChecked(taskID)
	if err != nil {
		return true
	}
	return strict
}

func (m *Manager) taskGateLock(taskID int64) *sync.Mutex {
	m.gateMu.Lock()
	defer m.gateMu.Unlock()
	if m.gateTaskMu == nil {
		m.gateTaskMu = map[int64]*sync.Mutex{}
	}
	mu := m.gateTaskMu[taskID]
	if mu == nil {
		mu = &sync.Mutex{}
		m.gateTaskMu[taskID] = mu
	}
	return mu
}

func (m *Manager) evictTaskAgents(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	m.serversMu.Lock()
	servers := make([]*Server, 0, len(m.servers))
	for s := range m.servers {
		servers = append(servers, s)
	}
	m.serversMu.Unlock()
	for _, s := range servers {
		s.invalidateTaskAgent(taskID)
	}
}

func (m *Manager) gateCADir() string {
	if m == nil {
		return ""
	}
	if m.traffic != nil {
		return m.traffic.CADir()
	}
	if strings.TrimSpace(m.dir) != "" {
		return filepath.Join(m.dir, "traffic", "_ca")
	}
	return ""
}

func (m *Manager) gateUpstreamURL() *url.URL {
	if m == nil {
		return nil
	}
	if m.traffic != nil {
		return m.traffic.UpstreamURL()
	}
	raw := strings.TrimSpace(m.GlobalProxy())
	if raw == "" {
		return nil
	}
	u, err := traffic.ValidateProxyURL(raw)
	if err != nil {
		return nil
	}
	return u
}

func compileHostOrCIDRRule(id int64, source, rawNet, note string) (scope.Rule, error) {
	prefix, err := scope.NormalizeCIDR(rawNet, true)
	if err != nil {
		return scope.Rule{}, err
	}
	if (prefix.Addr().Is4() && prefix.Bits() == 32) || (prefix.Addr().Is6() && prefix.Bits() == 128) {
		return scope.Rule{
			ID:         id,
			Source:     source,
			Action:     scope.ActionAllow,
			Kind:       scope.KindExactIP,
			RawPattern: prefix.Addr().String(),
			Note:       strings.TrimSpace(note),
			IP:         prefix.Addr(),
		}, nil
	}
	return scope.Rule{
		ID:         id,
		Source:     source,
		Action:     scope.ActionAllow,
		Kind:       scope.KindCIDR,
		RawPattern: prefix.String(),
		Note:       strings.TrimSpace(note),
		Prefix:     prefix,
	}, nil
}

// compileTaskScopePolicyFromData compiles an immutable strict scope.Policy from
// raw DB rows. It filters strictly to source == "manual" for both task_scope
// and company_scope so agent/auto entries can never widen the proxy allowlist.
func compileTaskScopePolicyFromData(
	taskID int64,
	version uint64,
	globalBlocks []pgdb.AssetInterceptRule,
	taskBlocks []pgdb.AssetInterceptRule,
	taskAllows []pgdb.AssetInterceptRule,
	taskScopes []pgdb.TaskScope,
	companyScopes map[int64][]pgdb.ScopeRule,
) *scope.Policy {
	var (
		blocks []scope.Rule
		allows []scope.Rule
		notes  []string
	)
	for _, r := range globalBlocks {
		if !r.Enabled {
			continue
		}
		compiled, err := scope.ParseRule(r.ID, "global_block", scope.ActionBlock, scope.RuleKind(r.Kind), r.Pattern, r.Note)
		if err != nil {
			notes = append(notes, fmt.Sprintf("已跳过无效全局拦截规则 #%d [%s: %s]: %v", r.ID, r.Kind, r.Pattern, err))
			continue
		}
		blocks = append(blocks, compiled)
	}
	for _, r := range taskBlocks {
		if !r.Enabled {
			continue
		}
		compiled, err := scope.ParseRule(r.ID, "task_block", scope.ActionBlock, scope.RuleKind(r.Kind), r.Pattern, r.Note)
		if err != nil {
			notes = append(notes, fmt.Sprintf("已跳过无效任务拦截规则 #%d [%s: %s]: %v", r.ID, r.Kind, r.Pattern, err))
			continue
		}
		blocks = append(blocks, compiled)
	}
	for _, r := range taskAllows {
		if !r.Enabled {
			continue
		}
		kind := scope.RuleKind(r.Kind)
		if kind.IsFuzzy() {
			// Pass through so scope.CompilePolicy records the standardized strict-mode note and skips it.
			allows = append(allows, scope.Rule{
				ID:          r.ID,
				Source:      "task_allow",
				Action:      scope.ActionAllow,
				Kind:        kind,
				RawPattern:  strings.TrimSpace(r.Pattern),
				Note:        strings.TrimSpace(r.Note),
				LowerSubstr: strings.ToLower(strings.TrimSpace(r.Pattern)),
			})
			continue
		}
		compiled, err := scope.ParseRule(r.ID, "task_allow", scope.ActionAllow, kind, r.Pattern, r.Note)
		if err != nil {
			notes = append(notes, fmt.Sprintf("已跳过无效允许规则 #%d [%s: %s]: %v", r.ID, r.Kind, r.Pattern, err))
			continue
		}
		allows = append(allows, compiled)
	}
	for _, ts := range taskScopes {
		// Defense-in-depth: never trust auto/agent rows even if passed in.
		if ts.Source != "manual" {
			continue
		}
		switch ts.Kind {
		case "root_domain":
			dom, err := scope.NormalizeDomain(ts.Domain)
			if err != nil {
				notes = append(notes, fmt.Sprintf("已跳过无效人工根域范围 [%s]: %v", ts.Domain, err))
				continue
			}
			if scope.IsPublicSuffix(dom) {
				notes = append(notes, fmt.Sprintf("已跳过公共后缀根域范围 [%s]", ts.Domain))
				continue
			}
			allows = append(allows, scope.Rule{
				ID:          ts.ID,
				Source:      "task_scope_manual",
				Action:      scope.ActionAllow,
				Kind:        scope.KindSuffixDomain,
				RawPattern:  dom,
				Note:        strings.TrimSpace(ts.Reason),
				Domain:      dom,
				IncludeApex: true,
			})
		case "subdomain":
			compiled, err := scope.ParseRule(ts.ID, "task_scope_manual", scope.ActionAllow, scope.KindExactDomain, ts.Domain, ts.Reason)
			if err != nil {
				notes = append(notes, fmt.Sprintf("已跳过无效人工子域范围 [%s]: %v", ts.Domain, err))
				continue
			}
			allows = append(allows, compiled)
		case "ip", "cidr":
			compiled, err := compileHostOrCIDRRule(ts.ID, "task_scope_manual", ts.Net, ts.Reason)
			if err != nil {
				notes = append(notes, fmt.Sprintf("已跳过无效人工网段范围 [%s]: %v", ts.Net, err))
				continue
			}
			allows = append(allows, compiled)
		case "company":
			if ts.CompanyID == nil || *ts.CompanyID <= 0 {
				continue
			}
			cid := *ts.CompanyID
			label := ts.CompanyName
			if label == "" {
				label = fmt.Sprintf("#%d", cid)
			}
			for _, cs := range companyScopes[cid] {
				// Only operator-entered company scope rows widen strict task allowlists.
				if cs.Source != "manual" {
					continue
				}
				switch cs.Kind {
				case "domain":
					dom, err := scope.NormalizeDomain(cs.Domain)
					if err != nil {
						notes = append(notes, fmt.Sprintf("已跳过企业 %s 无效域名范围 [%s]: %v", label, cs.Domain, err))
						continue
					}
					if scope.IsPublicSuffix(dom) {
						notes = append(notes, fmt.Sprintf("已跳过企业 %s 公共后缀域名范围 [%s]", label, cs.Domain))
						continue
					}
					allows = append(allows, scope.Rule{
						ID:          cs.ID,
						Source:      "company_scope_manual",
						Action:      scope.ActionAllow,
						Kind:        scope.KindSuffixDomain,
						RawPattern:  dom,
						Note:        strings.TrimSpace(cs.Reason),
						Domain:      dom,
						IncludeApex: true,
					})
				case "ip", "cidr":
					compiled, err := compileHostOrCIDRRule(cs.ID, "company_scope_manual", cs.Net, cs.Reason)
					if err != nil {
						notes = append(notes, fmt.Sprintf("已跳过企业 %s 无效网段范围 [%s]: %v", label, cs.Net, err))
						continue
					}
					allows = append(allows, compiled)
				case "icp", "keyword":
					notes = append(notes, fmt.Sprintf("已跳过企业 %s 非网络白名单条目 [%s: %s]", label, cs.Kind, cs.Value))
				}
			}
		case "icp", "keyword":
			notes = append(notes, fmt.Sprintf("已跳过非网络白名单条目 [%s: %s]", ts.Kind, ts.Value))
		}
	}

	pol := scope.CompilePolicy(taskID, version, scope.Options{
		Strict:                  true,
		BlockPrivateUnlessAllow: true,
		BlockMetadataAlways:     true,
	}, blocks, allows)
	if len(notes) > 0 {
		pol.CompileNotes = append(pol.CompileNotes, notes...)
	}
	return pol
}

// CompileTaskScopePolicy reads global blocks, task intercept rules, manual
// task_scope rows, and manual company_scope rows for taskID and compiles an
// immutable strict scope.Policy snapshot.
func (m *Manager) CompileTaskScopePolicy(taskID int64) (*scope.Policy, error) {
	if m == nil || m.pg == nil || m.assets == nil {
		return nil, fmt.Errorf("database unavailable for compiling task scope policy")
	}
	globalBlocks, err := m.pg.ListAssetInterceptRules()
	if err != nil {
		return nil, fmt.Errorf("load global intercept rules: %w", err)
	}
	taskBlocks, taskAllows, err := m.assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return nil, fmt.Errorf("load task #%d intercept rules: %w", taskID, err)
	}
	manualScopes, err := m.assets.ListManualTaskScope(taskID)
	if err != nil {
		return nil, fmt.Errorf("load task #%d manual scope: %w", taskID, err)
	}
	companyScopes := map[int64][]pgdb.ScopeRule{}
	cs := m.pg.Companies()
	for _, ts := range manualScopes {
		if ts.Kind != "company" || ts.CompanyID == nil || *ts.CompanyID <= 0 {
			continue
		}
		cid := *ts.CompanyID
		if _, loaded := companyScopes[cid]; loaded {
			continue
		}
		rows, err := cs.GetManualScope(cid)
		if err != nil {
			return nil, fmt.Errorf("load company #%d manual scope: %w", cid, err)
		}
		companyScopes[cid] = rows
	}
	return compileTaskScopePolicyFromData(taskID, m.gateVer.Add(1), globalBlocks, taskBlocks, taskAllows, manualScopes, companyScopes), nil
}

func (m *Manager) compileTaskScopePolicy(taskID int64) (*scope.Policy, error) {
	if m != nil && m.compilePolicyHook != nil {
		return m.compilePolicyHook(taskID)
	}
	return m.CompileTaskScopePolicy(taskID)
}

// EnsureTaskGate lazily starts (or reuses) the isolated loopback TaskGate for
// a strict-scope task. Start/refresh/close operations are serialized per taskID.
// Any initialization or policy-compilation error is returned to callers so
// strict mode fails closed instead of falling back.
func (m *Manager) EnsureTaskGate(taskID int64) (*traffic.TaskGate, error) {
	if m == nil || taskID <= 0 {
		return nil, fmt.Errorf("invalid task id %d for TaskGate", taskID)
	}
	tmu := m.taskGateLock(taskID)
	tmu.Lock()
	defer tmu.Unlock()

	m.serversMu.Lock()
	closing := m.closing
	m.serversMu.Unlock()
	if closing {
		return nil, fmt.Errorf("manager is closing")
	}

	m.gateMu.Lock()
	if g := m.gates[taskID]; g != nil {
		m.gateMu.Unlock()
		return g, nil
	}
	epoch := m.gatePolicyEpoch
	m.gateMu.Unlock()

	canCompile := m.compilePolicyHook != nil || (m.pg != nil && m.assets != nil)
	var pol *scope.Policy
	if canCompile {
		var err error
		pol, err = m.compileTaskScopePolicy(taskID)
		if err != nil {
			return nil, err
		}
	}

	g, err := traffic.OpenTaskGate(traffic.GateOptions{
		TaskID:        taskID,
		CADir:         m.gateCADir(),
		Recorder:      m.traffic,
		RecordEnabled: m.TrafficEnabled,
		Upstream:      m.gateUpstreamURL,
		InitialPolicy: pol,
	})
	if err != nil {
		return nil, err
	}

	for {
		m.serversMu.Lock()
		closing = m.closing
		m.serversMu.Unlock()
		if closing {
			_ = g.Close()
			return nil, fmt.Errorf("manager is closing")
		}

		m.gateMu.Lock()
		if m.gatePolicyEpoch == epoch {
			if m.gates == nil {
				m.gates = map[int64]*traffic.TaskGate{}
			}
			m.gates[taskID] = g
			m.gateMu.Unlock()
			break
		}
		epoch = m.gatePolicyEpoch
		m.gateMu.Unlock()

		// Global rules or company scopes mutated while the gate was starting;
		// recompile the latest policy before publishing the gate.
		if canCompile {
			freshPol, err := m.compileTaskScopePolicy(taskID)
			if err != nil {
				_ = g.Close()
				return nil, err
			}
			g.UpdatePolicy(freshPol)
		}
	}
	log.Printf("[scope-gate] task #%d 专属门禁代理已启动: %s (allow=%d, block=%d)",
		taskID, g.ProxyAddr(), len(g.Policy().AllowRules), len(g.Policy().BlockRules))
	return g, nil
}

// TaskGatePolicy returns the current compiled policy for taskID (from its live
// TaskGate if running, otherwise compiled on demand). Returns nil if unavailable.
func (m *Manager) TaskGatePolicy(taskID int64) *scope.Policy {
	if m == nil || taskID <= 0 {
		return nil
	}
	m.gateMu.Lock()
	g := m.gates[taskID]
	m.gateMu.Unlock()
	if g != nil {
		return g.Policy()
	}
	if m.pg != nil && m.assets != nil {
		if pol, err := m.CompileTaskScopePolicy(taskID); err == nil {
			return pol
		}
	}
	return nil
}

// ProxyInfoForTask resolves the egress proxy and strict-scope flags for taskID.
// When strict_scope is enabled, TaskGate creation failures return a non-nil
// error (fail-closed; callers must abort rather than dial directly).
func (m *Manager) ProxyInfoForTask(taskID int64) (TaskProxyInfo, error) {
	if m == nil {
		return TaskProxyInfo{}, nil
	}
	recording := m.traffic != nil && m.TrafficEnabled()
	if taskID <= 0 {
		return TaskProxyInfo{
			ProxyAddr:        m.ProxyAddr(),
			CACertPath:       m.ProxyCACert(),
			StrictScope:      false,
			TrafficRecording: recording,
		}, nil
	}
	strict, err := m.taskStrictScopeChecked(taskID)
	if err != nil {
		return TaskProxyInfo{}, fmt.Errorf("检查任务 #%d strict_scope 状态失败（fail-closed）: %w", taskID, err)
	}
	if !strict {
		return TaskProxyInfo{
			ProxyAddr:        m.ProxyAddr(),
			CACertPath:       m.ProxyCACert(),
			StrictScope:      false,
			TrafficRecording: recording,
		}, nil
	}
	g, err := m.EnsureTaskGate(taskID)
	if err != nil {
		return TaskProxyInfo{}, fmt.Errorf("启动任务 #%d 严格范围门禁代理失败: %w", taskID, err)
	}
	return TaskProxyInfo{
		ProxyAddr:        g.ProxyAddr(),
		CACertPath:       g.CACertPath(),
		StrictScope:      true,
		TrafficRecording: recording,
	}, nil
}

// RefreshTaskGatePolicy recompiles and atomically swaps the live policy of
// taskID's active TaskGate (no-op if no gate is currently running for taskID).
// On compile failure, the active gate switches to an empty fail-closed policy
// and the error is returned to the caller.
func (m *Manager) RefreshTaskGatePolicy(taskID int64) error {
	if m == nil || taskID <= 0 {
		return nil
	}
	tmu := m.taskGateLock(taskID)
	tmu.Lock()
	defer tmu.Unlock()

	m.gateMu.Lock()
	g := m.gates[taskID]
	m.gateMu.Unlock()
	if g == nil {
		return nil
	}
	pol, err := m.compileTaskScopePolicy(taskID)
	if err != nil {
		g.UpdatePolicy(nil)
		log.Printf("[scope-gate] task #%d 策略热刷新失败，已切为全拒绝（fail-closed）: %v", taskID, err)
		return err
	}
	g.UpdatePolicy(pol)
	log.Printf("[scope-gate] task #%d 策略已热刷新 (v%d, allow=%d, block=%d)",
		taskID, pol.Version, len(pol.AllowRules), len(pol.BlockRules))
	return nil
}

// RefreshAllTaskGatePolicies recompiles policies for every active TaskGate
// (called when global asset_intercept_rules or company scopes mutate) and
// advances the global policy change epoch so concurrent EnsureTaskGate startups
// recompile before registering.
func (m *Manager) RefreshAllTaskGatePolicies() error {
	if m == nil {
		return nil
	}
	m.gateMu.Lock()
	m.gatePolicyEpoch++
	ids := make([]int64, 0, len(m.gates))
	for id := range m.gates {
		ids = append(ids, id)
	}
	m.gateMu.Unlock()
	var errs []error
	for _, id := range ids {
		if err := m.RefreshTaskGatePolicy(id); err != nil {
			errs = append(errs, fmt.Errorf("task #%d: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

// CloseTaskGate stops and removes the active TaskGate for taskID (idempotent)
// and synchronously evicts cached task agents referencing that gate.
func (m *Manager) CloseTaskGate(taskID int64) {
	if m == nil || taskID <= 0 {
		return
	}
	tmu := m.taskGateLock(taskID)
	tmu.Lock()
	defer tmu.Unlock()

	m.gateMu.Lock()
	g := m.gates[taskID]
	delete(m.gates, taskID)
	m.gateMu.Unlock()
	if g != nil {
		_ = g.Close()
		log.Printf("[scope-gate] task #%d 门禁代理已关闭 (%s)", taskID, g.ProxyAddr())
	}
	m.evictTaskAgents(taskID)
}

// CloseAllTaskGates stops and clears every active TaskGate (called on Manager.Close).
func (m *Manager) CloseAllTaskGates() {
	if m == nil {
		return
	}
	m.gateMu.Lock()
	ids := make([]int64, 0, len(m.gates))
	for id := range m.gates {
		ids = append(ids, id)
	}
	m.gateMu.Unlock()
	for _, id := range ids {
		m.CloseTaskGate(id)
	}
}

// SetTaskStrictScope toggles tasks.strict_scope for a live task, updates the
// in-memory mirror, and starts or closes the task's dedicated TaskGate.
func (m *Manager) SetTaskStrictScope(taskID string, strict bool) (*Task, error) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	m.taskStateMu.Lock()
	if err := m.pg.SetTaskStrictScope(id, strict); err != nil {
		m.taskStateMu.Unlock()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	m.mu.RLock()
	t := m.tasks[taskID]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.StrictScope = strict
		})
	}
	m.taskStateMu.Unlock()

	// Unconditionally evict cached task agents before starting/refreshing/closing
	// the gate so a subsequent gate failure can never leave a stale bundle cached.
	m.evictTaskAgents(id)

	if strict {
		if _, err := m.EnsureTaskGate(id); err != nil {
			return t, err
		}
		if err := m.RefreshTaskGatePolicy(id); err != nil {
			return t, err
		}
	} else {
		m.CloseTaskGate(id)
	}
	return t, nil
}

// ScopeGateStatus builds the read-only compilation status summary for a strict task.
func (m *Manager) ScopeGateStatus(taskID int64) *ScopeGateStatusDTO {
	if m == nil || taskID <= 0 {
		return nil
	}
	m.gateMu.Lock()
	g := m.gates[taskID]
	m.gateMu.Unlock()
	var pol *scope.Policy
	if m.pg != nil && m.assets != nil {
		if compiled, err := m.CompileTaskScopePolicy(taskID); err == nil {
			pol = compiled
		}
	}
	if pol == nil && g != nil {
		pol = g.Policy()
	}
	if pol == nil {
		return nil
	}
	return &ScopeGateStatusDTO{
		AllowCount:   len(pol.AllowRules),
		BlockCount:   len(pol.BlockRules),
		CompileNotes: append([]string(nil), pol.CompileNotes...),
		GateActive:   g != nil,
	}
}

func hasSpace(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) >= 0
}

func formatRulePatternWithPort(r scope.Rule) string {
	portSuffix := ""
	if ps := r.Port.String(); ps != "" {
		portSuffix = ":" + ps
	}
	switch r.Kind {
	case scope.KindExactDomain:
		return r.Domain + portSuffix
	case scope.KindSuffixDomain:
		return "*." + r.Domain + portSuffix
	case scope.KindExactIP:
		if r.IP.Is6() && portSuffix != "" {
			return "[" + r.IP.String() + "]" + portSuffix
		}
		return r.IP.String() + portSuffix
	case scope.KindCIDR:
		if r.Prefix.Addr().Is6() && portSuffix != "" {
			return "[" + r.Prefix.String() + "]" + portSuffix
		}
		return r.Prefix.String() + portSuffix
	default:
		return r.RawPattern
	}
}

func looksLikeURLOrPathScope(raw string) bool {
	if strings.Contains(raw, "://") || strings.HasPrefix(raw, "//") {
		return true
	}
	if hasSpace(raw) {
		return false
	}
	if strings.ContainsAny(raw, "?#@\\") {
		return true
	}
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		// Allow genuine CIDR (and CIDR:port like 10.0.1.0/24:8080 or [2001:db8::/32]:8443),
		// reject domain/host paths such as example.com/admin.
		if _, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindCIDR, raw, ""); err == nil {
			return false
		}
		prefix := strings.TrimPrefix(raw[:slash], "[")
		if _, err := netip.ParseAddr(prefix); err == nil {
			return false // invalid CIDR (e.g. ::ffff:192.0.2.1/64 or 10.0.0.0/8), let CIDR validator report the exact error
		}
		return true
	}
	return false
}

// parseInitialManualScopes validates operator-supplied initial manual scopes on
// task creation, mapping host/net entries into source='manual' TaskScope rows
// and port-restricted or wildcard entries into exact/suffix allow rules so
// ports or paths are never silently stripped to widen authorization.
func parseInitialManualScopes(inputs []pgdb.ScopeInput) ([]pgdb.TaskScope, []pgdb.TaskInterceptRuleInput, error) {
	if len(inputs) == 0 {
		return nil, nil, nil
	}
	const reason = "任务创建时人工录入"
	scopes := make([]pgdb.TaskScope, 0, len(inputs))
	var allowRules []pgdb.TaskInterceptRuleInput
	for _, in := range inputs {
		raw := strings.TrimSpace(in.Value)
		if raw == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(in.Kind))
		if kind != "icp" && kind != "keyword" && looksLikeURLOrPathScope(raw) {
			return nil, nil, fmt.Errorf("范围条目 %q 不支持 URL 协议/路径/凭据（避免静默放大授权），请改填域名、IP、CIDR 或 host:port", raw)
		}
		switch kind {
		case "root_domain":
			dom, err := scope.NormalizeDomain(raw)
			if err != nil {
				return nil, nil, fmt.Errorf("无效根域 %q: %w", raw, err)
			}
			if scope.IsPublicSuffix(dom) {
				return nil, nil, fmt.Errorf("根域不能使用公共后缀或顶级域名 %q", raw)
			}
			scopes = append(scopes, pgdb.TaskScope{Kind: "root_domain", Domain: dom, Source: "manual", Reason: reason})
		case "subdomain":
			dom, err := scope.NormalizeDomain(raw)
			if err != nil {
				return nil, nil, fmt.Errorf("无效子域 %q: %w", raw, err)
			}
			scopes = append(scopes, pgdb.TaskScope{Kind: "subdomain", Domain: dom, Source: "manual", Reason: reason})
		case "cidr":
			rule, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindCIDR, raw, reason)
			if err != nil {
				return nil, nil, fmt.Errorf("无效网段 %q: %w", raw, err)
			}
			if !rule.Port.Any() {
				allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
					Enabled: true, Action: "allow", Kind: string(scope.KindCIDR), Pattern: formatRulePatternWithPort(rule), Note: reason,
				})
			} else {
				scopes = append(scopes, pgdb.TaskScope{Kind: "cidr", Net: rule.Prefix.String(), Source: "manual", Reason: reason})
			}
		case "ip":
			rule, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindExactIP, raw, reason)
			if err != nil {
				return nil, nil, fmt.Errorf("无效 IP %q: %w", raw, err)
			}
			if !rule.Port.Any() {
				allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
					Enabled: true, Action: "allow", Kind: string(scope.KindExactIP), Pattern: formatRulePatternWithPort(rule), Note: reason,
				})
			} else {
				bits := 32
				if rule.IP.Is6() {
					bits = 128
				}
				scopes = append(scopes, pgdb.TaskScope{Kind: "ip", Net: netip.PrefixFrom(rule.IP, bits).String(), Source: "manual", Reason: reason})
			}
		default:
			if kind == "" && !hasSpace(raw) {
				// 1. Wildcard suffix domain (with optional :port), e.g. *.svc.example.com:8443.
				if strings.HasPrefix(raw, "*.") {
					rule, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindSuffixDomain, raw, reason)
					if err != nil {
						return nil, nil, fmt.Errorf("范围条目 %q 无效: %w", raw, err)
					}
					allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
						Enabled: true, Action: "allow", Kind: string(scope.KindSuffixDomain), Pattern: formatRulePatternWithPort(rule), Note: reason,
					})
					continue
				}
				// 2. CIDR (with or without :port) — validate via scope.NormalizeCIDR BEFORE masking.
				if strings.Contains(raw, "/") {
					rule, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindCIDR, raw, reason)
					if err != nil {
						return nil, nil, fmt.Errorf("无效网段 %q: %w", raw, err)
					}
					if !rule.Port.Any() {
						allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
							Enabled: true, Action: "allow", Kind: string(scope.KindCIDR), Pattern: formatRulePatternWithPort(rule), Note: reason,
						})
					} else {
						scopes = append(scopes, pgdb.TaskScope{Kind: "cidr", Net: rule.Prefix.String(), Source: "manual", Reason: reason})
					}
					continue
				}
				// 3. Port-bearing IP / [IPv6]:port / domain:port -> exact port-restricted allow rule.
				if strings.HasPrefix(raw, "[") || strings.Count(raw, ":") == 1 {
					if rule, err := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindExactIP, raw, reason); err == nil {
						if !rule.Port.Any() {
							allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
								Enabled: true, Action: "allow", Kind: string(scope.KindExactIP), Pattern: formatRulePatternWithPort(rule), Note: reason,
							})
						} else {
							bits := 32
							if rule.IP.Is6() {
								bits = 128
							}
							scopes = append(scopes, pgdb.TaskScope{Kind: "ip", Net: netip.PrefixFrom(rule.IP, bits).String(), Source: "manual", Reason: reason})
						}
						continue
					}
					rule, derr := scope.ParseRule(0, "task_allow", scope.ActionAllow, scope.KindExactDomain, raw, reason)
					if derr != nil {
						return nil, nil, fmt.Errorf("范围条目 %q 无效: %w", raw, derr)
					}
					if !rule.Port.Any() {
						allowRules = append(allowRules, pgdb.TaskInterceptRuleInput{
							Enabled: true, Action: "allow", Kind: string(scope.KindExactDomain), Pattern: formatRulePatternWithPort(rule), Note: reason,
						})
						continue
					}
				}
			}
			parsed, err := pgdb.ParseScopeInput(in)
			if err != nil {
				return nil, nil, fmt.Errorf("范围条目 %q 无效: %w", raw, err)
			}
			switch parsed.Kind {
			case "domain":
				if scope.IsPublicSuffix(parsed.Domain) {
					return nil, nil, fmt.Errorf("范围域名不能使用公共后缀或顶级域名 %q", raw)
				}
				k := pgdb.ClassifyDomainScopeKind(parsed.Domain)
				scopes = append(scopes, pgdb.TaskScope{Kind: k, Domain: parsed.Domain, Source: "manual", Reason: reason})
			case "ip":
				addr, err := netip.ParsePrefix(parsed.Net)
				if err != nil {
					return nil, nil, fmt.Errorf("无效 IP %q: %w", raw, err)
				}
				scopes = append(scopes, pgdb.TaskScope{Kind: "ip", Net: addr.Masked().String(), Source: "manual", Reason: reason})
			case "cidr":
				prefix, err := scope.NormalizeCIDR(parsed.Net, true)
				if err != nil {
					return nil, nil, fmt.Errorf("无效网段 %q: %w", raw, err)
				}
				scopes = append(scopes, pgdb.TaskScope{Kind: "cidr", Net: prefix.String(), Source: "manual", Reason: reason})
			case "icp", "keyword":
				scopes = append(scopes, pgdb.TaskScope{Kind: parsed.Kind, Value: parsed.Value, Source: "manual", Reason: reason})
			}
		}
	}
	return scopes, allowRules, nil
}

// updateTaskStrictScope handles PUT /api/tasks/{id}/strict-scope (human-only API).
func (s *Server) updateTaskStrictScope(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		StrictScope *bool `json:"strict_scope"`
	}
	if err := decode(r, &req); err != nil || req.StrictScope == nil {
		writeErr(w, http.StatusBadRequest, "必须提供 strict_scope 布尔值")
		return
	}
	task, err := s.m.SetTaskStrictScope(taskID, *req.StrictScope)
	if id, e := strconv.ParseInt(taskID, 10, 64); e == nil && id > 0 {
		s.invalidateTaskAgent(id)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	dto := taskDTO(task, s.resolvedTaskStatus(task))
	if id, e := strconv.ParseInt(task.ID, 10, 64); e == nil && dto.StrictScope {
		dto.ScopeGateStatus = s.m.ScopeGateStatus(id)
	}
	writeJSON(w, http.StatusOK, dto)
}
