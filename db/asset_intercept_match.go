package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/scope"
)

// 资产拦截规则的匹配/执行层。asset_intercept.go 只负责规则存储，这里负责把
// 「目标资产」的域名/IP/URL 与启用中的规则做匹配。供 agent 工具（add_intent、
// insert_assets）在下发意图 / 插入资产前调用，命中则拒绝。

// AssetInterceptKindLabel 返回 kind 的中文标签，用于给 agent 的说明消息。
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "域名(全等)"
	case "suffix_domain":
		return "子域通配"
	case "exact_ip":
		return "IP(全等)"
	case "exact_url":
		return "URL(全等)"
	case "fuzzy_domain":
		return "域名(模糊)"
	case "fuzzy_ip":
		return "IP(模糊)"
	case "fuzzy_url":
		return "URL(模糊)"
	case "cidr":
		return "CIDR 网段"
	}
	return kind
}

// Reason 返回一条可读的命中原因，形如：命中资产拦截规则 [域名(模糊): .gov.cn]（备注）。
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("命中资产拦截规则 [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += "（" + note + "）"
	}
	return s
}

// matchOne 判断单条启用规则是否命中给定的域名/IP/URL 候选串，返回命中的具体值。
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		compiled, err := scope.ParseRule(r.ID, "", scope.ActionBlock, scope.KindExactDomain, p, r.Note)
		if err != nil {
			want := DomainKey(p)
			for _, d := range domains {
				if want != "" && DomainKey(d) == want {
					return d, true
				}
			}
			return "", false
		}
		if !compiled.Port.Any() {
			for _, u := range urls {
				if t, uerr := scope.NormalizeURL(u); uerr == nil && !t.IP.IsValid() && t.Host == compiled.Domain && compiled.Port.Match(t.Port) {
					return u, true
				}
			}
			return "", false
		}
		for _, d := range domains {
			if DomainKey(d) == compiled.Domain {
				return d, true
			}
		}
	case "suffix_domain":
		compiled, err := scope.ParseRule(r.ID, "", scope.ActionBlock, scope.KindSuffixDomain, p, r.Note)
		if err != nil {
			return "", false
		}
		if !compiled.Port.Any() {
			for _, u := range urls {
				if t, uerr := scope.NormalizeURL(u); uerr == nil && !t.IP.IsValid() && scope.MatchSuffixDomain(t.Host, compiled.Domain, false) && compiled.Port.Match(t.Port) {
					return u, true
				}
			}
			return "", false
		}
		for _, d := range domains {
			if scope.MatchSuffixDomain(DomainKey(d), compiled.Domain, false) {
				return d, true
			}
		}
	case "exact_ip":
		compiled, err := scope.ParseRule(r.ID, "", scope.ActionBlock, scope.KindExactIP, p, r.Note)
		if err != nil {
			return "", false
		}
		if !compiled.Port.Any() {
			for _, u := range urls {
				if t, uerr := scope.NormalizeURL(u); uerr == nil && t.IP.IsValid() && t.IP == compiled.IP && compiled.Port.Match(t.Port) {
					return u, true
				}
			}
			return "", false
		}
		for _, ip := range ips {
			if addr, aerr := netip.ParseAddr(strings.TrimSpace(ip)); aerr == nil && addr.WithZone("").Unmap() == compiled.IP {
				return ip, true
			}
		}
	case "exact_url":
		want, _, err := ParseAssetGateURL(p)
		for _, u := range urls {
			if got, _, parseErr := ParseAssetGateURL(u); err == nil && parseErr == nil && want == got {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := strings.ToLower(p)
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		lp := strings.ToLower(p)
		for _, ip := range ips {
			if ip != "" && strings.Contains(strings.ToLower(ip), lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		compiled, err := scope.ParseRule(r.ID, "", scope.ActionBlock, scope.KindCIDR, p, r.Note)
		if err != nil {
			return "", false
		}
		if !compiled.Port.Any() {
			for _, u := range urls {
				if t, uerr := scope.NormalizeURL(u); uerr == nil && t.IP.IsValid() && compiled.Prefix.Contains(t.IP) && compiled.Port.Match(t.Port) {
					return u, true
				}
			}
			return "", false
		}
		for _, ip := range ips {
			if addr, aerr := netip.ParseAddr(strings.TrimSpace(ip)); aerr == nil && compiled.Prefix.Contains(addr.WithZone("").Unmap()) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules 返回第一条命中给定 域名/IP/URL 候选串的启用规则，及命中的具体值。
// 供 insert_assets 用原始输入（尚未落库的 assetInputItem）匹配。
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// NormalizeAssetWriteURL validates a URL for new service/endpoint writes and
// returns the persistence key (keeping trailing dots and IPv6 zone IDs so
// legacy assets deduplicate to the same row and distinct link-local interfaces
// do not collide) together with the normalized policy host.
func NormalizeAssetWriteURL(raw string) (storedURL, host string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("资产 URL 格式无效（须包含 http:// 或 https:// 协议与有效主机）")
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.Hostname() == "" {
		return "", "", fmt.Errorf("资产 URL 须为包含 http:// 或 https:// 协议的完整 URL")
	}
	_, host, err = ParseAssetGateURL(trimmed)
	if err != nil {
		return "", "", err
	}
	return normalizeURL(trimmed), host, nil
}

// ParseAssetGateURL extracts and normalizes the target used by asset policy.
// Accept host-only legacy values for matching and require a real host.
// The URL target preserves the address family and case-sensitive IPv6 zone.
// The host used by IP and CIDR rules strips the zone and unmaps IPv4.
func ParseAssetGateURL(raw string) (target, host string, err error) {
	target, host, _, err = parseAssetGateURL(raw)
	return
}

func parseAssetGateURL(raw string) (target, host, rawHost string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", fmt.Errorf("资产 URL 必须包含有效主机")
	}
	if strings.HasPrefix(raw, "//") {
		raw = "http:" + raw
	} else if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", "", fmt.Errorf("资产 URL 必须包含有效主机")
	}
	rawHost = strings.TrimSpace(u.Hostname())
	var targetHost string
	if addr, parseErr := netip.ParseAddr(rawHost); parseErr == nil {
		host = addr.WithZone("").Unmap().String()
		targetHost = addr.String()
	} else {
		host = DomainKey(rawHost)
		targetHost = host
	}
	if host == "" {
		return "", "", "", fmt.Errorf("资产 URL 必须包含有效主机")
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(targetHost, port)
	} else if strings.Contains(targetHost, ":") {
		u.Host = "[" + targetHost + "]"
	} else {
		u.Host = targetHost
	}
	return normalizeURL(u.String()), host, rawHost, nil
}

type assetRuleTargets struct {
	domains, ips, urls []string
}

func (t *assetRuleTargets) addHost(host string, keepRaw bool) {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		normalized := addr.WithZone("").Unmap().String()
		t.ips = append(t.ips, normalized)
		if keepRaw && trimmed != normalized {
			t.ips = append(t.ips, trimmed)
		}
		return
	}
	host = DomainKey(trimmed)
	if host == "" {
		return
	}
	t.domains = append(t.domains, host)
	if keepRaw && trimmed != host {
		t.domains = append(t.domains, trimmed)
	}
}

// EvaluateAssetRecordGate checks block rules against every affected target,
// while allow rules apply to the asset's own identity.
func (a *Asset) EvaluateAssetRecordGate(blockRules, allowRules []AssetInterceptRule) AssetGateDecision {
	var primary, all assetRuleTargets
	switch {
	case a.URL != "":
		target, host, rawHost, err := parseAssetGateURL(a.URL)
		if err != nil {
			return AssetGateDecision{Reason: err.Error()}
		}
		primary.urls = append(primary.urls, strings.TrimSpace(a.URL), target)
		primary.addHost(host, false)
		all.addHost(rawHost, true)
	case a.Type == "ip":
		primary.addHost(a.IP, false)
	default:
		if strings.TrimSpace(a.Domain) != "" {
			primary.addHost(a.Domain, false)
		} else {
			primary.addHost(a.IP, false)
		}
	}

	all.urls = primary.urls
	all.domains = append(all.domains, primary.domains...)
	all.ips = append(all.ips, primary.ips...)
	// Preserve raw forms for existing fuzzy block rules.
	if domain := strings.TrimSpace(a.Domain); domain != "" {
		all.domains = append(all.domains, domain)
	}
	if ip := strings.TrimSpace(a.IP); ip != "" {
		all.ips = append(all.ips, ip)
	}
	all.addHost(a.RootDomain, true)
	all.addHost(a.Domain, true)
	all.addHost(a.IP, true)
	for _, host := range primary.domains {
		root, _ := RootDomain(host)
		all.addHost(root, true)
	}
	for _, domain := range a.BoundDomains {
		all.addHost(domain, true)
	}
	switch strings.ToUpper(strings.TrimSpace(a.RecordType)) {
	case "A", "AAAA":
		for _, value := range a.RecordValue {
			for _, part := range strings.Split(value, ",") {
				if ip := net.ParseIP(strings.TrimSpace(part)); ip != nil {
					all.addHost(part, true)
				}
			}
		}
	case "CNAME", "DNAME", "MX", "NS", "PTR", "SRV":
		for _, value := range a.RecordValue {
			for _, part := range strings.Split(value, ",") {
				fields := strings.Fields(part)
				if len(fields) > 0 {
					all.addHost(fields[len(fields)-1], true)
				}
			}
		}
	}

	if d := EvaluateAssetGate(blockRules, nil, all.domains, all.ips, all.urls); !d.Allowed {
		return d
	}
	return EvaluateAssetGate(nil, allowRules, primary.domains, primary.ips, primary.urls)
}

// InterceptLabel 返回资产的简短标识，用于给 agent 的说明消息。
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("资产#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule 判断规则集里是否存在任一启用规则。
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision 是「先拦截后允许」闸门对一组候选串的判定结果。
type AssetGateDecision struct {
	Allowed bool
	Reason  string // 被拒原因（不含资产标识）；Allowed=true 时为空
}

// EvaluateAssetGate 执行任务级闸门判定：
//  1. 命中任一启用的 blockRules → 拒绝（拦截原因）。
//  2. 否则若 allowRules 存在启用项且都不命中 → 拒绝（不在允许范围）。
//  3. 否则放行。
//
// allowRules 为空/无启用项时，允许闸门不生效（即不启用白名单，全部放行），
// 避免「未配置允许规则」把所有资产挡掉。
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "不在任务允许(白名单)范围内，不允许测试"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit 描述一个被闸门拒绝的资产（拦截命中 或 不在允许范围）。
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // 可读原因
}

// Describe 返回一条可读的说明：资产信息 + 原因。
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules 是 *DB 同名方法的透传，让只持有 AssetStore 的调用方
// （如 agent 工具）也能读取规则。
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept 按 id 载入资产，逐个执行「先拦截后允许」闸门判定，返回所有
// 被拒的资产。拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow（仅本任务）。
// 无 id 时快速返回。用全局 GetByIDs（不受任务范围过滤）以保证拦截不被 scope 削弱。
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// 既无拦截规则、也无启用的允许规则 → 无需判定，全部放行。
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		if d := a.EvaluateAssetRecordGate(blockRules, allowRules); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
