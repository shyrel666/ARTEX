package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const internalWhitelistHint = "如确属授权内网目标请将该 IP/CIDR 加入人工白名单"

// Options controls Policy evaluation behavior.
type Options struct {
	Strict                  bool     // true = fail-closed when AllowRules is empty; false = legacy blocklist mode
	BlockPrivateUnlessAllow bool     // true = DNS-resolved loopback/link-local/private/CGNAT IPs require explicit allow IP/CIDR
	BlockMetadataAlways     bool     // true = always deny cloud metadata IPs even under broad allow rules
	AllowLoopbackPorts      []uint16 // optional explicit loopback port exemptions (nil in production)
}

// Policy is an immutable compiled scope snapshot for a single task version,
// swapped atomically via atomic.Pointer.
type Policy struct {
	TaskID       int64
	Version      uint64
	Opts         Options
	BlockRules   []Rule
	AllowRules   []Rule
	AllowIPRules []Rule   // subset of AllowRules with kind in {exact_ip, cidr} for DNS IP checks
	CompileNotes []string // warnings about skipped legacy/invalid entries
}

// Decision describes a single scope evaluation outcome.
type Decision struct {
	Allowed     bool
	Code        string // allow_rule | allow_permissive | deny_empty_allowlist | deny_block_rule | deny_not_in_allowlist | deny_invalid_host | deny_nonstandard_ip | deny_resolved_block | deny_resolved_internal | deny_dns_error | deny_host_mismatch
	Reason      string // human-readable Chinese explanation (for 403 bodies and audit logs)
	MatchedRule *Rule  // matched rule when applicable
}

var (
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // AWS / GCP / Azure / OpenStack IMDS
		netip.MustParseAddr("169.254.170.2"),   // AWS ECS task metadata
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud metadata
		netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDSv2 IPv6 metadata
	}
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
)

func isCloudMetadataIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	return slices.Contains(metadataAddrs, addr)
}

func isSensitiveOrPrivateIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	return addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr.IsPrivate() ||
		cgnatPrefix.Contains(addr)
}

func canonicalizeCompiledRule(r Rule) Rule {
	if r.Kind.IsFuzzy() {
		if r.LowerSubstr == "" {
			r.LowerSubstr = strings.ToLower(strings.TrimSpace(r.RawPattern))
		} else {
			r.LowerSubstr = strings.ToLower(r.LowerSubstr)
		}
	}
	if r.IP.IsValid() {
		r.IP = r.IP.WithZone("").Unmap()
	}
	if r.Prefix.IsValid() {
		if r.Prefix.Addr().Is4In6() && r.Prefix.Bits() >= 96 {
			r.Prefix = netip.PrefixFrom(r.Prefix.Addr().Unmap(), r.Prefix.Bits()-96)
		}
		r.Prefix = r.Prefix.Masked()
	}
	if r.Domain != "" {
		r.Domain = strings.ToLower(strings.TrimRight(strings.TrimSpace(r.Domain), "."))
	}
	return r
}

// CompilePolicy constructs an immutable Policy snapshot from block and allow
// rules. In Strict mode, any legacy fuzzy_* allow rule is skipped and recorded
// in CompileNotes rather than treated as a broad allowlist.
func CompilePolicy(taskID int64, version uint64, opts Options, blockRules, allowRules []Rule) *Policy {
	p := &Policy{
		TaskID:  taskID,
		Version: version,
		Opts: Options{
			Strict:                  opts.Strict,
			BlockPrivateUnlessAllow: opts.BlockPrivateUnlessAllow,
			BlockMetadataAlways:     opts.BlockMetadataAlways,
			AllowLoopbackPorts:      slices.Clone(opts.AllowLoopbackPorts),
		},
	}
	for _, r := range blockRules {
		r = canonicalizeCompiledRule(r)
		r.Action = ActionBlock
		p.BlockRules = append(p.BlockRules, r)
	}
	for _, r := range allowRules {
		r = canonicalizeCompiledRule(r)
		r.Action = ActionAllow
		if opts.Strict && r.Kind.IsFuzzy() {
			p.CompileNotes = append(p.CompileNotes, fmt.Sprintf(
				"已忽略严格模式不支持的模糊允许规则 [%s: %s]（仅允许精确规则或 suffix_domain）",
				r.Kind, r.RawPattern,
			))
			continue
		}
		p.AllowRules = append(p.AllowRules, r)
		if r.Kind == KindExactIP || r.Kind == KindCIDR {
			p.AllowIPRules = append(p.AllowIPRules, r)
		}
	}
	return p
}

func matchRule(r Rule, t Target) bool {
	switch r.Kind {
	case KindExactDomain:
		return !t.IP.IsValid() && r.Domain != "" && t.Host == r.Domain && r.Port.Match(t.Port)
	case KindSuffixDomain:
		return !t.IP.IsValid() && r.Domain != "" && MatchSuffixDomain(t.Host, r.Domain, r.IncludeApex) && r.Port.Match(t.Port)
	case KindExactIP:
		return t.IP.IsValid() && r.IP.IsValid() && t.IP == r.IP && r.Port.Match(t.Port)
	case KindCIDR:
		return t.IP.IsValid() && r.Prefix.IsValid() && r.Prefix.Contains(t.IP) && r.Port.Match(t.Port)
	case KindExactURL:
		return t.NormURL != "" && r.NormURL != "" && t.NormURL == r.NormURL
	case KindFuzzyDomain:
		return !t.IP.IsValid() && r.LowerSubstr != "" && strings.Contains(t.Host, r.LowerSubstr)
	case KindFuzzyIP:
		if !t.IP.IsValid() || r.LowerSubstr == "" {
			return false
		}
		if strings.Contains(strings.ToLower(t.Host), r.LowerSubstr) {
			return true
		}
		return t.RawHost != "" && strings.Contains(strings.ToLower(t.RawHost), r.LowerSubstr)
	case KindFuzzyURL:
		return t.NormURL != "" && r.LowerSubstr != "" && strings.Contains(strings.ToLower(t.NormURL), r.LowerSubstr)
	default:
		return false
	}
}

func formatTargetLabel(t Target) string {
	if t.NormURL != "" {
		return t.NormURL
	}
	if t.Port > 0 {
		if t.IP.IsValid() && t.IP.Is6() {
			return fmt.Sprintf("[%s]:%d", t.Host, t.Port)
		}
		return fmt.Sprintf("%s:%d", t.Host, t.Port)
	}
	return t.Host
}

func formatRuleLabel(r Rule) string {
	pat := r.RawPattern
	if pat == "" {
		switch r.Kind {
		case KindExactDomain:
			pat = r.Domain
		case KindSuffixDomain:
			if r.IncludeApex {
				pat = r.Domain
			} else {
				pat = "*." + r.Domain
			}
		case KindExactIP:
			pat = r.IP.String()
		case KindCIDR:
			pat = r.Prefix.String()
		case KindExactURL:
			pat = r.NormURL
		default:
			pat = r.LowerSubstr
		}
	}
	if r.Note != "" {
		return fmt.Sprintf("[%s: %s]（%s）", r.Kind, pat, r.Note)
	}
	return fmt.Sprintf("[%s: %s]", r.Kind, pat)
}

func denyCodeForError(err error) string {
	if errors.Is(err, ErrNonStandardIP) {
		return "deny_nonstandard_ip"
	}
	return "deny_invalid_host"
}

// EvalTarget evaluates a normalized Target against p. A nil Policy fails closed.
func (p *Policy) EvalTarget(t Target) Decision {
	if p == nil {
		return Decision{
			Allowed: false,
			Code:    "deny_empty_allowlist",
			Reason:  "严格范围策略未初始化，默认拒绝全部出站请求",
		}
	}
	if t.IP.IsValid() {
		t.IP = t.IP.WithZone("").Unmap()
		t.Host = t.IP.String()
	}
	// 1. Block rules always take precedence over allow rules.
	for _, r := range p.BlockRules {
		if matchRule(r, t) {
			mr := r
			return Decision{
				Allowed:     false,
				Code:        "deny_block_rule",
				Reason:      fmt.Sprintf("目标 %s 命中拦截规则 %s", formatTargetLabel(t), formatRuleLabel(r)),
				MatchedRule: &mr,
			}
		}
	}
	// 2. Always block cloud metadata IP literals when BlockMetadataAlways is enabled.
	if t.IP.IsValid() && p.Opts.BlockMetadataAlways && isCloudMetadataIP(t.IP) {
		return Decision{
			Allowed: false,
			Code:    "deny_resolved_internal",
			Reason:  fmt.Sprintf("目标 IP %s 为云元数据地址，始终禁止访问", t.IP.String()),
		}
	}
	// 3. Optional explicit loopback port exemption.
	if t.IP.IsValid() && t.IP.IsLoopback() && t.Port > 0 && slices.Contains(p.Opts.AllowLoopbackPorts, t.Port) {
		return Decision{Allowed: true, Code: "allow_rule"}
	}
	// 4. Strict fail-closed on empty allowlist.
	if p.Opts.Strict && len(p.AllowRules) == 0 {
		return Decision{
			Allowed: false,
			Code:    "deny_empty_allowlist",
			Reason:  fmt.Sprintf("任务未配置任何有效人工白名单，严格模式下拒绝访问 %s", formatTargetLabel(t)),
		}
	}
	// 5. Enforce allowlist when Strict or any allow rules are present.
	if p.Opts.Strict || len(p.AllowRules) > 0 {
		for _, r := range p.AllowRules {
			if matchRule(r, t) {
				mr := r
				return Decision{
					Allowed:     true,
					Code:        "allow_rule",
					MatchedRule: &mr,
				}
			}
		}
		return Decision{
			Allowed: false,
			Code:    "deny_not_in_allowlist",
			Reason:  fmt.Sprintf("目标 %s 不在任务人工授权白名单内", formatTargetLabel(t)),
		}
	}
	return Decision{Allowed: true, Code: "allow_permissive"}
}

// EvalHostPort normalizes rawHostPort using defaultScheme and evaluates it.
func (p *Policy) EvalHostPort(rawHostPort, defaultScheme string) Decision {
	t, err := NormalizeHostPort(rawHostPort, defaultScheme)
	if err != nil {
		return Decision{
			Allowed: false,
			Code:    denyCodeForError(err),
			Reason:  err.Error(),
		}
	}
	return p.EvalTarget(t)
}

// EvalURL normalizes rawURL and evaluates it.
func (p *Policy) EvalURL(rawURL string) Decision {
	t, err := NormalizeURL(rawURL)
	if err != nil {
		return Decision{
			Allowed: false,
			Code:    denyCodeForError(err),
			Reason:  err.Error(),
		}
	}
	return p.EvalTarget(t)
}

// EvalResolvedIPs validates every DNS-resolved IP address for hostname:port.
// Empty IP slices fail closed with deny_dns_error. When a private/internal IP
// triggers deny_resolved_internal, Reason prints the concrete resolved IP(s)
// and advises adding the IP/CIDR to the manual allowlist if authorized.
func (p *Policy) EvalResolvedIPs(hostname string, port uint16, ips []netip.Addr) Decision {
	if p == nil {
		return Decision{
			Allowed: false,
			Code:    "deny_empty_allowlist",
			Reason:  "严格范围策略未初始化，默认拒绝全部出站请求",
		}
	}
	norm := make([]netip.Addr, 0, len(ips))
	resolvedStrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		u := ip.WithZone("").Unmap()
		norm = append(norm, u)
		resolvedStrs = append(resolvedStrs, u.String())
	}
	if len(norm) == 0 {
		return Decision{
			Allowed: false,
			Code:    "deny_dns_error",
			Reason:  fmt.Sprintf("域名 %s DNS 解析未返回有效 IP，严格模式下拒绝放行", hostname),
		}
	}
	allResolved := strings.Join(resolvedStrs, ", ")

	for _, ip := range norm {
		ipTarget := Target{
			RawHost: ip.String(),
			Host:    ip.String(),
			IP:      ip,
			Port:    port,
		}
		for _, r := range p.BlockRules {
			if r.Kind != KindExactIP && r.Kind != KindCIDR && r.Kind != KindFuzzyIP {
				continue
			}
			if matchRule(r, ipTarget) {
				mr := r
				return Decision{
					Allowed:     false,
					Code:        "deny_resolved_block",
					Reason:      fmt.Sprintf("域名 %s 解析到被拦截 IP %s（解析结果: %s），命中规则 %s", hostname, ip.String(), allResolved, formatRuleLabel(r)),
					MatchedRule: &mr,
				}
			}
		}
		if p.Opts.BlockMetadataAlways && isCloudMetadataIP(ip) {
			return Decision{
				Allowed: false,
				Code:    "deny_resolved_internal",
				Reason:  fmt.Sprintf("域名 %s 解析到云元数据 IP %s（解析结果: %s），云元数据地址始终禁止访问", hostname, ip.String(), allResolved),
			}
		}
		if p.Opts.BlockPrivateUnlessAllow && isSensitiveOrPrivateIP(ip) {
			if ip.IsLoopback() && port > 0 && slices.Contains(p.Opts.AllowLoopbackPorts, port) {
				continue
			}
			allowedIP := false
			for _, r := range p.AllowIPRules {
				if matchRule(r, ipTarget) {
					allowedIP = true
					break
				}
			}
			if !allowedIP {
				return Decision{
					Allowed: false,
					Code:    "deny_resolved_internal",
					Reason: fmt.Sprintf(
						"域名 %s 解析到未显式授权的内网/保留 IP %s（解析结果: %s）；%s",
						hostname, ip.String(), allResolved, internalWhitelistHint,
					),
				}
			}
		}
	}

	if !p.Opts.Strict && len(p.AllowRules) == 0 {
		return Decision{Allowed: true, Code: "allow_permissive"}
	}
	return Decision{Allowed: true, Code: "allow_rule"}
}
