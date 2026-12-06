package scope

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Action represents a rule action.
type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
)

// RuleKind represents a structured scope rule type.
type RuleKind string

const (
	KindExactDomain  RuleKind = "exact_domain"  // exact domain, optional :port or :min-max
	KindSuffixDomain RuleKind = "suffix_domain" // label-boundary wildcard *.example.com, optional :port or :min-max
	KindExactIP      RuleKind = "exact_ip"      // exact IPv4/IPv6, optional :port (IPv6 uses [addr]:port)
	KindCIDR         RuleKind = "cidr"          // IPv4/IPv6 CIDR, optional :port (e.g. 10.0.1.0/24:8080 or [2001:db8::/32]:8443)
	// KindExactURL matches a normalized full URL (primarily for asset gate and
	// block rules; it does not widen opaque HTTPS CONNECT host checks).
	KindExactURL RuleKind = "exact_url"
	// Legacy substring kinds: allowed only for ActionBlock, forbidden for ActionAllow.
	KindFuzzyDomain RuleKind = "fuzzy_domain"
	KindFuzzyIP     RuleKind = "fuzzy_ip"
	KindFuzzyURL    RuleKind = "fuzzy_url"
)

// IsFuzzy reports whether k is a legacy substring rule kind.
func (k RuleKind) IsFuzzy() bool {
	return k == KindFuzzyDomain || k == KindFuzzyIP || k == KindFuzzyURL
}

// PortSpec constrains optional ports; Any() == true matches all ports.
type PortSpec struct {
	Ports []uint16 // explicit port list; empty combined with Min==0,Max==0 means any port
	Min   uint16   // optional inclusive range lower bound (e.g. 8000-8090)
	Max   uint16   // optional inclusive range upper bound
}

// Any reports whether the PortSpec imposes no port restriction.
func (p PortSpec) Any() bool {
	return len(p.Ports) == 0 && p.Min == 0 && p.Max == 0
}

// Match reports whether port satisfies the PortSpec. When a restriction is
// configured, an unknown port (0) never matches.
func (p PortSpec) Match(port uint16) bool {
	if p.Any() {
		return true
	}
	if port == 0 {
		return false
	}
	if p.Min > 0 && port >= p.Min && port <= p.Max {
		return true
	}
	for _, candidate := range p.Ports {
		if candidate == port {
			return true
		}
	}
	return false
}

// String renders the PortSpec in canonical form (empty when Any()).
func (p PortSpec) String() string {
	if p.Any() {
		return ""
	}
	parts := make([]string, 0, len(p.Ports)+1)
	for _, port := range p.Ports {
		parts = append(parts, strconv.Itoa(int(port)))
	}
	if p.Min > 0 && p.Max >= p.Min {
		parts = append(parts, fmt.Sprintf("%d-%d", p.Min, p.Max))
	}
	return strings.Join(parts, ",")
}

func parsePortSpec(raw string) (PortSpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return PortSpec{}, nil
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		if strings.IndexByte(s[dash+1:], '-') >= 0 {
			return PortSpec{}, fmt.Errorf("无效端口区间: %q", raw)
		}
		lo, err := parsePort(s[:dash])
		if err != nil {
			return PortSpec{}, err
		}
		hi, err := parsePort(s[dash+1:])
		if err != nil {
			return PortSpec{}, err
		}
		if lo > hi {
			return PortSpec{}, fmt.Errorf("端口区间起止倒置: %q", raw)
		}
		return PortSpec{Min: lo, Max: hi}, nil
	}
	port, err := parsePort(s)
	if err != nil {
		return PortSpec{}, err
	}
	return PortSpec{Ports: []uint16{port}}, nil
}

// Rule is a precompiled, immutable matching rule.
type Rule struct {
	ID          int64
	Source      string // "global_block" | "task_block" | "task_allow" | "task_scope_manual"
	Action      Action
	Kind        RuleKind
	RawPattern  string
	Note        string
	Domain      string       // normalized ASCII lowercase domain (no "*." prefix, no trailing dots)
	IncludeApex bool         // true when root_domain compiles to suffix_domain; false for explicit *.example.com
	IP          netip.Addr   // exact_ip (Unmap + WithZone(""))
	Prefix      netip.Prefix // cidr (Masked; ::ffff:/96+ unmapped to IPv4 prefix)
	Port        PortSpec     // optional port restriction
	NormURL     string       // exact_url
	LowerSubstr string       // lowercased substring for fuzzy_*
}

func splitCIDRPatternPort(raw string) (cidrPart, portPart string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", fmt.Errorf("CIDR 不能为空")
	}
	if s[0] == '[' {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx <= 1 {
			return "", "", fmt.Errorf("CIDR 方括号格式无效: %q", raw)
		}
		inner := s[1:closeIdx]
		rest := s[closeIdx+1:]
		if rest == "" {
			return inner, "", nil
		}
		if rest[0] != ':' || len(rest) == 1 {
			return "", "", fmt.Errorf("CIDR 端口格式无效: %q", raw)
		}
		return inner, rest[1:], nil
	}
	if strings.ContainsAny(s, "[]") {
		return "", "", fmt.Errorf("CIDR 方括号不匹配: %q", raw)
	}
	slash := strings.IndexByte(s, '/')
	if slash <= 0 || slash == len(s)-1 {
		return "", "", fmt.Errorf("无效 CIDR（形如 192.168.0.0/16）: %s", raw)
	}
	afterSlash := s[slash+1:]
	if colon := strings.IndexByte(afterSlash, ':'); colon >= 0 {
		if colon == 0 || colon == len(afterSlash)-1 {
			return "", "", fmt.Errorf("CIDR 端口格式无效: %q", raw)
		}
		return s[:slash+1+colon], afterSlash[colon+1:], nil
	}
	return s, "", nil
}

// IsPublicSuffix reports whether normalized domain dom is a public suffix
// (covering both ICANN and private sections of the Public Suffix List, such as
// co.uk, github.io, and appspot.com) or a single-label hostname.
func IsPublicSuffix(dom string) bool {
	if dom == "" || !strings.Contains(dom, ".") {
		return true
	}
	suf, _ := publicsuffix.PublicSuffix(dom)
	return suf == dom
}

// ParseRule validates and compiles a single scope rule. It rejects wildcards in
// exact_domain, malformed wildcards in suffix_domain, public suffixes (including
// private sections such as github.io) in suffix_domain when action == ActionAllow,
// any fuzzy_* kind when action == ActionAllow, and overly broad CIDRs when
// action == ActionAllow (IPv4 < /16, IPv6 < /32).
func ParseRule(id int64, source string, action Action, kind RuleKind, pattern, note string) (Rule, error) {
	if action != ActionAllow && action != ActionBlock {
		return Rule{}, fmt.Errorf("action 必须是 block 或 allow")
	}
	p := strings.TrimSpace(pattern)
	if p == "" {
		return Rule{}, fmt.Errorf("pattern 不能为空")
	}
	if action == ActionAllow && kind.IsFuzzy() {
		return Rule{}, fmt.Errorf("允许规则(allow)不支持模糊类型 %s，请改用精确规则或 suffix_domain", kind)
	}

	r := Rule{
		ID:         id,
		Source:     source,
		Action:     action,
		Kind:       kind,
		RawPattern: p,
		Note:       strings.TrimSpace(note),
	}

	switch kind {
	case KindExactDomain:
		if strings.Contains(p, "*") {
			return Rule{}, fmt.Errorf("exact_domain 不支持通配符 '*'，请改用 suffix_domain（如 *.example.com）")
		}
		hostPart, portStr, bracketed, err := splitHostOptionalPort(p)
		if err != nil {
			return Rule{}, fmt.Errorf("exact_domain 格式无效：%w", err)
		}
		if bracketed {
			return Rule{}, fmt.Errorf("exact_domain 不能使用 IPv6 方括号格式：%s", p)
		}
		if portStr != "" {
			ps, err := parsePortSpec(portStr)
			if err != nil {
				return Rule{}, fmt.Errorf("exact_domain 端口无效：%w", err)
			}
			r.Port = ps
		}
		dom, err := NormalizeDomain(hostPart)
		if err != nil {
			return Rule{}, fmt.Errorf("exact_domain 不是有效域名：%w", err)
		}
		r.Domain = dom
		return r, nil

	case KindSuffixDomain:
		hostPart, portStr, bracketed, err := splitHostOptionalPort(p)
		if err != nil {
			return Rule{}, fmt.Errorf("suffix_domain 格式无效：%w", err)
		}
		if bracketed {
			return Rule{}, fmt.Errorf("suffix_domain 不能使用 IPv6 方括号格式：%s", p)
		}
		if portStr != "" {
			ps, err := parsePortSpec(portStr)
			if err != nil {
				return Rule{}, fmt.Errorf("suffix_domain 端口无效：%w", err)
			}
			r.Port = ps
		}
		if !strings.HasPrefix(hostPart, "*.") {
			return Rule{}, fmt.Errorf("suffix_domain 必须以 '*.' 开头（如 *.example.com）：%s", p)
		}
		rest := hostPart[2:]
		if rest == "" || strings.Contains(rest, "*") {
			return Rule{}, fmt.Errorf("suffix_domain 仅允许最左完整标签使用通配符 '*'（如 *.example.com）：%s", p)
		}
		dom, err := NormalizeDomain(rest)
		if err != nil {
			return Rule{}, fmt.Errorf("suffix_domain 域名部分无效：%w", err)
		}
		if action == ActionAllow && IsPublicSuffix(dom) {
			return Rule{}, fmt.Errorf("suffix_domain 允许规则(allow)不能使用公共后缀或顶级域名：%s", p)
		}
		r.Domain = dom
		r.IncludeApex = false
		return r, nil

	case KindExactIP:
		hostPart, portStr, bracketed, err := splitHostOptionalPort(p)
		if err != nil {
			return Rule{}, fmt.Errorf("exact_ip 格式无效：%w", err)
		}
		if portStr != "" {
			ps, err := parsePortSpec(portStr)
			if err != nil {
				return Rule{}, fmt.Errorf("exact_ip 端口无效：%w", err)
			}
			r.Port = ps
		}
		rawAddr, ok := parseRawAddr(hostPart)
		if !ok {
			if err := RejectNonStandardIP(hostPart); err != nil {
				return Rule{}, fmt.Errorf("exact_ip %w", err)
			}
			return Rule{}, fmt.Errorf("exact_ip 不是有效 IP 地址：%s", p)
		}
		if bracketed && !rawAddr.Is6() {
			return Rule{}, fmt.Errorf("exact_ip 方括号仅允许包裹 IPv6 地址：%s", p)
		}
		r.IP = rawAddr.WithZone("").Unmap()
		return r, nil

	case KindCIDR:
		cidrPart, portStr, err := splitCIDRPatternPort(p)
		if err != nil {
			return Rule{}, fmt.Errorf("cidr 不是有效网段：%w", err)
		}
		if portStr != "" {
			ps, err := parsePortSpec(portStr)
			if err != nil {
				return Rule{}, fmt.Errorf("cidr 端口无效：%w", err)
			}
			r.Port = ps
		}
		prefix, err := parseCIDRPrefix(cidrPart, true, action == ActionAllow)
		if err != nil {
			return Rule{}, err
		}
		r.Prefix = prefix
		return r, nil

	case KindExactURL:
		t, err := NormalizeURL(p)
		if err != nil {
			return Rule{}, fmt.Errorf("exact_url 格式无效：%w", err)
		}
		r.NormURL = t.NormURL
		if t.IP.IsValid() {
			r.IP = t.IP
		} else {
			r.Domain = t.Host
		}
		if t.Port > 0 {
			r.Port = PortSpec{Ports: []uint16{t.Port}}
		}
		return r, nil

	case KindFuzzyDomain, KindFuzzyIP, KindFuzzyURL:
		r.LowerSubstr = strings.ToLower(p)
		return r, nil

	default:
		return Rule{}, fmt.Errorf("kind 无效：%s", kind)
	}
}

// MatchSuffixDomain reports whether normalized host matches normalized suffix
// on a strict DNS label boundary.
func MatchSuffixDomain(host, suffix string, includeApex bool) bool {
	if host == "" || suffix == "" {
		return false
	}
	if host == suffix {
		return includeApex
	}
	return len(host) > len(suffix) &&
		strings.HasSuffix(host, suffix) &&
		host[len(host)-len(suffix)-1] == '.'
}
