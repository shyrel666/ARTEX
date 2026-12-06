// Package scope provides the canonical host, IP, CIDR, URL normalization and
// structured scope-rule matching used across ARTEX's strict scope enforcement.
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

var (
	// ErrInvalidHost indicates a syntactically invalid host, port, or URL.
	ErrInvalidHost = errors.New("invalid host")
	// ErrNonStandardIP indicates a legacy/obfuscated IP representation (decimal
	// integer, hex, octal, or abbreviated dotted form) rejected to prevent
	// bypassing exact_ip/cidr rules.
	ErrNonStandardIP = errors.New("non-standard ip")
)

// Target is a normalized evaluation target.
type Target struct {
	RawHost string     // original host input (for audit logs)
	Host    string     // normalized ASCII lowercase domain (no trailing dots) or canonical unmapped/zoneless IP
	IP      netip.Addr // valid when Host is an IP literal (Unmap + WithZone(""))
	Port    uint16     // 0 when omitted and no default scheme port applies; http=80, https=443
	Scheme  string     // "http" | "https" | ""
	NormURL string     // optional normalized full URL
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return true
		}
	}
	return false
}

func hasDisallowedSpaceOrControl(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

func normalizeScheme(scheme string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "ws":
		return "http", true
	case "https", "wss":
		return "https", true
	default:
		return "", false
	}
}

func defaultPortForScheme(scheme string) uint16 {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	default:
		return 0
	}
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 {
		return 0, fmt.Errorf("%w: 无效端口 %q", ErrInvalidHost, s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: 无效端口 %q", ErrInvalidHost, s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("%w: 端口超出范围(1-65535): %q", ErrInvalidHost, s)
	}
	return uint16(n), nil
}

func parseRawAddr(s string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr, true
	}
	if i := strings.Index(s, "%25"); i > 0 {
		unescaped := s[:i] + "%" + s[i+3:]
		if addr, err := netip.ParseAddr(unescaped); err == nil {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexLiteral(s string) bool {
	if len(s) < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') {
		return false
	}
	for i := 2; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// RejectNonStandardIP rejects decimal integer IPs (e.g. 2130706433), hex/octal
// forms (e.g. 0x7f000001, 0177.0.0.1), abbreviated dotted forms (e.g. 127.1),
// and out-of-range all-numeric dotted forms (e.g. 999.0.0.1) so they can never
// slip through as domain names.
func RejectNonStandardIP(host string) error {
	h := strings.TrimRight(strings.TrimSpace(host), ".")
	if h == "" {
		return nil
	}
	if _, ok := parseRawAddr(h); ok {
		return nil
	}
	parts := strings.Split(h, ".")
	if len(parts) == 1 {
		if isAllDigits(parts[0]) || isHexLiteral(parts[0]) {
			return fmt.Errorf("%w: 拒绝非标准 IP 主机 %q", ErrNonStandardIP, host)
		}
		return nil
	}
	if len(parts) >= 2 && len(parts) <= 4 {
		allNumeric := true
		for _, p := range parts {
			if !isAllDigits(p) && !isHexLiteral(p) {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			return fmt.Errorf("%w: 拒绝非标准 IP 主机 %q", ErrNonStandardIP, host)
		}
	}
	return nil
}

// NormalizeDomain converts raw to an ASCII lowercase hostname without trailing
// dots, converting IDN Unicode labels to Punycode. IP literals, non-standard
// IPs, wildcards, whitespace, control characters, and URL delimiters are rejected.
func NormalizeDomain(raw string) (string, error) {
	if hasControlChar(raw) {
		return "", fmt.Errorf("%w: 域名包含控制字符: %q", ErrInvalidHost, raw)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: 域名不能为空", ErrInvalidHost)
	}
	if hasDisallowedSpaceOrControl(s) {
		return "", fmt.Errorf("%w: 域名包含空白或控制字符: %q", ErrInvalidHost, raw)
	}
	if strings.ContainsAny(s, "*/@\\:?#[]") {
		return "", fmt.Errorf("%w: 域名包含非法字符: %q", ErrInvalidHost, raw)
	}
	if _, ok := parseRawAddr(s); ok {
		return "", fmt.Errorf("%w: %q 是 IP 地址而非域名", ErrInvalidHost, raw)
	}
	if err := RejectNonStandardIP(s); err != nil {
		return "", err
	}
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "", fmt.Errorf("%w: 域名不能为空", ErrInvalidHost)
	}
	if hasNonASCII(s) {
		ascii, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", fmt.Errorf("%w: 国际化域名转换失败 (%q): %v", ErrInvalidHost, raw, err)
		}
		s = strings.TrimRight(ascii, ".")
	}
	s = strings.ToLower(s)
	if s == "" || len(s) > 253 {
		return "", fmt.Errorf("%w: 域名长度无效(需 1..253): %q", ErrInvalidHost, raw)
	}
	if _, ok := parseRawAddr(s); ok {
		return "", fmt.Errorf("%w: %q 是 IP 地址而非域名", ErrInvalidHost, raw)
	}
	if err := RejectNonStandardIP(s); err != nil {
		return "", err
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("%w: 域名标签长度无效: %q", ErrInvalidHost, raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: 域名标签不能以连字符开头或结尾: %q", ErrInvalidHost, raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("%w: 域名包含非法字符: %q", ErrInvalidHost, raw)
			}
		}
	}
	return s, nil
}

// splitHostOptionalPort separates host and optional port suffix. It handles
// bare IPv6, bracketed bare [ipv6], [ipv6]:port, ipv4:port, and domain:port.
func splitHostOptionalPort(raw string) (host, portStr string, bracketed bool, err error) {
	if hasControlChar(raw) {
		return "", "", false, fmt.Errorf("%w: 主机包含控制字符: %q", ErrInvalidHost, raw)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false, fmt.Errorf("%w: 主机不能为空", ErrInvalidHost)
	}
	if hasDisallowedSpaceOrControl(s) {
		return "", "", false, fmt.Errorf("%w: 主机包含空白或控制字符: %q", ErrInvalidHost, raw)
	}
	if s[0] == '[' {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx <= 1 {
			return "", "", false, fmt.Errorf("%w: IPv6 方括号格式无效: %q", ErrInvalidHost, raw)
		}
		inner := s[1:closeIdx]
		rest := s[closeIdx+1:]
		if rest == "" {
			return inner, "", true, nil
		}
		if rest[0] != ':' || len(rest) == 1 {
			return "", "", false, fmt.Errorf("%w: 主机端口格式无效: %q", ErrInvalidHost, raw)
		}
		return inner, rest[1:], true, nil
	}
	if strings.ContainsAny(s, "[]") {
		return "", "", false, fmt.Errorf("%w: 主机方括号不匹配: %q", ErrInvalidHost, raw)
	}
	switch strings.Count(s, ":") {
	case 0:
		return s, "", false, nil
	case 1:
		i := strings.IndexByte(s, ':')
		if i == 0 || i == len(s)-1 {
			return "", "", false, fmt.Errorf("%w: 主机或端口为空: %q", ErrInvalidHost, raw)
		}
		return s[:i], s[i+1:], false, nil
	default:
		// Bare IPv6 address (must contain no port suffix).
		return s, "", false, nil
	}
}

// NormalizeHostPort normalizes a host or host:port value (including bare IPv6,
// bracketed [ipv6], IPv6 zones, and IPv4-mapped IPv6). When no explicit port is
// provided, defaultScheme ("http" -> 80, "https" -> 443) supplies the port.
func NormalizeHostPort(rawHostPort, defaultScheme string) (Target, error) {
	scheme := strings.ToLower(strings.TrimSpace(defaultScheme))
	if mapped, ok := normalizeScheme(scheme); ok {
		scheme = mapped
	}
	host, portStr, bracketed, err := splitHostOptionalPort(rawHostPort)
	if err != nil {
		return Target{}, err
	}
	var port uint16
	if portStr != "" {
		port, err = parsePort(portStr)
		if err != nil {
			return Target{}, err
		}
	} else {
		port = defaultPortForScheme(scheme)
	}

	if rawAddr, ok := parseRawAddr(host); ok {
		if bracketed && !rawAddr.Is6() {
			return Target{}, fmt.Errorf("%w: 方括号仅允许包裹 IPv6 地址: %q", ErrInvalidHost, rawHostPort)
		}
		addr := rawAddr.WithZone("").Unmap()
		return Target{
			RawHost: rawHostPort,
			Host:    addr.String(),
			IP:      addr,
			Port:    port,
			Scheme:  scheme,
		}, nil
	}
	if bracketed {
		return Target{}, fmt.Errorf("%w: 方括号内不是有效 IPv6 地址: %q", ErrInvalidHost, rawHostPort)
	}
	if strings.Contains(host, ":") {
		return Target{}, fmt.Errorf("%w: 无效 IPv6 地址: %q", ErrInvalidHost, rawHostPort)
	}
	if err := RejectNonStandardIP(host); err != nil {
		return Target{}, err
	}
	dom, err := NormalizeDomain(host)
	if err != nil {
		return Target{}, err
	}
	return Target{
		RawHost: rawHostPort,
		Host:    dom,
		Port:    port,
		Scheme:  scheme,
	}, nil
}

// NormalizeURL parses and canonicalizes an http/https URL: lowercases scheme
// and host, strips userinfo (rejected as ambiguous), strips default ports
// (:80 for http, :443 for https), unmaps IPv4-mapped IPv6, strips IPv6 zone,
// collapses empty/root path ("/" -> ""), and drops #fragment.
func NormalizeURL(raw string) (Target, error) {
	if hasControlChar(raw) {
		return Target{}, fmt.Errorf("%w: URL 包含控制字符", ErrInvalidHost)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Target{}, fmt.Errorf("%w: URL 不能为空", ErrInvalidHost)
	}
	if hasDisallowedSpaceOrControl(trimmed) {
		return Target{}, fmt.Errorf("%w: URL 包含空白或控制字符", ErrInvalidHost)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return Target{}, fmt.Errorf("%w: URL 格式无效: %v", ErrInvalidHost, err)
	}
	scheme, ok := normalizeScheme(u.Scheme)
	if !ok {
		return Target{}, fmt.Errorf("%w: 仅支持 http/https/ws/wss 协议: %q", ErrInvalidHost, raw)
	}
	if u.User != nil {
		return Target{}, fmt.Errorf("%w: 拒绝包含 userinfo(@) 的 URL", ErrInvalidHost)
	}
	if u.Host == "" {
		return Target{}, fmt.Errorf("%w: URL 缺少主机: %q", ErrInvalidHost, raw)
	}
	t, err := NormalizeHostPort(u.Host, scheme)
	if err != nil {
		return Target{}, err
	}
	t.Scheme = scheme

	hostPart := t.Host
	if t.IP.IsValid() && t.IP.Is6() {
		hostPart = "[" + t.Host + "]"
	}
	portPart := ""
	if t.Port > 0 && t.Port != defaultPortForScheme(scheme) {
		portPart = ":" + strconv.Itoa(int(t.Port))
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	queryPart := ""
	if u.ForceQuery || u.RawQuery != "" {
		queryPart = "?" + u.RawQuery
	}
	t.NormURL = scheme + "://" + hostPart + portPart + path + queryPart
	return t, nil
}

func parseCIDRPrefix(raw string, maskHostBits, enforceWidth bool) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("无效 CIDR: %s", raw)
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("映射 IPv4 的前缀长度不能小于 96")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	network := prefix.Masked()
	if prefix != network && !maskHostBits {
		return netip.Prefix{}, fmt.Errorf("CIDR 网络地址的主机位须为零")
	}
	if enforceWidth {
		// Enforce network width regardless of whether host bits were already zero.
		if network.Addr().Is4() && network.Bits() < 16 {
			return netip.Prefix{}, fmt.Errorf("网段过宽（IPv4 需 >= /16）: %s", network)
		}
		if network.Addr().Is6() && network.Bits() < 32 {
			return netip.Prefix{}, fmt.Errorf("网段过宽（IPv6 需 >= /32）: %s", network)
		}
	}
	return network, nil
}

// NormalizeCIDR parses a CIDR prefix, unmaps IPv4-mapped IPv6 prefixes (/96+),
// optionally masks host bits, and always enforces minimum prefix length
// (IPv4 >= /16, IPv6 >= /32) even when host bits are already zero.
func NormalizeCIDR(raw string, maskHostBits bool) (netip.Prefix, error) {
	return parseCIDRPrefix(raw, maskHostBits, true)
}
