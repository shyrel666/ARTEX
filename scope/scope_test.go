package scope

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestNormalizeDomainAndEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"lowercase and trim", "  Example.COM  ", "example.com", false},
		{"single trailing dot", "example.com.", "example.com", false},
		{"multiple trailing dots", "EXAMPLE.COM...", "example.com", false},
		{"subdomain", "Api-1.Sub.Example.CO.UK..", "api-1.sub.example.co.uk", false},
		{"single label localhost", "LOCALHOST.", "localhost", false},
		{"non-icann tld", "portal.example", "portal.example", false},
		{"idn chinese domain", "例子.测试", "xn--fsqu00a.xn--0zwm56d", false},
		{"idn chinese trailing dot", "例子.测试..", "xn--fsqu00a.xn--0zwm56d", false},
		{"punycode equivalence", "XN--FSQU00A.XN--0ZWM56D.", "xn--fsqu00a.xn--0zwm56d", false},
		{"empty", "", "", true},
		{"only dots", "...", "", true},
		{"leading dot", ".example.com", "", true},
		{"double dot", "a..example.com", "", true},
		{"wildcard rejected", "*.example.com", "", true},
		{"slash rejected", "example.com/a", "", true},
		{"at rejected", "user@example.com", "", true},
		{"backslash rejected", `example.com\a`, "", true},
		{"whitespace inside", "exa mple.com", "", true},
		{"control char", "example.com\r\n", "", true},
		{"leading hyphen label", "-bad.example.com", "", true},
		{"trailing hyphen label", "bad-.example.com", "", true},
		{"label too long", strings.Repeat("a", 64) + ".com", "", true},
		{"domain too long", strings.Repeat("a.", 127) + "com", "", true},
		{"ipv4 rejected as domain", "192.0.2.1", "", true},
		{"ipv6 rejected as domain", "2001:db8::1", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeDomain(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeDomain(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeDomain(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeIPAndNonStandardIP(t *testing.T) {
	validCases := []struct {
		name          string
		raw           string
		defaultScheme string
		wantHost      string
		wantPort      uint16
		wantIsIP      bool
	}{
		{"ipv4 default http", "192.0.2.1", "http", "192.0.2.1", 80, true},
		{"ipv4 explicit port", "192.0.2.1:8080", "http", "192.0.2.1", 8080, true},
		{"ipv6 uppercase expanded", "2001:0DB8:0000:0000::0001", "https", "2001:db8::1", 443, true},
		{"ipv6 bracketed bare", "[::1]", "http", "::1", 80, true},
		{"ipv6 bracketed port", "[2001:0DB8::1]:8443", "https", "2001:db8::1", 8443, true},
		{"ipv6 zone stripped", "[fe80::1%eth0]:8080", "http", "fe80::1", 8080, true},
		{"ipv6 escaped zone stripped", "[fe80::1%25Eth0]:8080", "http", "fe80::1", 8080, true},
		{"ipv6 bare zone stripped", "fe80::1%eth0", "", "fe80::1", 0, true},
		{"ipv4-mapped ipv6 unmapped", "::ffff:192.0.2.1", "https", "192.0.2.1", 443, true},
		{"ipv4-mapped ipv6 hex form", "[::ffff:c000:0201]:9000", "http", "192.0.2.1", 9000, true},
		{"ipv4-mapped ipv6 with zone", "::ffff:192.0.2.1%eth0", "http", "192.0.2.1", 80, true},
		{"domain with port", "API.Example.COM.:8443", "https", "api.example.com", 8443, false},
		{"numeric prefix valid domain", "123.example.com", "https", "123.example.com", 443, false},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeHostPort(tc.raw, tc.defaultScheme)
			if err != nil {
				t.Fatalf("NormalizeHostPort(%q, %q) error: %v", tc.raw, tc.defaultScheme, err)
			}
			if got.Host != tc.wantHost || got.Port != tc.wantPort || got.IP.IsValid() != tc.wantIsIP {
				t.Fatalf("NormalizeHostPort(%q, %q) = %+v, want host=%q port=%d isIP=%v",
					tc.raw, tc.defaultScheme, got, tc.wantHost, tc.wantPort, tc.wantIsIP)
			}
		})
	}

	nonStandard := []string{
		"2130706433",
		"2130706433.",
		"0x7f000001",
		"0X7F000001",
		"0177.0.0.1",
		"0177.0.0.1.",
		"0x7f.0.0.1",
		"0x7f.0x0.0x0.0x1",
		"127.1",
		"10.1",
		"192.168.1",
		"127.0.65535",
		"999.0.0.1",
	}
	for _, h := range nonStandard {
		t.Run("reject_"+h, func(t *testing.T) {
			if err := RejectNonStandardIP(h); err == nil {
				t.Fatalf("RejectNonStandardIP(%q) = nil, want error", h)
			}
			if _, err := NormalizeHostPort(h, "http"); !errors.Is(err, ErrNonStandardIP) {
				t.Fatalf("NormalizeHostPort(%q) err = %v, want ErrNonStandardIP", h, err)
			}
			p := CompilePolicy(1, 1, Options{Strict: true}, nil, nil)
			if d := p.EvalHostPort(h, "http"); d.Allowed || d.Code != "deny_nonstandard_ip" {
				t.Fatalf("EvalHostPort(%q) = %+v, want deny_nonstandard_ip", h, d)
			}
		})
	}

	invalidPorts := []string{
		"example.com:0",
		"example.com:65536",
		"example.com:abc",
		"example.com:",
		"[::1]:0",
		"[::1]:99999",
		"[::1",
		"::1]",
		":80",
	}
	for _, raw := range invalidPorts {
		t.Run("bad_port_"+raw, func(t *testing.T) {
			if _, err := NormalizeHostPort(raw, "http"); err == nil {
				t.Fatalf("NormalizeHostPort(%q) expected error", raw)
			}
		})
	}
}

func TestNormalizeURLDefaultPort(t *testing.T) {
	pairs := [][2]string{
		{"http://example.com:80/", "http://example.com"},
		{"HTTP://EXAMPLE.COM...:80", "http://example.com"},
		{"https://example.com:443/a#frag", "https://example.com/a"},
		{"https://example.com:443/a?k=v#section", "https://example.com/a?k=v"},
		{"http://[::ffff:192.0.2.1]:80/", "http://192.0.2.1"},
		{"http://[2001:0DB8::1]:80/path", "http://[2001:db8::1]/path"},
		{"http://[fe80::1%25eth0]:8080/x", "http://[fe80::1]:8080/x"},
		{"https://例子.测试:443/", "https://xn--fsqu00a.xn--0zwm56d"},
	}
	for _, pair := range pairs {
		a, err := NormalizeURL(pair[0])
		if err != nil {
			t.Fatalf("NormalizeURL(%q) error: %v", pair[0], err)
		}
		b, err := NormalizeURL(pair[1])
		if err != nil {
			t.Fatalf("NormalizeURL(%q) error: %v", pair[1], err)
		}
		if a.NormURL != b.NormURL {
			t.Fatalf("NormalizeURL mismatch: %q -> %q vs %q -> %q", pair[0], a.NormURL, pair[1], b.NormURL)
		}
	}

	// Non-default port must be preserved.
	nonDefault, err := NormalizeURL("https://example.com:8443/api")
	if err != nil || nonDefault.NormURL != "https://example.com:8443/api" || nonDefault.Port != 8443 {
		t.Fatalf("non-default port URL = (%+v, %v)", nonDefault, err)
	}

	// Disallowed schemes, userinfo, missing host, non-standard IP.
	for _, bad := range []string{
		"",
		"ftp://example.com/a",
		"javascript:alert(1)",
		"http://allowed.com@evil.com/",
		"https:///only-path",
		"http://2130706433/",
		"http://0177.0.0.1/",
		"http://127.1:8080/",
		"example.com/no-scheme",
	} {
		if got, err := NormalizeURL(bad); err == nil {
			t.Fatalf("NormalizeURL(%q) = %+v, want error", bad, got)
		}
	}
}

func TestSuffixDomainBoundary(t *testing.T) {
	r, err := ParseRule(1, "task_allow", ActionAllow, KindSuffixDomain, "*.example.com", "")
	if err != nil {
		t.Fatalf("ParseRule(*.example.com): %v", err)
	}
	pol := CompilePolicy(1, 1, Options{Strict: true}, nil, []Rule{r})

	for _, host := range []string{"a.example.com", "a.b.example.com", "API.EXAMPLE.COM."} {
		if d := pol.EvalHostPort(host, "https"); !d.Allowed {
			t.Errorf("*.example.com should allow %q, got %+v", host, d)
		}
	}
	for _, host := range []string{"example.com", "badexample.com", "example.com.other.test", "192.0.2.1"} {
		if d := pol.EvalHostPort(host, "https"); d.Allowed {
			t.Errorf("*.example.com (IncludeApex=false) must reject %q, got %+v", host, d)
		}
	}

	// root_domain compiles to suffix_domain with IncludeApex=true.
	apexRule := r
	apexRule.IncludeApex = true
	apexPol := CompilePolicy(1, 2, Options{Strict: true}, nil, []Rule{apexRule})
	for _, host := range []string{"example.com", "a.example.com", "deep.sub.example.com"} {
		if d := apexPol.EvalHostPort(host, "https"); !d.Allowed {
			t.Errorf("root_domain example.com should allow %q, got %+v", host, d)
		}
	}
	for _, host := range []string{"badexample.com", "example.com.evil.test"} {
		if d := apexPol.EvalHostPort(host, "https"); d.Allowed {
			t.Errorf("root_domain example.com must reject %q, got %+v", host, d)
		}
	}

	// Invalid suffix patterns & public suffixes must fail ParseRule.
	for _, bad := range []string{
		"*.com",
		"*.co.uk",
		"*.cn",
		"*.local",
		"*example.com",
		"a.*.example.com",
		"*.*.example.com",
		"example.com",
		"*.",
		"*",
	} {
		if got, err := ParseRule(2, "task_allow", ActionAllow, KindSuffixDomain, bad, ""); err == nil {
			t.Errorf("ParseRule(suffix_domain, %q) = %+v, want error", bad, got)
		}
	}

	// exact_domain must reject wildcard patterns.
	if _, err := ParseRule(3, "task_allow", ActionAllow, KindExactDomain, "*.example.com", ""); err == nil {
		t.Fatal("exact_domain must reject wildcard '*'")
	}
}

func TestOptionalPortMatching(t *testing.T) {
	rDomPort, err := ParseRule(1, "task_allow", ActionAllow, KindExactDomain, "app.example.com:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	rCIDRPort, err := ParseRule(2, "task_allow", ActionAllow, KindCIDR, "10.0.1.0/24:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	rSuffixRange, err := ParseRule(3, "task_allow", ActionAllow, KindSuffixDomain, "*.svc.example.com:8000-8090", "")
	if err != nil {
		t.Fatal(err)
	}
	rIPv6Port, err := ParseRule(4, "task_allow", ActionAllow, KindExactIP, "[2001:db8::1]:9443", "")
	if err != nil {
		t.Fatal(err)
	}
	rAnyPort, err := ParseRule(5, "task_allow", ActionAllow, KindExactDomain, "open.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	pol := CompilePolicy(1, 1, Options{Strict: true}, nil, []Rule{rDomPort, rCIDRPort, rSuffixRange, rIPv6Port, rAnyPort})

	allow := [][2]string{
		{"app.example.com:8443", "https"},
		{"10.0.1.42:8080", "http"},
		{"api.svc.example.com:8000", "http"},
		{"api.svc.example.com:8090", "http"},
		{"[2001:0DB8::1]:9443", "https"},
		{"open.example.com:80", "http"},
		{"open.example.com:12345", "https"},
	}
	for _, tc := range allow {
		if d := pol.EvalHostPort(tc[0], tc[1]); !d.Allowed {
			t.Errorf("expected allow for %q (%s), got %+v", tc[0], tc[1], d)
		}
	}

	deny := [][2]string{
		{"app.example.com", "https"},      // 443 != 8443
		{"app.example.com:443", "https"},  // 443 != 8443
		{"app.example.com:8444", "https"}, // 8444 != 8443
		{"app.example.com", ""},           // port 0 != 8443
		{"10.0.1.42:80", "http"},
		{"10.0.2.42:8080", "http"},
		{"api.svc.example.com:7999", "http"},
		{"api.svc.example.com:8091", "http"},
		{"[2001:db8::1]:443", "https"},
	}
	for _, tc := range deny {
		if d := pol.EvalHostPort(tc[0], tc[1]); d.Allowed {
			t.Errorf("expected deny for %q (%s), got %+v", tc[0], tc[1], d)
		}
	}
}

func TestStrictFailClosedAndPrecedence(t *testing.T) {
	// 1. Strict=true and empty allowlist -> deny_empty_allowlist.
	emptyPol := CompilePolicy(1, 1, Options{Strict: true}, nil, nil)
	if d := emptyPol.EvalHostPort("example.com:443", "https"); d.Allowed || d.Code != "deny_empty_allowlist" {
		t.Fatalf("empty allowlist got %+v, want deny_empty_allowlist", d)
	}

	// nil policy must also fail closed.
	var nilPol *Policy
	if d := nilPol.EvalHostPort("example.com:443", "https"); d.Allowed || d.Code != "deny_empty_allowlist" {
		t.Fatalf("nil policy got %+v, want deny_empty_allowlist", d)
	}

	// 2. Block takes precedence over allow.
	blk, err := ParseRule(10, "task_block", ActionBlock, KindExactDomain, "admin.example.com", "forbidden")
	if err != nil {
		t.Fatal(err)
	}
	alw, err := ParseRule(11, "task_allow", ActionAllow, KindSuffixDomain, "*.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	pol := CompilePolicy(1, 2, Options{Strict: true}, []Rule{blk}, []Rule{alw})
	if d := pol.EvalHostPort("admin.example.com:443", "https"); d.Allowed || d.Code != "deny_block_rule" {
		t.Fatalf("block precedence got %+v, want deny_block_rule", d)
	}
	if d := pol.EvalHostPort("app.example.com:443", "https"); !d.Allowed || d.Code != "allow_rule" {
		t.Fatalf("non-blocked sub got %+v, want allow_rule", d)
	}

	// 3. action=allow rejects fuzzy_* in ParseRule.
	for _, kind := range []RuleKind{KindFuzzyDomain, KindFuzzyIP, KindFuzzyURL} {
		if _, err := ParseRule(20, "task_allow", ActionAllow, kind, "example", ""); err == nil {
			t.Errorf("ParseRule(allow, %s) expected error", kind)
		}
	}

	// Legacy fuzzy_* allow rows ignored in strict CompilePolicy and recorded in CompileNotes.
	legacyAllow := []Rule{
		{ID: 30, Source: "task_allow", Action: ActionAllow, Kind: KindFuzzyDomain, RawPattern: "example.com", LowerSubstr: "example.com"},
		{ID: 31, Source: "task_allow", Action: ActionAllow, Kind: KindFuzzyIP, RawPattern: "10.0.", LowerSubstr: "10.0."},
		{ID: 32, Source: "task_allow", Action: ActionAllow, Kind: KindFuzzyURL, RawPattern: "/api", LowerSubstr: "/api"},
	}
	legacyPol := CompilePolicy(1, 3, Options{Strict: true}, nil, legacyAllow)
	if len(legacyPol.AllowRules) != 0 {
		t.Fatalf("strict policy must ignore legacy fuzzy allow rules, got %+v", legacyPol.AllowRules)
	}
	if len(legacyPol.CompileNotes) != 3 {
		t.Fatalf("expected 3 CompileNotes for ignored fuzzy allow rules, got %v", legacyPol.CompileNotes)
	}
	if d := legacyPol.EvalHostPort("app.example.com:443", "https"); d.Allowed || d.Code != "deny_empty_allowlist" {
		t.Fatalf("legacy fuzzy allow must not permit traffic, got %+v", d)
	}
}

func TestFuzzyIPCaseInsensitiveBlock(t *testing.T) {
	blk, err := ParseRule(1, "global_block", ActionBlock, KindFuzzyIP, "2001:DB8", "doc range")
	if err != nil {
		t.Fatal(err)
	}
	alw, err := ParseRule(2, "task_allow", ActionAllow, KindCIDR, "2001:db8::/32", "")
	if err != nil {
		t.Fatal(err)
	}
	pol := CompilePolicy(1, 1, Options{Strict: true}, []Rule{blk}, []Rule{alw})
	if d := pol.EvalHostPort("[2001:db8::42]:443", "https"); d.Allowed || d.Code != "deny_block_rule" {
		t.Fatalf("fuzzy_ip case-insensitive block failed: %+v", d)
	}
}

func TestNormalizeCIDRWidthGuard(t *testing.T) {
	cases := []struct {
		raw          string
		maskHostBits bool
		want         string
		wantErr      bool
	}{
		{"0.0.0.0/0", false, "", true},
		{"0.0.0.0/0", true, "", true},
		{"10.0.0.0/8", false, "", true},
		{"10.0.0.0/8", true, "", true},
		{"192.0.0.0/15", false, "", true},
		{"192.168.0.0/16", false, "192.168.0.0/16", false},
		{"192.168.1.5/24", false, "", true},
		{"192.168.1.5/24", true, "192.168.1.0/24", false},
		{"192.168.1.0/24", false, "192.168.1.0/24", false},
		{"::/0", false, "", true},
		{"::/0", true, "", true},
		{"2001::/16", false, "", true},
		{"2001::/31", false, "", true},
		{"2001:db8::/32", false, "2001:db8::/32", false},
		{"::ffff:10.0.0.0/104", false, "", true},
		{"::ffff:10.0.0.0/104", true, "", true},
		{"::ffff:0:0/80", false, "", true},
		{"::ffff:0:0/96", true, "", true},
		{"::ffff:192.0.2.0/120", false, "192.0.2.0/24", false},
		{"::ffff:192.0.2.5/120", true, "192.0.2.0/24", false},
		{"::ffff:192.0.2.5/120", false, "", true},
		{"not-a-cidr", false, "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeCIDR(tc.raw, tc.maskHostBits)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeCIDR(%q, %v) = %s, want error", tc.raw, tc.maskHostBits, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeCIDR(%q, %v) unexpected error: %v", tc.raw, tc.maskHostBits, err)
			continue
		}
		if got.String() != tc.want {
			t.Errorf("NormalizeCIDR(%q, %v) = %s, want %s", tc.raw, tc.maskHostBits, got, tc.want)
		}
	}

	// Block CIDR allows wider ranges (e.g. 10.0.0.0/8, fe80::/10), whereas allow CIDR enforces width.
	if _, err := ParseRule(1, "global_block", ActionBlock, KindCIDR, "10.0.0.0/8", ""); err != nil {
		t.Fatalf("block CIDR 10.0.0.0/8 should be allowed: %v", err)
	}
	if _, err := ParseRule(2, "global_block", ActionBlock, KindCIDR, "fe80::/10", ""); err != nil {
		t.Fatalf("block CIDR fe80::/10 should be allowed: %v", err)
	}
	if _, err := ParseRule(3, "task_allow", ActionAllow, KindCIDR, "10.0.0.0/8", ""); err == nil {
		t.Fatal("allow CIDR 10.0.0.0/8 must be rejected")
	}
}

func TestEvalResolvedIPsPrivateVsExplicitAllow(t *testing.T) {
	domAllow, err := ParseRule(1, "task_scope_manual", ActionAllow, KindExactDomain, "app.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{
		Strict:                  true,
		BlockPrivateUnlessAllow: true,
		BlockMetadataAlways:     true,
	}
	basePol := CompilePolicy(1, 1, opts, nil, []Rule{domAllow})

	// 1. Private / loopback / metadata rejected with explicit IP and hint for private IPs.
	for _, ipStr := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.10", "100.64.0.1", "::1"} {
		d := basePol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{netip.MustParseAddr(ipStr)})
		if d.Allowed || d.Code != "deny_resolved_internal" {
			t.Fatalf("ip %s got %+v, want deny_resolved_internal", ipStr, d)
		}
		if !strings.Contains(d.Reason, ipStr) {
			t.Fatalf("deny_resolved_internal reason %q must contain resolved IP %q", d.Reason, ipStr)
		}
		if !strings.Contains(d.Reason, "如确属授权内网目标请将该 IP/CIDR 加入人工白名单") {
			t.Fatalf("deny_resolved_internal reason %q must contain whitelist hint", d.Reason)
		}
	}
	// Metadata IP rejected with explicit IP.
	for _, meta := range []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254"} {
		d := basePol.EvalResolvedIPs("app.example.com", 80, []netip.Addr{netip.MustParseAddr(meta)})
		if d.Allowed || d.Code != "deny_resolved_internal" || !strings.Contains(d.Reason, meta) {
			t.Fatalf("metadata ip %s got %+v, want deny_resolved_internal mentioning IP", meta, d)
		}
	}

	// Public IP allowed.
	if d := basePol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{netip.MustParseAddr("93.184.216.34")}); !d.Allowed {
		t.Fatalf("public IP should be allowed, got %+v", d)
	}

	// 2. Explicit allow 10.0.0.0/24 allows resolving to 10.0.0.5 (including IPv4-mapped form).
	ipAllow, err := ParseRule(2, "task_scope_manual", ActionAllow, KindCIDR, "10.0.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	metaAllow, err := ParseRule(3, "task_scope_manual", ActionAllow, KindCIDR, "169.254.0.0/16", "")
	if err != nil {
		t.Fatal(err)
	}
	withIPPol := CompilePolicy(1, 2, opts, nil, []Rule{domAllow, ipAllow, metaAllow})
	if d := withIPPol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{netip.MustParseAddr("10.0.0.5")}); !d.Allowed {
		t.Fatalf("explicitly allowed 10.0.0.5 should pass, got %+v", d)
	}
	if d := withIPPol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.5")}); !d.Allowed {
		t.Fatalf("explicitly allowed mapped ::ffff:10.0.0.5 should pass, got %+v", d)
	}
	// Mixed public + unauthorized private IP must fail and list all resolved IPs.
	if d := withIPPol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("10.0.99.9"),
	}); d.Allowed || d.Code != "deny_resolved_internal" || !strings.Contains(d.Reason, "10.0.99.9") || !strings.Contains(d.Reason, "93.184.216.34") {
		t.Fatalf("mixed resolved IPs should deny with concrete IPs, got %+v", d)
	}

	// 3. Even with 169.254.0.0/16 in allowlist, BlockMetadataAlways blocks 169.254.169.254.
	if d := withIPPol.EvalResolvedIPs("app.example.com", 80, []netip.Addr{netip.MustParseAddr("169.254.169.254")}); d.Allowed || d.Code != "deny_resolved_internal" {
		t.Fatalf("metadata must remain blocked even with /16 allow, got %+v", d)
	}
	// Direct literal access to metadata IP is also blocked by EvalTarget.
	if d := withIPPol.EvalHostPort("169.254.169.254:80", "http"); d.Allowed || d.Code != "deny_resolved_internal" {
		t.Fatalf("literal metadata IP must be blocked, got %+v", d)
	}

	// 4. Empty resolved slice -> deny_dns_error (fail-closed).
	if d := basePol.EvalResolvedIPs("app.example.com", 443, nil); d.Allowed || d.Code != "deny_dns_error" {
		t.Fatalf("empty resolved IPs got %+v, want deny_dns_error", d)
	}

	// 5. Resolved IP hits block rule -> deny_resolved_block.
	blkCIDR, err := ParseRule(4, "global_block", ActionBlock, KindCIDR, "198.51.100.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	blkPol := CompilePolicy(1, 3, opts, []Rule{blkCIDR}, []Rule{domAllow})
	if d := blkPol.EvalResolvedIPs("app.example.com", 443, []netip.Addr{netip.MustParseAddr("198.51.100.7")}); d.Allowed || d.Code != "deny_resolved_block" || !strings.Contains(d.Reason, "198.51.100.7") {
		t.Fatalf("blocked resolved IP got %+v, want deny_resolved_block", d)
	}
}

func TestSuffixDomainRejectsPrivatePublicSuffixes(t *testing.T) {
	for _, dom := range []string{"com", "co.uk", "gov.cn", "github.io", "appspot.com", "s3.amazonaws.com", "local"} {
		if !IsPublicSuffix(dom) {
			t.Errorf("IsPublicSuffix(%q) = false, want true", dom)
		}
		if got, err := ParseRule(1, "task_allow", ActionAllow, KindSuffixDomain, "*."+dom, ""); err == nil {
			t.Errorf("ParseRule(allow, suffix_domain, *.%s) = %+v, want error", dom, got)
		}
		blk, err := ParseRule(1, "global_block", ActionBlock, KindSuffixDomain, "*."+dom, "block suffix")
		if err != nil {
			t.Errorf("ParseRule(block, suffix_domain, *.%s) unexpected error: %v", dom, err)
			continue
		}
		pol := CompilePolicy(1, 1, Options{Strict: false}, []Rule{blk}, nil)
		if d := pol.EvalHostPort("victim."+dom+":443", "https"); d.Allowed || d.Code != "deny_block_rule" {
			t.Errorf("block *.%s should deny victim.%s, got %+v", dom, dom, d)
		}
		if d := pol.EvalHostPort("evil"+dom+":443", "https"); !d.Allowed {
			t.Errorf("block *.%s must respect label boundary for evil%s, got %+v", dom, dom, d)
		}
	}
	// Block rules must still reject malformed wildcards.
	for _, bad := range []string{"*.", "*", "*example.com", "a.*.example.com", "*.*.github.io", "github.io"} {
		if got, err := ParseRule(3, "global_block", ActionBlock, KindSuffixDomain, bad, ""); err == nil {
			t.Errorf("ParseRule(block, suffix_domain, %q) = %+v, want error", bad, got)
		}
	}
	for _, dom := range []string{"example.com", "app.github.io", "corp.co.uk", "portal.test"} {
		if IsPublicSuffix(dom) {
			t.Errorf("IsPublicSuffix(%q) = true, want false", dom)
		}
		if _, err := ParseRule(2, "task_allow", ActionAllow, KindSuffixDomain, "*."+dom, ""); err != nil {
			t.Errorf("ParseRule(allow, suffix_domain, *.%s) unexpected error: %v", dom, err)
		}
	}
}

func TestNormalizeURLMapsWSAndWSS(t *testing.T) {
	cases := []struct {
		in      string
		scheme  string
		port    uint16
		normURL string
	}{
		{"ws://example.com/chat", "http", 80, "http://example.com/chat"},
		{"ws://example.com:80/chat", "http", 80, "http://example.com/chat"},
		{"ws://example.com:8080/chat", "http", 8080, "http://example.com:8080/chat"},
		{"wss://example.com/ws", "https", 443, "https://example.com/ws"},
		{"wss://example.com:443/ws", "https", 443, "https://example.com/ws"},
		{"wss://127.0.0.1:8443/ws?a=1", "https", 8443, "https://127.0.0.1:8443/ws?a=1"},
	}
	for _, tc := range cases {
		got, err := NormalizeURL(tc.in)
		if err != nil {
			t.Fatalf("NormalizeURL(%q) error: %v", tc.in, err)
		}
		if got.Scheme != tc.scheme || got.Port != tc.port || got.NormURL != tc.normURL {
			t.Fatalf("NormalizeURL(%q) = %+v, want scheme=%q port=%d normURL=%q", tc.in, got, tc.scheme, tc.port, tc.normURL)
		}
	}
}
