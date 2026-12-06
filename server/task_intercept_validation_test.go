package server

import "testing"

func TestValidateAssetInterceptRuleReq_StrictKinds(t *testing.T) {
	valid := []assetInterceptRuleReq{
		{Kind: "exact_domain", Pattern: "  Example.COM  "},
		{Kind: "exact_domain", Pattern: "app.example.com:8443"},
		{Kind: "exact_domain", Pattern: "例子.测试"},
		{Kind: "suffix_domain", Pattern: "*.example.com"},
		{Kind: "suffix_domain", Pattern: "*.example.com:8443"},
		{Kind: "suffix_domain", Pattern: "*.example.com:8000-8090"},
		{Kind: "suffix_domain", Pattern: "*.github.io"},  // public/private suffix permitted for block rules
		{Kind: "suffix_domain", Pattern: "*.co.uk"},      // ICANN public suffix permitted for block rules
		{Kind: "suffix_domain", Pattern: "*.gov.cn"},     // public suffix permitted for block rules
		{Kind: "suffix_domain", Pattern: "*.com"},        // bare TLD suffix permitted for block rules
		{Kind: "exact_ip", Pattern: "203.0.113.5"},
		{Kind: "exact_ip", Pattern: "203.0.113.5:8080"},
		{Kind: "exact_ip", Pattern: "2001:db8::1"},
		{Kind: "exact_ip", Pattern: "[2001:db8::1]:8443"},
		{Kind: "cidr", Pattern: "192.168.0.0/16"},
		{Kind: "cidr", Pattern: "10.0.0.0/8"}, // wide CIDR permitted for block rules
		{Kind: "cidr", Pattern: "fe80::/10"},  // wide IPv6 CIDR permitted for block rules
		{Kind: "cidr", Pattern: "10.0.1.0/24:8080"},
		{Kind: "cidr", Pattern: "[2001:db8::/32]:8443"},
		{Kind: "exact_url", Pattern: "https://a.gov.cn/login"},
		{Kind: "fuzzy_domain", Pattern: ".gov.cn"},
		{Kind: "fuzzy_ip", Pattern: "203.0.113."},
		{Kind: "fuzzy_url", Pattern: "/admin"},
	}
	for _, tc := range valid {
		req := tc
		if err := validateAssetInterceptRuleReq(&req); err != nil {
			t.Errorf("validateAssetInterceptRuleReq(%+v) unexpected error: %v", tc, err)
		}
	}

	invalid := []assetInterceptRuleReq{
		{Kind: "exact_domain", Pattern: ""},
		{Kind: "exact_domain", Pattern: "*.example.com"},
		{Kind: "exact_domain", Pattern: "foo*.example.com"},
		{Kind: "exact_domain", Pattern: "192.0.2.1"},
		{Kind: "exact_domain", Pattern: "2130706433"},
		{Kind: "suffix_domain", Pattern: "*."},
		{Kind: "suffix_domain", Pattern: "*"},
		{Kind: "suffix_domain", Pattern: "*example.com"},
		{Kind: "suffix_domain", Pattern: "a.*.example.com"},
		{Kind: "suffix_domain", Pattern: "example.com"},
		{Kind: "exact_ip", Pattern: "not-an-ip"},
		{Kind: "exact_ip", Pattern: "2130706433"},
		{Kind: "exact_ip", Pattern: "0177.0.0.1"},
		{Kind: "exact_ip", Pattern: "127.1"},
		{Kind: "cidr", Pattern: "bad-cidr"},
		{Kind: "exact_url", Pattern: "ftp://example.com/a"},
		{Kind: "exact_url", Pattern: "http://allowed.com@evil.com/"},
		{Kind: "unknown", Pattern: "example.com"},
	}
	for _, tc := range invalid {
		req := tc
		if err := validateAssetInterceptRuleReq(&req); err == nil {
			t.Errorf("validateAssetInterceptRuleReq(%+v) expected error, got nil", tc)
		}
	}
}

func TestValidateTaskInterceptRuleReq_AllowRejectsFuzzyAndBroadCIDR(t *testing.T) {
	// allow forbids fuzzy_*
	for _, kind := range []string{"fuzzy_domain", "fuzzy_ip", "fuzzy_url"} {
		req := taskInterceptRuleReq{Action: "allow", Kind: kind, Pattern: "example.com"}
		if err := validateTaskInterceptRuleReq(&req); err == nil {
			t.Errorf("allow + %s must be rejected", kind)
		}
	}
	// allow forbids over-broad CIDRs
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/8", "::/0", "2001::/16"} {
		req := taskInterceptRuleReq{Action: "allow", Kind: "cidr", Pattern: cidr}
		if err := validateTaskInterceptRuleReq(&req); err == nil {
			t.Errorf("allow + broad cidr %s must be rejected", cidr)
		}
	}
	// allow forbids '*' in exact_domain
	reqWild := taskInterceptRuleReq{Action: "allow", Kind: "exact_domain", Pattern: "*.example.com"}
	if err := validateTaskInterceptRuleReq(&reqWild); err == nil {
		t.Fatal("allow + exact_domain wildcard must be rejected")
	}
	// allow forbids public suffixes (including private suffixes like *.github.io),
	// whereas block retains compiling and enforcing suffix blacklists.
	for _, pat := range []string{"*.com", "*.co.uk", "*.gov.cn", "*.github.io", "*.appspot.com"} {
		reqAllow := taskInterceptRuleReq{Action: "allow", Kind: "suffix_domain", Pattern: pat}
		if err := validateTaskInterceptRuleReq(&reqAllow); err == nil {
			t.Errorf("allow + public suffix %s must be rejected", pat)
		}
		reqBlock := taskInterceptRuleReq{Action: "block", Kind: "suffix_domain", Pattern: pat}
		if err := validateTaskInterceptRuleReq(&reqBlock); err != nil {
			t.Errorf("block + public suffix %s unexpected error: %v", pat, err)
		}
	}

	// allow accepts structured rules including optional ports
	okAllow := []taskInterceptRuleReq{
		{Action: "allow", Kind: "exact_domain", Pattern: "app.example.com:8443"},
		{Action: "allow", Kind: "suffix_domain", Pattern: "*.example.com"},
		{Action: "allow", Kind: "suffix_domain", Pattern: "*.example.com:8443"},
		{Action: "allow", Kind: "exact_ip", Pattern: "10.0.1.5:8080"},
		{Action: "allow", Kind: "exact_ip", Pattern: "[2001:db8::1]:8443"},
		{Action: "allow", Kind: "cidr", Pattern: "10.0.1.0/24:8080"},
		{Action: "allow", Kind: "cidr", Pattern: "[2001:db8::/32]:8443"},
		{Action: "allow", Kind: "exact_url", Pattern: "https://app.example.com/health"},
	}
	for _, tc := range okAllow {
		req := tc
		if err := validateTaskInterceptRuleReq(&req); err != nil {
			t.Errorf("validateTaskInterceptRuleReq(%+v) unexpected error: %v", tc, err)
		}
	}

	// Empty action defaults to block and keeps fuzzy_* working for blacklists.
	defBlock := taskInterceptRuleReq{Kind: "fuzzy_domain", Pattern: "  .gov.cn  "}
	if err := validateTaskInterceptRuleReq(&defBlock); err != nil || defBlock.Action != "block" || defBlock.Pattern != ".gov.cn" {
		t.Fatalf("default block rule = (%+v, %v)", defBlock, err)
	}

	// buildTaskInterceptRules rejects allow+fuzzy inside task creation / template payload.
	if _, err := buildTaskInterceptRules([]taskInterceptRuleReq{
		{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: "example.com"},
	}); err == nil {
		t.Fatal("buildTaskInterceptRules must reject allow + fuzzy_domain")
	}
}
