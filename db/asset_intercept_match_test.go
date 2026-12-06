package db

import "testing"

func rule(kind, pattern string, enabled bool) AssetInterceptRule {
	return AssetInterceptRule{Kind: kind, Pattern: pattern, Enabled: enabled}
}

func TestMatchAssetInterceptRules(t *testing.T) {
	cases := []struct {
		name    string
		rules   []AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
		wantVal string
	}{
		{"内置模糊政府域名命中", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
			[]string{"www.beijing.gov.cn"}, nil, nil, true, "www.beijing.gov.cn"},
		{"模糊教育域名命中", []AssetInterceptRule{rule("fuzzy_domain", ".edu", true)},
			[]string{"mit.edu"}, nil, nil, true, "mit.edu"},
		{"全等域名命中大小写不敏感", []AssetInterceptRule{rule("exact_domain", "Example.com", true)},
			[]string{"example.com"}, nil, nil, true, "example.com"},
		{"全等域名不命中子域", []AssetInterceptRule{rule("exact_domain", "example.com", true)},
			[]string{"a.example.com"}, nil, nil, false, ""},
		{"全等IP命中", []AssetInterceptRule{rule("exact_ip", "203.0.113.5", true)},
			nil, []string{"203.0.113.5"}, nil, true, "203.0.113.5"},
		{"模糊IP前缀命中", []AssetInterceptRule{rule("fuzzy_ip", "203.0.113.", true)},
			nil, []string{"203.0.113.99"}, nil, true, "203.0.113.99"},
		{"CIDR 命中", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"192.168.5.20"}, nil, true, "192.168.5.20"},
		{"CIDR 不命中", []AssetInterceptRule{rule("cidr", "192.168.0.0/16", true)},
			nil, []string{"10.0.0.1"}, nil, false, ""},
		{"全等URL命中", []AssetInterceptRule{rule("exact_url", "https://a.gov.cn/login", true)},
			nil, nil, []string{"https://a.gov.cn/login"}, true, "https://a.gov.cn/login"},
		{"模糊URL命中路径", []AssetInterceptRule{rule("fuzzy_url", "/admin", true)},
			nil, nil, []string{"https://x.com/admin/panel"}, true, "https://x.com/admin/panel"},
		{"禁用规则不命中", []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", false)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
		{"无规则不命中", nil, []string{"www.gov.cn"}, nil, nil, false, ""},
		{"空pattern不命中", []AssetInterceptRule{rule("fuzzy_domain", "  ", true)},
			[]string{"www.gov.cn"}, nil, nil, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, val, ok := MatchAssetInterceptRules(c.rules, c.domains, c.ips, c.urls)
			if ok != c.want {
				t.Fatalf("命中 = %v, 期望 %v (rule=%+v)", ok, c.want, r)
			}
			if ok && val != c.wantVal {
				t.Fatalf("命中值 = %q, 期望 %q", val, c.wantVal)
			}
		})
	}
}

func TestEvaluateAssetGate(t *testing.T) {
	block := []AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)}
	allow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", true)}

	// 1. 命中拦截规则 → 拒绝（拦截原因优先）。
	if d := EvaluateAssetGate(block, allow, []string{"www.gov.cn"}, nil, nil); d.Allowed {
		t.Fatal("命中拦截规则应被拒绝")
	}

	// 2. 未命中拦截、有允许规则但不命中 → 拒绝（不允许）。
	d := EvaluateAssetGate(block, allow, []string{"foo.other.com"}, nil, nil)
	if d.Allowed {
		t.Fatal("有白名单且不命中应被拒绝")
	}
	if d.Reason == "" {
		t.Fatal("拒绝应带原因")
	}

	// 3. 未命中拦截、命中允许规则 → 放行。
	if d := EvaluateAssetGate(block, allow, []string{"api.example.com"}, nil, nil); !d.Allowed {
		t.Fatal("命中白名单应放行")
	}

	// 4. 无允许规则（白名单未启用）→ 未命中拦截即放行。
	if d := EvaluateAssetGate(block, nil, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("无白名单时未命中拦截应放行")
	}

	// 5. 允许规则全部禁用 → 视为白名单未启用，放行。
	disabledAllow := []AssetInterceptRule{rule("fuzzy_domain", "example.com", false)}
	if d := EvaluateAssetGate(nil, disabledAllow, []string{"foo.other.com"}, nil, nil); !d.Allowed {
		t.Fatal("白名单全禁用时应放行")
	}

	// 6. 拦截优先于允许：同一目标既命中拦截又命中允许 → 拒绝。
	if d := EvaluateAssetGate(
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]AssetInterceptRule{rule("fuzzy_domain", ".gov.cn", true)},
		[]string{"www.gov.cn"}, nil, nil,
	); d.Allowed {
		t.Fatal("拦截应优先于允许")
	}
}

func TestAssetRecordGateUsesAffectedTargets(t *testing.T) {
	tests := []struct {
		name  string
		asset Asset
		block []AssetInterceptRule
		allow []AssetInterceptRule
		want  bool
	}{
		{
			name:  "domain derived from legacy URL",
			asset: Asset{Type: "service", URL: " portal.example:8443/app "},
			block: []AssetInterceptRule{rule("exact_domain", "PORTAL.EXAMPLE.", true)},
		},
		{
			name:  "CIDR applies to URL host",
			asset: Asset{Type: "service", URL: "http://192.0.2.25/x"},
			block: []AssetInterceptRule{rule("cidr", "192.0.2.0/24", true)},
		},
		{
			name:  "root domain is not the primary target",
			asset: Asset{Type: "subdomain", Domain: "portal.example.com", RootDomain: "example.com"},
			allow: []AssetInterceptRule{rule("exact_domain", "example.com", true)},
		},
		{
			name:  "DNS record values are checked",
			asset: Asset{Type: "subdomain", Domain: "portal.example", RecordType: "AAAA", RecordValue: []string{"2001:0db8:0000::3"}},
			block: []AssetInterceptRule{rule("exact_ip", "2001:db8::3", true)},
		},
		{
			name:  "block retains raw mapped IPv6 host prefix",
			asset: Asset{Type: "service", URL: "https://[::ffff:192.0.2.7]/"},
			block: []AssetInterceptRule{rule("fuzzy_ip", "::ffff:", true)},
		},
		{
			name:  "raw IP supplied for blocking does not widen allow rules",
			asset: Asset{Type: "service", URL: "https://[::ffff:192.0.2.7]/"},
			allow: []AssetInterceptRule{rule("fuzzy_ip", "::ffff:", true)},
		},
		{
			name:  "block retains raw mapped AAAA value",
			asset: Asset{Type: "subdomain", Domain: "record.example", RecordType: "AAAA", RecordValue: []string{"::ffff:192.0.2.7"}},
			block: []AssetInterceptRule{rule("fuzzy_ip", "::ffff:", true)},
		},
		{
			name:  "normalized primary URL is allowed",
			asset: Asset{Type: "endpoint", URL: " https://PORTAL.EXAMPLE./ "},
			allow: []AssetInterceptRule{rule("exact_url", "https://portal.example", true)},
			want:  true,
		},
		{
			name:  "secondary IP cannot authorize URL",
			asset: Asset{Type: "endpoint", URL: "https://portal.example", IP: "192.0.2.25"},
			allow: []AssetInterceptRule{rule("exact_ip", "192.0.2.25", true)},
		},
		{
			name:  "malformed URL rejected",
			asset: Asset{Type: "endpoint", URL: "https:///path"},
		},
		{
			name:  "raw trailing slash matches fuzzy_url rule",
			asset: Asset{Type: "service", URL: "https://portal.example/"},
			block: []AssetInterceptRule{rule("fuzzy_url", "portal.example/", true)},
		},
		{
			name:  "IPv4 exact_url does not authorize a mapped IPv6 URL",
			asset: Asset{Type: "service", URL: "http://[::ffff:192.0.2.7]:8080/a"},
			allow: []AssetInterceptRule{rule("exact_url", "http://192.0.2.7:8080/a", true)},
		},
		{
			name:  "exact_url matches equivalent mapped IPv6 spellings",
			asset: Asset{Type: "service", URL: "http://[::ffff:c000:207]:8080/a"},
			allow: []AssetInterceptRule{rule("exact_url", "http://[::ffff:192.0.2.7]:8080/a", true)},
			want:  true,
		},
		{
			name:  "exact_ip matches a mapped URL host",
			asset: Asset{Type: "endpoint", URL: "http://[::ffff:192.0.2.7]/a"},
			allow: []AssetInterceptRule{rule("exact_ip", "192.0.2.7", true)},
			want:  true,
		},
		{
			name:  "IPv4 CIDR matches a mapped URL host",
			asset: Asset{Type: "endpoint", URL: "http://[::ffff:192.0.2.7]/a"},
			allow: []AssetInterceptRule{rule("cidr", "192.0.2.0/24", true)},
			want:  true,
		},
		{
			name:  "exact_url distinguishes IPv6 zone interfaces",
			asset: Asset{Type: "service", URL: "http://[fe80::1%25Eth1]:8080/a"},
			block: []AssetInterceptRule{rule("exact_url", "http://[fe80::1%25Eth0]:8080/a", true)},
			want:  true,
		},
		{
			name:  "exact_url preserves IPv6 zone case",
			asset: Asset{Type: "service", URL: "http://[fe80::1%25eth0]:8080/a"},
			block: []AssetInterceptRule{rule("exact_url", "http://[fe80::1%25Eth0]:8080/a", true)},
			want:  true,
		},
		{
			name:  "exact_url matches same IPv6 zone case after address canonicalization",
			asset: Asset{Type: "service", URL: "http://[FE80:0000::0001%25Eth0]:8080/a"},
			block: []AssetInterceptRule{rule("exact_url", "http://[fe80::1%25Eth0]:8080/a", true)},
		},
		{
			name:  "exact_url allow on one IPv6 interface does not authorize another",
			asset: Asset{Type: "service", URL: "http://[fe80::1%25eth1]:8080/a"},
			allow: []AssetInterceptRule{rule("exact_url", "http://[fe80::1%25eth0]:8080/a", true)},
		},
		{
			name:  "exact_ip strips IPv6 zone and still blocks link-local URL",
			asset: Asset{Type: "service", URL: "http://[fe80::1%25Eth0]:8080/a"},
			block: []AssetInterceptRule{rule("exact_ip", "fe80::1", true)},
		},
		{
			name:  "cidr strips IPv6 zone and still blocks link-local URL",
			asset: Asset{Type: "service", URL: "http://[fe80::1%25Eth0]:8080/a"},
			block: []AssetInterceptRule{rule("cidr", "fe80::/10", true)},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.asset.EvaluateAssetRecordGate(tc.block, tc.allow); got.Allowed != tc.want {
				t.Fatalf("allowed = %v, want %v (%s)", got.Allowed, tc.want, got.Reason)
			}
		})
	}
}

func TestNormalizeAssetWriteURL(t *testing.T) {
	for _, raw := range []string{
		"",
		"   ",
		"portal.example/app",
		"portal.example:8443/app",
		"//portal.example/app",
		"https:///path",
		"ftp://portal.example/file",
	} {
		if got, host, err := NormalizeAssetWriteURL(raw); err == nil {
			t.Fatalf("NormalizeAssetWriteURL(%q) = (%q, %q), want error", raw, got, host)
		}
	}
	got, host, err := NormalizeAssetWriteURL("  https://PORTAL.EXAMPLE./app  ")
	if err != nil || got != "https://portal.example./app" || host != "portal.example" {
		t.Fatalf("NormalizeAssetWriteURL trailing dot = (%q, %q, %v)", got, host, err)
	}
	gotEth0, hostEth0, err := NormalizeAssetWriteURL("  http://[FE80::1%25Eth0]:8080/  ")
	if err != nil || gotEth0 != "http://[fe80::1%25Eth0]:8080" || hostEth0 != "fe80::1" {
		t.Fatalf("NormalizeAssetWriteURL ipv6 zone Eth0 = (%q, %q, %v)", gotEth0, hostEth0, err)
	}
	gotEth0Lower, hostEth0Lower, err := NormalizeAssetWriteURL("http://[FE80::1%25eth0]:8080/")
	if err != nil || gotEth0Lower != "http://[fe80::1%25eth0]:8080" || hostEth0Lower != "fe80::1" {
		t.Fatalf("NormalizeAssetWriteURL ipv6 zone eth0 = (%q, %q, %v)", gotEth0Lower, hostEth0Lower, err)
	}
	gotEth1, hostEth1, err := NormalizeAssetWriteURL("http://[FE80::1%25Eth1]:8080/")
	if err != nil || gotEth1 != "http://[fe80::1%25Eth1]:8080" || hostEth1 != "fe80::1" {
		t.Fatalf("NormalizeAssetWriteURL ipv6 zone Eth1 = (%q, %q, %v)", gotEth1, hostEth1, err)
	}
	if gotEth0 == gotEth0Lower || gotEth0 == gotEth1 {
		t.Fatalf("distinct IPv6 interfaces or zone cases collapsed: Eth0=%q eth0=%q Eth1=%q", gotEth0, gotEth0Lower, gotEth1)
	}
}

func TestMatchAssetInterceptRules_SuffixDomainAndFuzzyIPCase(t *testing.T) {
	if got := AssetInterceptKindLabel("suffix_domain"); got == "suffix_domain" || got == "" {
		t.Fatalf("AssetInterceptKindLabel(suffix_domain) = %q, want Chinese label", got)
	}
	cases := []struct {
		name    string
		r       AssetInterceptRule
		domains []string
		ips     []string
		urls    []string
		want    bool
	}{
		{"suffix_domain matches subdomain", rule("suffix_domain", "*.example.com", true), []string{"a.example.com"}, nil, nil, true},
		{"suffix_domain matches deep subdomain", rule("suffix_domain", "*.example.com", true), []string{"a.b.example.com."}, nil, nil, true},
		{"suffix_domain excludes apex", rule("suffix_domain", "*.example.com", true), []string{"example.com"}, nil, nil, false},
		{"suffix_domain rejects substring suffix", rule("suffix_domain", "*.example.com", true), []string{"evilexample.com"}, nil, nil, false},
		{"suffix_domain rejects trailing tld", rule("suffix_domain", "*.example.com", true), []string{"example.com.evil.test"}, nil, nil, false},
		{"fuzzy_ip case insensitive ipv6", rule("fuzzy_ip", "2001:DB8", true), nil, []string{"2001:db8::42"}, nil, true},
		{"exact_domain with port matches URL", rule("exact_domain", "app.example.com:8443", true), []string{"app.example.com"}, nil, []string{"https://app.example.com:8443/x"}, true},
		{"exact_domain with port rejects other port", rule("exact_domain", "app.example.com:8443", true), []string{"app.example.com"}, nil, []string{"https://app.example.com/x"}, false},
		{"suffix_domain with port matches URL", rule("suffix_domain", "*.example.com:8443", true), []string{"api.example.com"}, nil, []string{"https://api.example.com:8443/v1"}, true},
		{"suffix_domain with port rejects other port", rule("suffix_domain", "*.example.com:8443", true), []string{"api.example.com"}, nil, []string{"https://api.example.com:443/v1"}, false},
		{"cidr with port matches URL", rule("cidr", "10.0.1.0/24:8080", true), nil, []string{"10.0.1.5"}, []string{"http://10.0.1.5:8080/"}, true},
		{"cidr with port rejects other port", rule("cidr", "10.0.1.0/24:8080", true), nil, []string{"10.0.1.5"}, []string{"http://10.0.1.5:80/"}, false},
		{"exact_ip with port matches URL", rule("exact_ip", "10.0.1.5:8080", true), nil, []string{"10.0.1.5"}, []string{"http://10.0.1.5:8080/"}, true},
		{"exact_ip with port rejects other port", rule("exact_ip", "10.0.1.5:8080", true), nil, []string{"10.0.1.5"}, []string{"http://10.0.1.5:9090/"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{tc.r}, tc.domains, tc.ips, tc.urls)
			if ok != tc.want {
				t.Fatalf("MatchAssetInterceptRules(%+v) = %v, want %v", tc.r, ok, tc.want)
			}
		})
	}
}

func TestStrictScopeSchemaMigrationsAndCompanySource(t *testing.T) {
	required := []string{
		"ALTER TABLE tasks ADD COLUMN IF NOT EXISTS strict_scope BOOLEAN NOT NULL DEFAULT false",
		"ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS strict_scope BOOLEAN NOT NULL DEFAULT false",
		"ALTER TABLE company_scope ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'manual'",
		"ck_company_scope_source",
		"ALTER TABLE mcp_servers ADD COLUMN IF NOT EXISTS allow_in_strict_scope BOOLEAN NOT NULL DEFAULT false",
		"asset_intercept_rules_kind_check",
		"task_intercept_rules_kind_check",
		"'suffix_domain'",
	}
	for _, snippet := range required {
		if !containsFoldWhitespace(schemaSQL, snippet) {
			t.Errorf("schema.sql missing expected idempotent migration snippet: %s", snippet)
		}
	}
	if normalizeCompanyScopeSource("") != "manual" || normalizeCompanyScopeSource("manual") != "manual" || normalizeCompanyScopeSource("agent") != "agent" ||
		normalizeCompanyScopeSource("sync") != "sync" || normalizeCompanyScopeSource("scopesentry") != "sync" {
		t.Fatal("unexpected normalizeCompanyScopeSource behavior")
	}
	if !containsFoldWhitespace(schemaSQL, "CHECK (source IN ('manual','agent','sync'))") {
		t.Fatal("schema.sql ck_company_scope_source must allow 'sync'")
	}
	// Verify DB-layer idempotency when PostgreSQL is configured.
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-applying schema.sql must be idempotent: %v", err)
	}
	strict := true
	task, err := d.CreateTaskWithOptions("strict task", "goal", TaskCreateOptions{StrictScope: &strict})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if !task.StrictScope {
		t.Fatal("expected created task.StrictScope == true")
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil || !got.StrictScope {
		t.Fatalf("GetTask strict_scope = (%+v, %v), want true", got, err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "allow", "suffix_domain", "*.example.com", "ok", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule(suffix_domain) failed: %v", err)
	}
}

func containsFoldWhitespace(haystack, needle string) bool {
	norm := func(s string) string {
		var out []byte
		inSpace := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				if !inSpace {
					out = append(out, ' ')
					inSpace = true
				}
				continue
			}
			inSpace = false
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
		return string(out)
	}
	nh, nn := norm(haystack), norm(needle)
	for i := 0; i+len(nn) <= len(nh); i++ {
		if nh[i:i+len(nn)] == nn {
			return true
		}
	}
	return false
}
