package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestTaskScopeNetwork(t *testing.T) {
	for _, tc := range []struct {
		input string
		mask  bool
		want  string
	}{
		{"::ffff:192.0.2.5/120", true, "192.0.2.0/24"},
		{"192.0.2.5/24", true, "192.0.2.0/24"},
		{"2001:db8::7/64", true, "2001:db8::/64"},
		{"::ffff:192.0.2.5/95", true, ""},
		{"::ffff:192.0.2.5/96", true, ""},
		{"::ffff:192.0.2.5/120", false, ""},
		{"::ffff:192.0.2.0/120", false, "192.0.2.0/24"},
		{"::ffff:192.0.2.5/128", false, "192.0.2.5/32"},
		// Zero host bits must STILL fail width guardrails (fixes bypass where prefix == network).
		{"0.0.0.0/0", false, ""},
		{"0.0.0.0/0", true, ""},
		{"10.0.0.0/8", false, ""},
		{"10.0.0.0/8", true, ""},
		{"192.0.0.0/15", false, ""},
		{"192.168.0.0/16", false, "192.168.0.0/16"},
		{"::/0", false, ""},
		{"::/0", true, ""},
		{"2001::/16", false, ""},
		{"2001:db8::/32", false, "2001:db8::/32"},
		{"::ffff:10.0.0.0/104", false, ""},
		{"::ffff:10.0.0.0/104", true, ""},
		{"::ffff:0:0/80", false, ""},
	} {
		got, err := taskScopeNetwork(tc.input, tc.mask)
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("taskScopeNetwork(%q, %t) = (%q, %v), want %q", tc.input, tc.mask, got, err, tc.want)
		}
	}
}

func TestTaskScopeUpsertQueryMonotonicManualUpgrade(t *testing.T) {
	manualQ := taskScopeUpsertQuery("manual")
	if !strings.Contains(manualQ, "DO UPDATE SET") || !strings.Contains(manualQ, "source = 'manual'") || !strings.Contains(manualQ, "WHERE task_scope.source <> 'manual'") {
		t.Fatalf("manual upsert query must monotonically upgrade source to manual: %s", manualQ)
	}
	if !strings.Contains(manualQ, "ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''))") {
		t.Fatalf("manual upsert query must target uq_task_scope_v2 index expressions: %s", manualQ)
	}
	for _, src := range []string{"agent", "auto"} {
		q := taskScopeUpsertQuery(src)
		if !strings.Contains(q, "ON CONFLICT DO NOTHING") || strings.Contains(q, "DO UPDATE") {
			t.Fatalf("%s upsert query must stay ON CONFLICT DO NOTHING: %s", src, q)
		}
	}
}

func TestTaskScope_ManualUpgradeOnConflict(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("manual upgrade", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()

	// 1. Agent writes sub.example.com first.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "sub.example.com", "agent note", "agent"); err != nil {
		t.Fatal(err)
	}
	manual, err := as.ListManualTaskScope(task.ID)
	if err != nil || len(manual) != 0 {
		t.Fatalf("expected 0 manual scopes after agent insert, got %+v (err=%v)", manual, err)
	}

	// 2. Manual writes same domain -> must upgrade source from agent to manual.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "sub.example.com", "operator approved", "manual"); err != nil {
		t.Fatal(err)
	}
	manual, err = as.ListManualTaskScope(task.ID)
	if err != nil || len(manual) != 1 || manual[0].Source != "manual" || manual[0].Reason != "operator approved" {
		t.Fatalf("expected upgraded manual scope, got %+v (err=%v)", manual, err)
	}

	// 3. Agent/auto writes same domain -> must NOT downgrade manual.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "sub.example.com", "agent overwrite", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddAutoScope(task.ID, "subdomain", "sub.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	manual, err = as.ListManualTaskScope(task.ID)
	if err != nil || len(manual) != 1 || manual[0].Source != "manual" || manual[0].Reason != "operator approved" {
		t.Fatalf("manual scope must not downgrade, got %+v (err=%v)", manual, err)
	}
}

func TestTaskScope_CIDRWidthZeroHostBits(t *testing.T) {
	as := &AssetStore{}
	for _, src := range []string{"agent", "manual"} {
		for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/8", "::/0", "2001::/16", "::ffff:10.0.0.0/104"} {
			if _, err := as.AddAgentScope(1, "cidr", cidr, "fixture", src); err == nil {
				t.Errorf("AddAgentScope(cidr=%q, source=%q) expected over-broad error, got nil", cidr, src)
			}
		}
	}
}

func TestIPToHostCIDR(t *testing.T) {
	cases := []struct{ in, want string }{
		{"203.0.113.5", "203.0.113.5/32"},
		{"2001:0db8::1", "2001:db8::1/128"},
		{"fe80::1%Eth0", "fe80::1/128"},
		{"::ffff:203.0.113.5", "203.0.113.5/32"},
		{"::ffff:cb00:7105", "203.0.113.5/32"},
		{"::ffff:203.0.113.5%Eth0", "203.0.113.5/32"},
		{"example.com", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := ipToHostCIDR(c.in); got != c.want {
			t.Errorf("ipToHostCIDR(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestTaskScopeNetworkStoredWithRequestedBoundary(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("scope boundary", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	as := d.Assets()
	for _, tc := range []struct{ kind, input, source, want string }{
		{"ip", "::ffff:192.0.2.7", "agent", "192.0.2.7/32"},
		{"cidr", "::ffff:192.0.2.7/120", "agent", ""},
		{"ip", "::ffff:192.0.2.7/120", "manual", ""},
		{"cidr", "::ffff:192.0.2.7/120", "manual", "192.0.2.0/24"},
	} {
		got, err := as.AddAgentScope(task.ID, tc.kind, tc.input, "fixture", tc.source)
		if (err != nil) != (tc.want == "") || got.Net != tc.want {
			t.Fatalf("AddAgentScope(%q, %q, %q) = %q, %v", tc.kind, tc.input, tc.source, got.Net, err)
		}
	}
	scopes, err := as.ListTaskScope(task.ID)
	if err != nil || len(scopes) != 2 {
		t.Fatalf("stored scopes=%+v err=%v", scopes, err)
	}
}

func TestAssetURLPersistenceKeysAndIPLiteralCoverage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	suffix := time.Now().UnixNano()
	legacyDomain := fmt.Sprintf("legacy-dot-%d.example", suffix)
	legacyURL := fmt.Sprintf("https://%s./app-%d", legacyDomain, suffix)
	legacyUpperURL := fmt.Sprintf("  https://LEGACY-DOT-%d.EXAMPLE./app-%d  ", suffix, suffix)
	zone0 := fmt.Sprintf("Eth0_%d", suffix)
	zone0Lower := fmt.Sprintf("eth0_%d", suffix)
	zone1 := fmt.Sprintf("Eth1_%d", suffix)
	ipLiteral := fmt.Sprintf("203.0.113.%d", (suffix%200)+10)
	mappedIP := fmt.Sprintf("198.51.100.%d", (suffix%200)+10)
	mappedDomain := "::ffff:" + mappedIP

	task, err := d.CreateTask("ip literal url coverage", "verify keys and coverage", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()

	// Snapshot pre-existing root_domain rows for shared IP literals so cleanup
	// only removes rows newly created by this test and never touches pre-existing data.
	existingRootID := func(domain string) int64 {
		var id int64
		_ = d.QueryRow(`SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, domain).Scan(&id)
		return id
	}
	preExistingRoots := map[string]int64{
		legacyDomain:                        existingRootID(legacyDomain),
		ipLiteral:                           existingRootID(ipLiteral),
		mappedDomain:                        existingRootID(mappedDomain),
		"fe80::1%" + strings.ToLower(zone0): existingRootID("fe80::1%" + strings.ToLower(zone0)),
		"fe80::1%" + strings.ToLower(zone1): existingRootID("fe80::1%" + strings.ToLower(zone1)),
	}
	var createdIDs []int64
	trackID := func(id int64) {
		if id > 0 {
			createdIDs = append(createdIDs, id)
		}
	}
	t.Cleanup(func() {
		for domain, priorID := range preExistingRoots {
			curID := existingRootID(domain)
			if curID == 0 {
				continue
			}
			if priorID == 0 {
				createdIDs = append(createdIDs, curID)
			} else {
				_, _ = d.Exec(`UPDATE assets SET task_ids = array_remove(task_ids, $1) WHERE id = $2`, task.ID, curID)
			}
		}
		if len(createdIDs) > 0 {
			_, _ = as.DeleteByIDs(createdIDs)
		}
		_ = d.DeleteTask(task.ID)
	})

	// 1. Legacy trailing-dot URL must deduplicate to the same asset row ID on rewrite.
	var legacyID int64
	if err := d.QueryRow(`INSERT INTO assets(type, url, service_type, service_name, domain, port, root_domain, task_ids)
		VALUES ('service', $1, 'http', 'HTTPS', $2, 443, $3, ARRAY[$4]::bigint[])
		RETURNING id`, legacyURL, legacyDomain+".", legacyDomain, task.ID).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	trackID(legacyID)
	rewrittenID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    legacyUpperURL,
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rewrittenID != legacyID {
		trackID(rewrittenID)
		t.Fatalf("trailing-dot URL rewrite created new asset id=%d, want legacy id=%d", rewrittenID, legacyID)
	}

	// 2. Distinct IPv6 zone IDs and distinct zone cases must remain distinct stored assets,
	// and passing both domain and URL (as Worker does) must register an IP scope, never subdomain.
	eth0URL := fmt.Sprintf("http://[fe80::1%%25%s]:8080/a-%d", zone0, suffix)
	eth0LowerURL := fmt.Sprintf("http://[fe80::1%%25%s]:8080/a-%d", zone0Lower, suffix)
	eth1URL := fmt.Sprintf("http://[fe80::1%%25%s]:8080/a-%d", zone1, suffix)
	eth0ID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: eth0URL, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(eth0ID)
	eth0LowerID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: eth0LowerURL, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(eth0LowerID)
	eth1ID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: eth1URL, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(eth1ID)
	if eth0ID == eth0LowerID || eth0ID == eth1ID {
		t.Fatalf("distinct IPv6 zone URLs/cases merged: eth0=%d eth0Lower=%d eth1=%d", eth0ID, eth0LowerID, eth1ID)
	}
	if err := as.AddAutoScope(task.ID, "service", "fe80::1%"+zone0, eth0URL, ""); err != nil {
		t.Fatal(err)
	}
	scopes, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawLinkLocalIP bool
	for _, sc := range scopes {
		if sc.Kind == "subdomain" && strings.Contains(strings.ToLower(sc.Domain), "fe80::1") {
			t.Fatalf("zoned IPv6 host was wrongly registered as subdomain scope: %+v", sc)
		}
		if sc.Kind == "ip" && sc.Net == "fe80::1/128" {
			sawLinkLocalIP = true
		}
	}
	if !sawLinkLocalIP {
		t.Fatalf("zoned IPv6 service did not register fe80::1/128 ip scope: %+v", scopes)
	}

	// 3. Plain IPv4-literal and IPv4-mapped IPv6 services/endpoints without supplementary IP column
	// must be included in TaskCoverage, TaskCoverageWithSources, ListUntestedAssetsWithSources, and BuildCoverageGraph.
	svcURL := fmt.Sprintf("http://%s:8080/health-%d", ipLiteral, suffix)
	epURL := fmt.Sprintf("http://%s:8080/api-%d", ipLiteral, suffix)
	mappedSvcURL := fmt.Sprintf("http://[::ffff:%s]:8080/mapped-%d", mappedIP, suffix)
	svcID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: svcURL, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(svcID)
	epID, err := as.UpsertEndpoint(UpsertEndpointReq{URL: epURL, Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(epID)
	mappedSvcID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: mappedSvcURL, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	trackID(mappedSvcID)
	if err := as.AddAutoScope(task.ID, "service", "", svcURL, ""); err != nil {
		t.Fatal(err)
	}
	// Pass both domain and URL (as Worker does) for IPv4-mapped IPv6.
	if err := as.AddAutoScope(task.ID, "service", mappedDomain, mappedSvcURL, ""); err != nil {
		t.Fatal(err)
	}

	cov, err := as.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator < 4 {
		t.Fatalf("TaskCoverage missed IP-literal/mapped/zoned URL assets: %+v", cov)
	}
	covCtx, err := as.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if covCtx.Denominator < 4 {
		t.Fatalf("TaskCoverageWithSources missed IP-literal/mapped/zoned URL assets: %+v", covCtx)
	}
	untested, total, err := as.ListUntestedAssetsWithSources(task.ID, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int64]bool{}
	for _, a := range untested {
		seen[a.ID] = true
	}
	for _, wantID := range []int64{eth0ID, svcID, epID, mappedSvcID} {
		if !seen[wantID] {
			t.Fatalf("ListUntestedAssetsWithSources missed asset id=%d: total=%d items=%+v", wantID, total, untested)
		}
	}
	graph, err := as.BuildCoverageGraph(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	graphSeen := map[int64]bool{}
	for _, n := range graph.Nodes {
		graphSeen[n.AssetID] = true
	}
	for _, wantID := range []int64{eth0ID, svcID, epID, mappedSvcID} {
		if !graphSeen[wantID] {
			t.Fatalf("BuildCoverageGraph missed asset id=%d", wantID)
		}
	}
}
