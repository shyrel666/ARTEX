package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/internal/pgtest"
)

// testSetup opens a DB and returns both stores. Skips if no PG.
func testSetup(t *testing.T) (*DB, *AssetStore, *CompanyStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return d, d.Assets(), d.Companies()
}

// deleteAsset removes one v2 asset by id.
func deleteAsset(d *DB, id int64) {
	d.Exec(`DELETE FROM assets WHERE id = $1`, id)
}

// =====================================================================
// RootDomain
// =====================================================================

func TestUpsertRootDomain(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "roottest.io", ICP: "A12345", TaskID: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id1)
	if id1 == 0 {
		t.Fatal("expected non-zero id")
	}

	// upsert again — same id (dedup), ICP preserved
	id2, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "roottest.io", TaskID: 2})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("dedup failed: %d != %d", id2, id1)
	}

	// task_ids should now contain both 1 and 2
	var taskIDs []byte
	d.QueryRow(`SELECT task_ids FROM assets WHERE id = $1`, id1).Scan(&taskIDs)

	// ICP should still be set (COALESCE keeps existing)
	var icp *string
	d.QueryRow(`SELECT icp FROM assets WHERE id = $1`, id1).Scan(&icp)
	if icp == nil || *icp != "A12345" {
		t.Errorf("ICP not preserved: %v", icp)
	}
}

func TestUpsertRootDomainEmpty(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	_, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: ""})
	if err == nil {
		t.Error("expected error for empty domain")
	}
}

// =====================================================================
// IP
// =====================================================================

func TestUpsertIP(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertIP(UpsertIPReq{
		IP:        "192.168.10.5",
		OpenPorts: []PortService{{Port: 22, Service: "ssh"}, {Port: 80, Service: "http"}},
		TaskID:    1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id1)

	// c_segment should be 192.168.10.0/24
	var cseg *string
	d.QueryRow(`SELECT c_segment::text FROM assets WHERE id = $1`, id1).Scan(&cseg)
	if cseg == nil || *cseg != "192.168.10.0/24" {
		t.Errorf("c_segment: want 192.168.10.0/24, got %v", cseg)
	}

	// append another port via UpsertIP (merge)
	id2, err := av2.UpsertIP(UpsertIPReq{
		IP:        "192.168.10.5",
		OpenPorts: []PortService{{Port: 443, Service: "https"}},
		TaskID:    2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("dedup failed: %d != %d", id2, id1)
	}

	// verify all 3 ports present
	var cnt int
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE id = $1`, id1).Scan(&cnt)
	if cnt != 3 {
		t.Errorf("open_ports merge: want 3 ports, got %d", cnt)
	}
}

func TestUpsertIPBoundDomains(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id, err := av2.UpsertIP(UpsertIPReq{
		IP:           "10.1.2.3",
		BoundDomains: []string{"a.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	// append a second domain
	id2, err := av2.UpsertIP(UpsertIPReq{
		IP:           "10.1.2.3",
		BoundDomains: []string{"b.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id {
		t.Errorf("dedup failed: %d != %d", id2, id)
	}

	var cnt int
	d.QueryRow(`SELECT array_length(bound_domains, 1) FROM assets WHERE id = $1`, id).Scan(&cnt)
	if cnt != 2 {
		t.Errorf("bound_domains merge: want 2, got %d", cnt)
	}
}

func TestAppendIPPort(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id, err := av2.UpsertIP(UpsertIPReq{IP: "10.9.8.7"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	if err := av2.AppendIPPort("10.9.8.7", 3306, "mysql"); err != nil {
		t.Fatal(err)
	}
	if err := av2.AppendIPPort("10.9.8.7", 22, "ssh"); err != nil {
		t.Fatal(err)
	}

	var cnt int
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE id = $1`, id).Scan(&cnt)
	if cnt != 2 {
		t.Errorf("AppendIPPort: want 2 ports, got %d", cnt)
	}
}

// =====================================================================
// Subdomain
// =====================================================================

func TestUpsertSubdomain(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id, err := av2.UpsertSubdomain(UpsertSubdomainReq{
		Domain:      "sub.subdtest.com",
		RecordType:  "A",
		RecordValue: []string{"1.2.3.4"},
		ICP:         "B99",
		TaskID:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('sub.subdtest.com', 'subdtest.com') OR ip = '1.2.3.4'`)

	if id == 0 {
		t.Fatal("expected non-zero id")
	}

	// verify root_domain auto-populated
	var rootDomain string
	d.QueryRow(`SELECT COALESCE(root_domain,'') FROM assets WHERE id = $1`, id).Scan(&rootDomain)
	if rootDomain != "subdtest.com" {
		t.Errorf("root_domain: want subdtest.com, got %q", rootDomain)
	}

	// side effect: root domain asset should exist
	var rootCnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type = 'root_domain' AND domain = 'subdtest.com'`).Scan(&rootCnt)
	if rootCnt != 1 {
		t.Error("side-effect root domain not created")
	}

	// side effect: IP asset with bound_domain
	var ipCnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type = 'ip' AND ip = '1.2.3.4'`).Scan(&ipCnt)
	if ipCnt != 1 {
		t.Error("side-effect IP asset not created")
	}
}

func TestUpsertSubdomainDedup(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertSubdomain(UpsertSubdomainReq{Domain: "dedup.subdtest2.net", RecordType: "A", RecordValue: []string{"5.5.5.5"}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('dedup.subdtest2.net', 'subdtest2.net') OR ip = '5.5.5.5'`)

	id2, err := av2.UpsertSubdomain(UpsertSubdomainReq{Domain: "dedup.subdtest2.net", RecordType: "A", RecordValue: []string{"5.5.5.5"}})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("subdomain dedup failed: %d vs %d", id2, id1)
	}
}

// =====================================================================
// App
// =====================================================================

func TestUpsertAppByBundle(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertApp(UpsertAppReq{Name: "MyApp", BundleID: "com.example.myapp", Category: "tools"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id1)

	// dedup by bundle
	id2, err := av2.UpsertApp(UpsertAppReq{Name: "MyApp Updated", BundleID: "com.example.myapp"})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("app bundle dedup failed: %d vs %d", id2, id1)
	}
}

func TestUpsertAppByName(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertApp(UpsertAppReq{Name: "UniqueAppNoBundle", Category: "utility"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id1)

	id2, err := av2.UpsertApp(UpsertAppReq{Name: "UniqueAppNoBundle"})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("app name dedup failed: %d vs %d", id2, id1)
	}
}

// =====================================================================
// HTTPService
// =====================================================================

func TestUpsertHTTPService(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	sc := 200
	cl := int64(1024)
	id1, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:           "https://www.httptest.example.com/",
		Technologies:  []string{"nginx", "vue"},
		StatusCode:    &sc,
		ContentLength: &cl,
		PageTitle:     "Test Site",
		TaskID:        1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE url = 'https://www.httptest.example.com' OR domain = 'www.httptest.example.com' OR domain = 'httptest.example.com'`)

	if id1 == 0 {
		t.Fatal("expected non-zero id")
	}

	// verify technology was stored
	var techCnt int
	d.QueryRow(`SELECT array_length(technologies, 1) FROM assets WHERE id = $1`, id1).Scan(&techCnt)
	if techCnt != 2 {
		t.Errorf("technologies: want 2, got %d", techCnt)
	}

	// upsert again with additional tech → should merge (append)
	id2, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          "https://www.httptest.example.com/",
		Technologies: []string{"react", "webpack"},
		TaskID:       2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("http service dedup failed: %d vs %d", id2, id1)
	}

	d.QueryRow(`SELECT array_length(technologies, 1) FROM assets WHERE id = $1`, id1).Scan(&techCnt)
	if techCnt != 4 {
		t.Errorf("technologies merge: want 4, got %d", techCnt)
	}
}

func TestUpsertHTTPServiceAuthAppend(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	auth1 := []map[string]any{{"type": "basic", "username": "admin", "password": "pass"}}
	id1, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    "http://authtest.example.org/",
		Auth:   auth1,
		TaskID: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE url = 'http://authtest.example.org' OR domain IN ('authtest.example.org', 'example.org')`)

	auth2 := []map[string]any{{"type": "bearer", "token": "tok123"}}
	id2, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    "http://authtest.example.org/",
		Auth:   auth2,
		TaskID: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("dedup failed: %d vs %d", id2, id1)
	}

	// auth should have 2 items now
	var authCnt int
	d.QueryRow(`SELECT cardinality(auth) FROM assets WHERE id = $1`, id1).Scan(&authCnt)
	if authCnt != 2 {
		t.Errorf("auth append: want 2, got %d", authCnt)
	}
}

// =====================================================================
// OtherService
// =====================================================================

func TestUpsertOtherService(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id1, err := av2.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "172.16.0.1",
		Port:        22,
		ServiceName: "ssh",
		TaskID:      1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE (type = 'service' AND service_name = 'ssh' AND ip = '172.16.0.1') OR (type = 'ip' AND ip = '172.16.0.1')`)

	if id1 == 0 {
		t.Fatal("expected non-zero id")
	}

	// dedup
	id2, err := av2.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "172.16.0.1",
		Port:        22,
		ServiceName: "ssh",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("other service dedup failed: %d vs %d", id2, id1)
	}

	// side-effect: IP asset should have port 22 in open_ports
	var cnt int
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='172.16.0.1'`).Scan(&cnt)
	if cnt == 0 {
		t.Error("side-effect: IP open_ports not populated")
	}
}

func TestUpsertOtherServiceAuthAppend(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	auth1 := []map[string]any{{"username": "admin", "password": "secret"}}
	id1, err := av2.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "10.5.5.5",
		Port:        3306,
		ServiceName: "mysql",
		Auth:        auth1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE (type = 'service' AND ip = '10.5.5.5') OR (type = 'ip' AND ip = '10.5.5.5')`)

	auth2 := []map[string]any{{"username": "root", "password": "root"}}
	id2, err := av2.UpsertOtherService(UpsertOtherServiceReq{
		IP:          "10.5.5.5",
		Port:        3306,
		ServiceName: "mysql",
		Auth:        auth2,
	})
	if err != nil || id2 != id1 {
		t.Fatalf("dedup or error: %v, ids %d vs %d", err, id2, id1)
	}

	var authCnt int
	d.QueryRow(`SELECT cardinality(auth) FROM assets WHERE id = $1`, id1).Scan(&authCnt)
	if authCnt != 2 {
		t.Errorf("auth append: want 2, got %d", authCnt)
	}
}

// =====================================================================
// Endpoint
// =====================================================================

func TestUpsertEndpoint(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	params1 := []map[string]any{{"location": "query", "name": "id", "value": "1"}}
	id1, err := av2.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://api.eptest.com/users?id=1",
		Method: "GET",
		Params: params1,
		TaskID: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE url LIKE '%eptest.com%' OR domain IN ('api.eptest.com', 'eptest.com')`)

	if id1 == 0 {
		t.Fatal("expected non-zero id")
	}

	// dedup (same URL + method = same endpoint)
	id2, err := av2.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://api.eptest.com/users?id=1",
		Method: "GET",
		Params: []map[string]any{{"location": "query", "name": "filter", "value": "active"}},
		TaskID: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Errorf("endpoint dedup failed: %d vs %d", id2, id1)
	}

	// params should be merged (2 distinct params)
	var paramCnt int
	d.QueryRow(`SELECT cardinality(params) FROM assets WHERE id = $1`, id1).Scan(&paramCnt)
	if paramCnt != 2 {
		t.Errorf("params merge: want 2, got %d", paramCnt)
	}
}

func TestUpsertEndpointRequiredFields(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	_, err := av2.UpsertEndpoint(UpsertEndpointReq{URL: "", Method: "GET"})
	if err == nil {
		t.Error("expected error for empty URL")
	}

	_, err = av2.UpsertEndpoint(UpsertEndpointReq{URL: "https://example.com/", Method: ""})
	if err == nil {
		t.Error("expected error for empty method")
	}
}

// =====================================================================
// Query helpers
// =====================================================================

func TestQueryByType(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "querytest.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	assets, err := av2.QueryByType("root_domain", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range assets {
		if a.ID == id {
			found = true
		}
	}
	if !found {
		t.Error("QueryByType: inserted asset not found")
	}
}

// TestDeleteByTaskID: 独有资产被删,与其他任务共享的资产仅解除关联(保留),host 反查正确。
func TestDeleteByTaskID(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	const taskA = int64(90001)
	const taskB = int64(90002)
	// solo:仅属 taskA
	solo, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "solo-del.test", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, solo)
	// shared:先 taskA 再 taskB → task_ids={A,B}
	shared, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "shared-del.test", TaskID: taskA})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, shared)
	if _, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "shared-del.test", TaskID: taskB}); err != nil {
		t.Fatal(err)
	}

	// host 反查(删资产前):应含两个域名
	hosts, err := av2.HostsByTask(taskA)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(hosts, "solo-del.test") || !slices.Contains(hosts, "shared-del.test") {
		t.Fatalf("HostsByTask 缺 host: %v", hosts)
	}

	n, err := av2.DeleteByTaskID(taskA)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteByTaskID: 应删 1 个独有资产,实删 %d", n)
	}
	// solo 已删
	if a, _ := av2.GetByIDs([]int64{solo}); len(a) != 0 {
		t.Fatalf("solo 资产应被删除")
	}
	// shared 保留,且 task_ids 只剩 taskB
	sa, _ := av2.GetByIDs([]int64{shared})
	if len(sa) != 1 {
		t.Fatalf("shared 资产应保留")
	}
	if slices.Contains(sa[0].TaskIDs, taskA) || !slices.Contains(sa[0].TaskIDs, taskB) {
		t.Fatalf("shared task_ids 应解除 A 保留 B,得 %v", sa[0].TaskIDs)
	}
}

func TestQueryByTask(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	const taskID = int64(99999)
	id, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "taskquery.net", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	assets, err := av2.QueryByTask(taskID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range assets {
		if a.ID == id {
			found = true
		}
	}
	if !found {
		t.Error("QueryByTask: inserted asset not found")
	}

	n, err := av2.CountByTask(taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Errorf("CountByTask: got %d, want >= 1", n)
	}
	if counts, err := av2.CountsByTypeForTask(taskID); err != nil {
		t.Fatal(err)
	} else if counts["root_domain"] < 1 {
		t.Errorf("CountsByTypeForTask: root_domain = %d, want >= 1", counts["root_domain"])
	}

	// offset past the end must return nothing, not fall back to page 1
	rest, err := av2.QueryByTask(taskID, "", 10, n)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Errorf("QueryByTask offset=%d: got %d rows, want 0", n, len(rest))
	}
}

// 任务资产列表按页取,不再被固定条数截断:60 条资产用 25/页要能完整翻出来。
func TestQueryByTaskPaging(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	const taskID = int64(99998)
	const n = 60
	for i := 0; i < n; i++ {
		id, err := av2.UpsertRootDomain(UpsertRootDomainReq{
			Domain: fmt.Sprintf("paging-%02d.querybytask.test", i),
			TaskID: taskID,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer deleteAsset(d, id)
	}

	total, err := av2.CountByTask(taskID, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if total != n {
		t.Fatalf("CountByTask: got %d, want %d", total, n)
	}

	const size = 25
	seen := map[int64]bool{}
	for offset := 0; offset < total; offset += size {
		page, err := av2.QueryByTask(taskID, "root_domain", size, offset)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range page {
			if seen[a.ID] {
				t.Errorf("offset=%d: asset %d returned twice", offset, a.ID)
			}
			seen[a.ID] = true
		}
	}
	if len(seen) != n {
		t.Errorf("paged through %d assets, want %d", len(seen), n)
	}
}

func TestQueryByCompany(t *testing.T) {
	d, av2, cs := testSetup(t)
	defer d.Close()

	companyID, _, err := cs.UpsertCompany("QueryByCompanyCorp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, companyID)

	cs.AddScope(companyID, []string{"qbc-test.io"}, "test")

	id, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "qbc-test.io"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	if err := cs.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}

	assets, err := av2.QueryByCompany(companyID, "root_domain", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range assets {
		if a.ID == id {
			found = true
		}
	}
	if !found {
		t.Error("QueryByCompany: attributed asset not found")
	}

	n, err := av2.CountByCompany(companyID, "root_domain")
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Errorf("CountByCompany: got %d, want >= 1", n)
	}

	// offset past the end must return nothing, not fall back to page 1
	rest, err := av2.QueryByCompany(companyID, "root_domain", 10, n)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Errorf("QueryByCompany offset=%d: got %d rows, want 0", n, len(rest))
	}
}

// 企业资产列表同样按页取,不被固定条数截断。
func TestQueryByCompanyPaging(t *testing.T) {
	d, av2, cs := testSetup(t)
	defer d.Close()

	companyID, _, err := cs.UpsertCompany("QueryByCompanyPagingCorp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, companyID)

	if added, _, _, errs := cs.AddScope(companyID, []string{"qbc-paging.io"}, "test"); added != 1 {
		t.Fatalf("AddScope: added=%d, errors=%v", added, errs)
	}

	// UpsertSubdomain 会顺带建根域名资产,一并清掉
	defer d.Exec(`DELETE FROM assets WHERE root_domain = 'qbc-paging.io'`)

	const n = 60
	for i := 0; i < n; i++ {
		if _, err := av2.UpsertSubdomain(UpsertSubdomainReq{
			Domain: fmt.Sprintf("paging-%02d.qbc-paging.io", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	total, err := av2.CountByCompany(companyID, "subdomain")
	if err != nil {
		t.Fatal(err)
	}
	if total != n {
		t.Fatalf("CountByCompany: got %d, want %d", total, n)
	}

	const size = 25
	seen := map[int64]bool{}
	for offset := 0; offset < total; offset += size {
		page, err := av2.QueryByCompany(companyID, "subdomain", size, offset)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range page {
			if seen[a.ID] {
				t.Errorf("offset=%d: asset %d returned twice", offset, a.ID)
			}
			seen[a.ID] = true
		}
	}
	if len(seen) != n {
		t.Errorf("paged through %d assets, want %d", len(seen), n)
	}
}

func TestCountsByType(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	id, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "counttest.example.biz"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, id)

	counts, err := av2.CountsByType()
	if err != nil {
		t.Fatal(err)
	}
	if counts["root_domain"] == 0 {
		t.Error("CountsByType: root_domain count should be > 0")
	}
}

// =====================================================================
// Company attribution at insert time
// =====================================================================

func TestCompanyAttributionAtInsertTime(t *testing.T) {
	d, av2, cs := testSetup(t)
	defer d.Close()

	companyID, _, err := cs.UpsertCompany("InsertAttrCorp", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, companyID)

	cs.AddScope(companyID, []string{"insertattr.com"}, "test")

	// Now insert a root domain — should be auto-attributed
	assetID, err := av2.UpsertRootDomain(UpsertRootDomainReq{Domain: "insertattr.com"})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteAsset(d, assetID)

	var cid *int64
	d.QueryRow(`SELECT company_id FROM assets WHERE id = $1`, assetID).Scan(&cid)
	if cid == nil || *cid != companyID {
		t.Errorf("attribution at insert time: want company %d, got %v", companyID, cid)
	}
}

// =====================================================================
// calcCSegment
// =====================================================================

func TestCalcCSegment(t *testing.T) {
	tests := []struct {
		ip   string
		want string
	}{
		{"192.168.1.5", "192.168.1.0/24"},
		{"10.0.0.255", "10.0.0.0/24"},
		{"", ""},
		{"notanip", ""},
	}
	for _, tc := range tests {
		got := calcCSegment(tc.ip)
		if got != tc.want {
			t.Errorf("calcCSegment(%q): want %q, got %q", tc.ip, tc.want, got)
		}
	}
}

// =====================================================================
// marshalStringArray
// =====================================================================

func TestMarshalStringArray(t *testing.T) {
	got := marshalStringArray([]string{"a", "b", "c"})
	if got != `{"a","b","c"}` {
		t.Errorf("unexpected: %q", got)
	}
	got2 := marshalStringArray(nil)
	if got2 != "{}" {
		t.Errorf("empty: %q", got2)
	}
}

// =====================================================================
// normalizeURL
// =====================================================================

func TestNormalizeURL(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"HTTPS://Example.COM/path", "https://example.com/path"},
		{"http://example.com/", "http://example.com"},
		{"http://example.com/page", "http://example.com/page"},
		{"http://[FE80::1%25Eth0]:8080/", "http://[fe80::1%25Eth0]:8080"},
	}
	for _, tc := range tests {
		got := normalizeURL(tc.raw)
		if got != tc.want {
			t.Errorf("normalizeURL(%q): want %q, got %q", tc.raw, tc.want, got)
		}
	}
}

func TestAssetPaginationUsesStableIDTieBreaker(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	stamp := time.Now().UnixNano()
	taskID := stamp
	marker := fmt.Sprintf("stable-page-%d", stamp)
	sharedSeen := time.Date(2026, time.August, 21, 9, 0, 0, 0, time.UTC)
	ids := make([]int64, 0, 5)
	for i := 0; i < 5; i++ {
		var id int64
		domain := fmt.Sprintf("%s-%d.invalid", marker, i)
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids,last_seen)
			VALUES ('root_domain',$1,$1,ARRAY[$2]::bigint[],$3) RETURNING id`,
			domain, taskID, sharedSeen).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, ids) }()

	want := slices.Clone(ids)
	slices.Reverse(want)
	collect := func(query func(limit, offset int) ([]*Asset, error)) []int64 {
		t.Helper()
		var got []int64
		for offset := 0; offset < len(ids); offset += 2 {
			page, err := query(2, offset)
			if err != nil {
				t.Fatal(err)
			}
			for _, asset := range page {
				got = append(got, asset.ID)
			}
		}
		return got
	}
	if got := collect(func(limit, offset int) ([]*Asset, error) {
		return assets.QueryByTask(taskID, "root_domain", limit, offset)
	}); !slices.Equal(got, want) {
		t.Fatalf("task pagination order=%v want=%v", got, want)
	}
	if got := collect(func(limit, offset int) ([]*Asset, error) {
		return assets.QueryDSL(marker, "root_domain", 0, limit, offset)
	}); !slices.Equal(got, want) {
		t.Fatalf("DSL pagination order=%v want=%v", got, want)
	}
}

// TestAssetIPRejectsHostname pins the write-side guard added after a hostname in
// assets.ip broke company attribution: every asset type that persists an ip must
// refuse a non-address, and the message must tell the caller how to fix it.
func TestAssetIPRejectsHostname(t *testing.T) {
	d, av2, _ := testSetup(t)
	defer d.Close()

	hostname := "d63cd476.cdn.ucloud.com.cn"
	cases := []struct {
		name string
		call func() (int64, error)
	}{
		{"ip", func() (int64, error) {
			return av2.UpsertIP(UpsertIPReq{IP: hostname})
		}},
		{"http service", func() (int64, error) {
			return av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://example.com/", IP: hostname})
		}},
		{"other service", func() (int64, error) {
			return av2.UpsertOtherService(UpsertOtherServiceReq{IP: hostname, Port: 22, ServiceName: "ssh"})
		}},
		{"endpoint", func() (int64, error) {
			return av2.UpsertEndpoint(UpsertEndpointReq{URL: "https://example.com/a", Method: "GET", IP: hostname})
		}},
	}
	for _, tc := range cases {
		id, err := tc.call()
		if !errors.Is(err, ErrAssetIPInvalid) {
			deleteAsset(d, id)
			t.Fatalf("%s: err=%v, want %v", tc.name, err, ErrAssetIPInvalid)
		}
		// The caller has to learn the remedy, not just that something was wrong.
		if !strings.Contains(err.Error(), hostname) || !strings.Contains(err.Error(), "type=subdomain") {
			t.Fatalf("%s: message is not actionable: %v", tc.name, err)
		}
	}

	// An empty ip stays legal for the types where it is optional, and a real
	// address is still accepted.
	id, err := av2.UpsertHTTPService(UpsertHTTPServiceReq{URL: "https://ip-guard.example.com/"})
	if err != nil {
		t.Fatalf("empty ip rejected: %v", err)
	}
	deleteAsset(d, id)
	id, err = av2.UpsertIP(UpsertIPReq{IP: "203.0.113.7"})
	if err != nil {
		t.Fatalf("valid ip rejected: %v", err)
	}
	deleteAsset(d, id)
}

func TestQueryDSLInScopeMembership(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })
	createTask := func(label string) *Task {
		t.Helper()
		task, err := d.CreateTask(label, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { checkDBCleanup(t, d.DeleteTask(task.ID)) })
		return task
	}
	task := createTask("scope membership")
	source := createTask("source task")
	empty := createTask("empty task")
	if _, err := d.Exec("INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)", task.ID, source.ID); err != nil {
		t.Fatal(err)
	}

	marker := fmt.Sprintf("mk%d", time.Now().UnixNano())
	root, otherRoot := marker+".invalid", "other-"+marker+".invalid"
	if err := assets.upsertTaskScope(TaskScope{TaskID: source.ID, Kind: "root_domain", Domain: otherRoot}); err != nil {
		t.Fatal(err)
	}

	insert := func(typ, domain, rootDomain, url, method string, owners ...int64) int64 {
		t.Helper()
		var id int64
		err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,method,page_title,task_ids,last_seen)
			VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),$6,$7,now()) RETURNING id`,
			typ, domain, rootDomain, url, method, marker, owners).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { execDBCleanup(t, d, "DELETE FROM assets WHERE id=$1", id) })
		return id
	}
	shared := insert("subdomain", "shared."+root, root, "", "", task.ID, source.ID)
	localIP := insert("endpoint", "198.51.100.9", "198.51.100.9", "http://198.51.100.9:8080/"+marker, "GET", task.ID)
	outside := insert("subdomain", "local."+otherRoot, otherRoot, "", "", task.ID)
	foreign := insert("subdomain", "foreign."+root, root, "", "", source.ID)
	sourceOnly := insert("subdomain", "source."+otherRoot, otherRoot, "", "", source.ID)
	if err := assets.SetTaskAssetSource(task.ID, shared, "manual", "local source", nil); err != nil {
		t.Fatal(err)
	}
	if err := assets.SetTaskAssetSource(source.ID, shared, "manual", "other task source", nil); err != nil {
		t.Fatal(err)
	}
	if err := assets.SetTaskAssetSource(source.ID, sourceOnly, "manual", "source task secret summary", nil); err != nil {
		t.Fatal(err)
	}
	if err := assets.SetTaskAssetSource(source.ID, foreign, "manual", "foreign task secret summary", nil); err != nil {
		t.Fatal(err)
	}

	ownedByTask := map[int64]bool{shared: true, localIP: true, outside: true}
	assertIDs := func(got []*Asset, want ...int64) {
		t.Helper()
		gotIDs := make([]int64, 0, len(got))
		for _, a := range got {
			gotIDs = append(gotIDs, a.ID)
			wantTaskIDs := []int64{}
			if ownedByTask[a.ID] {
				wantTaskIDs = []int64{task.ID}
			}
			if !slices.Equal(a.TaskIDs, wantTaskIDs) {
				t.Errorf("asset %d task_ids = %v, want %v", a.ID, a.TaskIDs, wantTaskIDs)
			}
			if a.ID == shared && a.TaskSourceSummary != "local source" {
				t.Errorf("shared asset returned source %q", a.TaskSourceSummary)
			}
			if !ownedByTask[a.ID] && (a.TaskSource != "" || a.TaskSourceSummary != "") {
				t.Errorf("non-owned asset %d leaked external source (%q, %q)", a.ID, a.TaskSource, a.TaskSourceSummary)
			}
		}
		slices.Sort(gotIDs)
		slices.Sort(want)
		if !slices.Equal(gotIDs, want) {
			t.Fatalf("asset ids = %v, want %v", gotIDs, want)
		}
	}

	ids := []int64{foreign, shared, localIP, outside, sourceOnly}
	dsl := fmt.Sprintf("domain==%s OR %s", "foreign."+root, marker)

	// 1. Non-strict mode before task adds its own scope:
	// visible = ($1 = ANY(task_ids)) UNION direct source task_scope (otherRoot -> sourceOnly).
	got, err := assets.QueryDSLInScope(dsl, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(got, shared, localIP, outside, sourceOnly)
	byID, err := assets.GetByIDsInScope(task.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(byID, shared, localIP, outside, sourceOnly)
	if _, err := assets.QueryDSLInScope(fmt.Sprintf("task_id==%d OR %s", source.ID, marker), "", task.ID, 50, 0); err == nil {
		t.Fatal("scoped DSL accepted a different task ID")
	}
	missing, err := assets.QueryDSLInScope(marker, "", empty.ID, 50, 0)
	if err != nil || len(missing) != 0 {
		t.Fatalf("empty task lookup: assets=%v err=%v", missing, err)
	}

	// 2. Non-strict mode after task adds root_domain + ip scope:
	// outside (linked to task.ID) and sourceOnly (inherited scope) STAY visible,
	// and foreign (matching task's new root scope) becomes visible without leaking source.ID.
	for _, scope := range []TaskScope{
		{TaskID: task.ID, Kind: "root_domain", Domain: root},
		{TaskID: task.ID, Kind: "ip", Net: "198.51.100.9/32"},
	} {
		if err := assets.upsertTaskScope(scope); err != nil {
			t.Fatal(err)
		}
	}
	got, err = assets.QueryDSLInScope(dsl, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(got, shared, localIP, outside, sourceOnly, foreign)
	byID, err = assets.GetByIDsInScope(task.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(byID, shared, localIP, outside, sourceOnly, foreign)

	// 3. Strict scope mode: strictly limited to current task's own effective task_scope
	// (excludes outside and sourceOnly; includes shared, localIP, and foreign).
	if err := d.SetTaskStrictScope(task.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err = assets.QueryDSLInScope(dsl, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(got, shared, localIP, foreign)
	byID, err = assets.GetByIDsInScope(task.ID, ids)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(byID, shared, localIP, foreign)

	// 4. Strict scope mode with 0 effective scope rows (only a keyword row):
	// falls back to initial task_ids seeds (shared, localIP, outside).
	if _, err := d.Exec("DELETE FROM task_scope WHERE task_id=$1", task.ID); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "keyword", Value: "portal"}); err != nil {
		t.Fatal(err)
	}
	got, err = assets.QueryDSLInScope(dsl, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertIDs(got, shared, localIP, outside)

	global, err := assets.QueryDSLInScope(marker, "", 0, 50, 0)
	if err != nil || !slices.ContainsFunc(global, func(a *Asset) bool { return a.ID == foreign }) {
		t.Fatalf("global query missed unscoped asset: %v", err)
	}

	if _, err := d.Exec("UPDATE tasks SET deleted_at=now() WHERE id=$1", task.ID); err != nil {
		t.Fatal(err)
	}
	got, err = assets.GetByIDsInScope(task.ID, ids)
	if err != nil || len(got) != 0 {
		t.Fatalf("deleted task lookup: assets=%v err=%v", got, err)
	}
}

func TestAddAutoScopeDoesNotDropSeedOrAppAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	task, err := d.CreateTask("auto scope union", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.DeleteTask(task.ID)) })

	marker := fmt.Sprintf("autoscope%d", time.Now().UnixNano())
	rootDom := marker + ".example.com"
	seedURL := "https://seed." + rootDom + "/login"

	var tracked []int64
	trackedAS := assets.WithNewTaskAssetTracker(task.ID, &tracked)
	svcID, err := trackedAS.UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    seedURL,
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Re-upserting the exact same service on the same task must yield 0 newly linked IDs.
	var repeatTracked []int64
	if _, err := assets.WithNewTaskAssetTracker(task.ID, &repeatTracked).UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    seedURL,
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if len(repeatTracked) != 0 {
		t.Fatalf("re-upsert on already linked service reported new asset IDs: %v", repeatTracked)
	}

	appID, err := assets.UpsertApp(UpsertAppReq{
		Name:     "App-" + marker,
		BundleID: "com.test." + marker,
		TaskID:   task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		execDBCleanup(t, d, "DELETE FROM assets WHERE root_domain=$1 OR id IN ($2,$3)", rootDom, svcID, appID)
	})

	// Before AddAutoScope: 0 task_scope rows; seed HTTP service (plus derived root/subdomain) and app are visible.
	beforeOv, err := assets.TaskAssetOverview(context.Background(), task.ID, DefaultAssetOverviewInlineLimit)
	if err != nil {
		t.Fatal(err)
	}
	if beforeOv.Total < 2 || !beforeOv.Inline {
		t.Fatalf("unexpected initial overview: %+v", beforeOv)
	}

	// Simulate worker discovering a new sibling subdomain via insert_assets -> AddAutoScope (0 -> 1 task_scope flip).
	newSub := "api." + rootDom
	newSubID, err := assets.UpsertSubdomain(UpsertSubdomainReq{
		Domain: newSub,
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "subdomain", newSub, "", ""); err != nil {
		t.Fatal(err)
	}

	// Verify seed service, derived root/subdomain, AND app asset (company_id=nil, app_icp='') are ALL preserved!
	afterList, err := assets.QueryDSLInScope("", "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	visibleIDs := make([]int64, 0, len(afterList))
	for _, a := range afterList {
		visibleIDs = append(visibleIDs, a.ID)
	}
	for _, mustID := range append([]int64{svcID, appID, newSubID}, tracked...) {
		if !slices.Contains(visibleIDs, mustID) {
			t.Fatalf("AddAutoScope 0->1 flip dropped asset #%d! visible=%v", mustID, visibleIDs)
		}
	}

	afterOv, err := assets.TaskAssetOverview(context.Background(), task.ID, DefaultAssetOverviewInlineLimit)
	if err != nil {
		t.Fatal(err)
	}
	if afterOv.Total != len(afterList) {
		t.Fatalf("TaskAssetOverview total=%d != QueryDSLInScope len=%d", afterOv.Total, len(afterList))
	}
}

func TestTaskAssetOverviewSnapshotsAndOriginFilter(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	createTask := func(label string) *Task {
		t.Helper()
		tk, err := d.CreateTask(label, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { checkDBCleanup(t, d.DeleteTask(tk.ID)) })
		return tk
	}
	emptyTask := createTask("overview empty")
	task := createTask("overview main")
	source := createTask("overview source")
	if _, err := d.Exec("INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)", task.ID, source.ID); err != nil {
		t.Fatal(err)
	}

	// 1. 0 visible assets -> Total=0, Inline=false, Items=nil
	ov0, err := assets.TaskAssetOverview(context.Background(), emptyTask.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ov0.Total != 0 || ov0.Inline || len(ov0.Items) != 0 {
		t.Fatalf("0-asset overview = %+v", ov0)
	}

	marker := fmt.Sprintf("ov%d", time.Now().UnixNano())
	var createdAssetIDs []int64
	t.Cleanup(func() {
		if len(createdAssetIDs) > 0 {
			execDBCleanup(t, d, "DELETE FROM assets WHERE id = ANY($1)", createdAssetIDs)
		}
	})

	insertEndpoint := func(urlPath string) int64 {
		t.Helper()
		var id int64
		fullURL := fmt.Sprintf("https://%s.invalid/%s", marker, urlPath)
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,method,task_ids,last_seen)
			VALUES ('endpoint',$1,$1,$2,'POST',$3,now()) RETURNING id`,
			marker+".invalid", fullURL, []int64{task.ID}).Scan(&id); err != nil {
			t.Fatal(err)
		}
		createdAssetIDs = append(createdAssetIDs, id)
		return id
	}

	// 2. Single endpoint with >160-rune Chinese URL + state='origin' anchor:
	// must NOT be treated as covered, and label must be truncated to <=160 valid UTF-8 runes!
	longPath := "接口/" + strings.Repeat("超长路径参数段测试", 25)
	ep1 := insertEndpoint(longPath)
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: marker + ".invalid"}); err != nil {
		t.Fatal(err)
	}

	exp := d.Exploration(task.ExplorationID)
	originID, err := exp.OriginFactID()
	if err != nil || originID <= 0 {
		t.Fatalf("OriginFactID: id=%d err=%v", originID, err)
	}
	if err := exp.Anchor(originID, ep1); err != nil {
		t.Fatal(err)
	}

	ov1, err := assets.TaskAssetOverview(context.Background(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ov1.Total != 1 || !ov1.Inline || len(ov1.Items) != 1 {
		t.Fatalf("1-asset overview = %+v", ov1)
	}
	if ov1.Items[0].Coverage != AssetCoverageUncovered {
		t.Fatalf("origin node caused false covered status: %+v", ov1.Items[0])
	}
	if !utf8.ValidString(ov1.Items[0].Label) || utf8.RuneCountInString(ov1.Items[0].Label) > MaxAssetOverviewLabelRunes || strings.ContainsAny(ov1.Items[0].Label, "\r\n") {
		t.Fatalf("invalid or un-truncated label (%d runes): %q", utf8.RuneCountInString(ov1.Items[0].Label), ov1.Items[0].Label)
	}
	if cov, err := assets.TaskCoverageWithSources(task.ID); err != nil || cov.Tested != 0 {
		t.Fatalf("TaskCoverageWithSources counted origin node as tested: cov=%+v err=%v", cov, err)
	}
	if covSingle, err := assets.TaskCoverage(task.ID, task.ExplorationID); err != nil || covSingle.Tested != 0 {
		t.Fatalf("TaskCoverage counted origin node as tested: cov=%+v err=%v", covSingle, err)
	}

	// Anchor a real confirmed fact on task -> ep1 becomes covered.
	if _, err := exp.AddNode(KindFact, map[string]any{"summary": "real observation", "confidence": "observed"}, 0, "confirmed", "test", []int64{ep1}); err != nil {
		t.Fatal(err)
	}

	// Add ep2 and anchor a real fact on direct source task -> ep2 also becomes covered.
	ep2 := insertEndpoint("from-source")
	srcExp := d.Exploration(source.ExplorationID)
	if _, err := srcExp.AddNode(KindFact, map[string]any{"summary": "source observation", "confidence": "observed"}, 0, "confirmed", "test", []int64{ep2}); err != nil {
		t.Fatal(err)
	}

	ov2, err := assets.TaskAssetOverview(context.Background(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ov2.Total != 2 || ov2.Items[0].ID != ep1 || ov2.Items[1].ID != ep2 {
		t.Fatalf("unexpected 2-asset overview order: %+v", ov2)
	}
	if ov2.Items[0].Coverage != AssetCoverageCovered || ov2.Items[1].Coverage != AssetCoverageCovered {
		t.Fatalf("expected both ep1 and ep2 covered: %+v", ov2.Items)
	}

	// Disable coverage on task -> coverage becomes unknown.
	if _, err := d.Exec("UPDATE tasks SET coverage_enabled=false WHERE id=$1", task.ID); err != nil {
		t.Fatal(err)
	}
	ovDisabled, err := assets.TaskAssetOverview(context.Background(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ovDisabled.Items[0].Coverage != AssetCoverageUnknown {
		t.Fatalf("coverage_enabled=false should yield unknown, got %+v", ovDisabled.Items[0])
	}
	if _, err := d.Exec("UPDATE tasks SET coverage_enabled=true WHERE id=$1", task.ID); err != nil {
		t.Fatal(err)
	}

	// 3. Boundary 30 vs 31 visible assets
	for i := 3; i <= 30; i++ {
		insertEndpoint(fmt.Sprintf("p%02d", i))
	}
	ov30, err := assets.TaskAssetOverview(context.Background(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ov30.Total != 30 || !ov30.Inline || len(ov30.Items) != 30 || ov30.ByType["endpoint"] != 30 {
		t.Fatalf("30-asset boundary failed: total=%d inline=%v len=%d byType=%v", ov30.Total, ov30.Inline, len(ov30.Items), ov30.ByType)
	}
	for i := 1; i < len(ov30.Items); i++ {
		if ov30.Items[i-1].ID >= ov30.Items[i].ID {
			t.Fatalf("items not strictly ordered by ID ASC at %d: %d >= %d", i, ov30.Items[i-1].ID, ov30.Items[i].ID)
		}
	}

	insertEndpoint("p31")
	ov31, err := assets.TaskAssetOverview(context.Background(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if ov31.Total != 31 || ov31.Inline || len(ov31.Items) != 0 || ov31.ByType["endpoint"] != 31 {
		t.Fatalf("31-asset boundary failed: total=%d inline=%v len=%d byType=%v", ov31.Total, ov31.Inline, len(ov31.Items), ov31.ByType)
	}
}

func TestStrictScopeManualPriorityDropsLegacyAutoWhilePreservingZeroManualFallback(t *testing.T) {
	scopedDSN, _ := pgtest.IsolatedSchema(t, testDSN(t))
	d, err := Open(scopedDSN)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	assets := d.Assets()

	task, err := d.CreateTask("strict manual priority", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	seedOnlyEp, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://seed-only.example.invalid/init",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	autoEp, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://auto-legacy.example.invalid/api",
		Method: "GET",
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentEp, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://agent-legacy.example.invalid/api",
		Method: "GET",
	})
	if err != nil {
		t.Fatal(err)
	}
	manualEp, err := assets.UpsertEndpoint(UpsertEndpointReq{
		URL:    "https://manual-allowed.example.invalid/v1",
		Method: "POST",
	})
	if err != nil {
		t.Fatal(err)
	}
	allProbeIDs := []int64{seedOnlyEp, autoEp, agentEp, manualEp}

	// Case 1: Strict mode with 0 effective scope rows (even if a manual keyword row exists) ->
	// preserves seed fallback (task_ids: seedOnlyEp + autoEp + their derived host rows).
	if _, err := assets.AddAgentScope(task.ID, "keyword", "portal", "manual keyword", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTaskStrictScope(task.ID, true); err != nil {
		t.Fatal(err)
	}
	byIDSeedFallback, err := assets.GetByIDsInScope(task.ID, allProbeIDs)
	if err != nil {
		t.Fatal(err)
	}
	gotSeedIDs := make([]int64, 0, len(byIDSeedFallback))
	for _, a := range byIDSeedFallback {
		gotSeedIDs = append(gotSeedIDs, a.ID)
	}
	slices.Sort(gotSeedIDs)
	wantSeedIDs := []int64{seedOnlyEp, autoEp}
	slices.Sort(wantSeedIDs)
	if !slices.Equal(gotSeedIDs, wantSeedIDs) {
		t.Fatalf("0-manual-effective seed fallback got %v, want %v", gotSeedIDs, wantSeedIDs)
	}

	// Case 2: Switch back to non-strict, accumulate auto + agent scope rows, then toggle strict_scope=true
	// BEFORE any manual effective row exists -> 0 manual effective rows preserves existing auto/agent fallback.
	if err := d.SetTaskStrictScope(task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddAutoScope(task.ID, "endpoint", "", "https://auto-legacy.example.invalid/api", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "agent-legacy.example.invalid", "planner expanded", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTaskStrictScope(task.ID, true); err != nil {
		t.Fatal(err)
	}
	byIDAutoFallback, err := assets.GetByIDsInScope(task.ID, allProbeIDs)
	if err != nil {
		t.Fatal(err)
	}
	gotAutoIDs := make([]int64, 0, len(byIDAutoFallback))
	for _, a := range byIDAutoFallback {
		gotAutoIDs = append(gotAutoIDs, a.ID)
	}
	slices.Sort(gotAutoIDs)
	wantAutoIDs := []int64{autoEp, agentEp}
	slices.Sort(wantAutoIDs)
	if !slices.Equal(gotAutoIDs, wantAutoIDs) {
		t.Fatalf("0-manual with legacy auto/agent fallback got %v, want %v", gotAutoIDs, wantAutoIDs)
	}

	// Case 3: Configure >= 1 manual effective scope row while strict_scope=true ->
	// effective_strict_scope MUST trust ONLY manual rows, immediately hiding legacy auto, agent, and out-of-scope seed assets!
	if _, err := assets.AddAgentScope(task.ID, "subdomain", "manual-allowed.example.invalid", "operator whitelist", "manual"); err != nil {
		t.Fatal(err)
	}
	byIDManualOnly, err := assets.GetByIDsInScope(task.ID, allProbeIDs)
	if err != nil {
		t.Fatal(err)
	}
	if len(byIDManualOnly) != 1 || byIDManualOnly[0].ID != manualEp {
		t.Fatalf("strict mode with manual whitelist leaked legacy auto/agent/seed assets: got %+v, want only #%d", byIDManualOnly, manualEp)
	}
	dslList, err := assets.QueryDSLInScope("", "endpoint", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(dslList) != 1 || dslList[0].ID != manualEp {
		t.Fatalf("QueryDSLInScope under strict+manual leaked endpoints: got %+v, want only #%d", dslList, manualEp)
	}
	ov, err := assets.TaskAssetOverview(t.Context(), task.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range ov.Items {
		if it.ID == seedOnlyEp || it.ID == autoEp || it.ID == agentEp {
			t.Fatalf("TaskAssetOverview leaked non-manual asset #%d (%s): %+v", it.ID, it.Label, ov.Items)
		}
	}
}
