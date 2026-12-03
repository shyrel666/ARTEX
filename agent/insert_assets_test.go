package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// testDB opens a DB connection, skipping if PG is unavailable.
func testDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	return d
}

// callInsertAssets calls the insert_assets tool with the given payload.
func callInsertAssets(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(payload)
	tool := ts.insertAssets()
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("insertAssets Call error: %v", err)
	}
	text := res.Flatten()
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("unmarshal result: %v\nraw: %s", err, text)
	}
	return out
}

// =====================================================================
// TestInsertAssetsSubdomainSideEffects
// 子域名插入 → 自动创建 root_domain + IP 资产，IP 绑定域名
// =====================================================================
func TestInsertAssetsSubdomainSideEffects(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('ia-sub.sideeffect-test.com','sideeffect-test.com') OR ip='7.8.9.10'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "ia-sub.sideeffect-test.com",
				"record_type":  "A",
				"record_value": []string{"7.8.9.10"},
			},
		},
		"task_id": 999,
	})

	// no errors
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
	results, _ := out["results"].([]any)
	if len(results) == 0 {
		t.Fatal("no results returned")
	}

	// root_domain should exist
	var rootCnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='root_domain' AND domain='sideeffect-test.com'`).Scan(&rootCnt)
	if rootCnt != 1 {
		t.Errorf("side-effect: root_domain not created, got %d", rootCnt)
	}

	// IP asset should exist with bound_domains containing our subdomain
	var ipID int64
	var boundDomains []byte
	d.QueryRow(`SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='7.8.9.10'`).Scan(&ipID, &boundDomains)
	if ipID == 0 {
		t.Error("side-effect: IP asset not created")
	}
	var domains []string
	json.Unmarshal(boundDomains, &domains)
	found := false
	for _, d := range domains {
		if d == "ia-sub.sideeffect-test.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("side-effect: bound_domains should contain subdomain, got %v", domains)
	}

	// record_value stored as array
	var rvRaw []byte
	d.QueryRow(`SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='ia-sub.sideeffect-test.com'`).Scan(&rvRaw)
	var rv []string
	json.Unmarshal(rvRaw, &rv)
	if len(rv) == 0 || rv[0] != "7.8.9.10" {
		t.Errorf("record_value stored incorrectly: %v", rv)
	}
}

// =====================================================================
// TestInsertAssetsMultiIPSubdomain
// 多个 IP 的子域名：所有 IP 都应存入 record_value[]，各自创建 IP 资产
// =====================================================================
func TestInsertAssetsMultiIPSubdomain(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain IN ('multi.multiip-test.io','multiip-test.io') OR ip IN ('1.1.1.1','2.2.2.2')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "subdomain",
				"domain":       "multi.multiip-test.io",
				"record_type":  "A",
				"record_value": []string{"1.1.1.1", "2.2.2.2"},
			},
		},
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// Both IPs should have IP assets
	var ip1Cnt, ip2Cnt int
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='1.1.1.1'`).Scan(&ip1Cnt)
	d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type='ip' AND ip='2.2.2.2'`).Scan(&ip2Cnt)
	if ip1Cnt != 1 {
		t.Error("IP 1.1.1.1 asset not created")
	}
	if ip2Cnt != 1 {
		t.Error("IP 2.2.2.2 asset not created")
	}

	// record_value should contain both IPs
	var rvRaw []byte
	d.QueryRow(`SELECT array_to_json(record_value)::text FROM assets WHERE type='subdomain' AND domain='multi.multiip-test.io'`).Scan(&rvRaw)
	var rv []string
	json.Unmarshal(rvRaw, &rv)
	if len(rv) != 2 {
		t.Errorf("record_value: want 2 IPs, got %v", rv)
	}
}

// =====================================================================
// TestInsertAssetsHTTPServiceTechnologies
// HTTP 服务插入：technologies 存储并可读回；IP 存在时域名和端口写入 IP 资产
// =====================================================================
func TestInsertAssetsHTTPServiceTechnologies(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE url='https://tech-test.example.com' OR domain IN ('tech-test.example.com','example.com') OR ip='3.4.5.6'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"url":          "https://tech-test.example.com",
				"service_ip":   "3.4.5.6",
				"technologies": []string{"Nginx", "Vue.js", "Cloudflare"},
				"status_code":  200,
				"page_title":   "Tech Test Site",
			},
		},
		"task_id": 888,
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// technologies should be stored
	var techCnt int
	d.QueryRow(`SELECT array_length(technologies,1) FROM assets WHERE url='https://tech-test.example.com'`).Scan(&techCnt)
	if techCnt != 3 {
		t.Errorf("technologies: want 3, got %d", techCnt)
	}

	// QueryByType should return technologies correctly (verifies array_to_json scan)
	assets, err := d.Assets().QueryByType("service", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found *db.Asset
	for _, a := range assets {
		if a.URL == "https://tech-test.example.com" {
			found = a
			break
		}
	}
	if found == nil {
		t.Fatal("service not found via QueryByType")
	}
	if len(found.Technologies) != 3 {
		t.Errorf("QueryByType: technologies roundtrip failed, got %v", found.Technologies)
	}

	// side effect: IP asset should exist with bound_domains containing the service domain
	var ipID int64
	var bdRaw []byte
	var portCnt int
	d.QueryRow(`SELECT id, array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='3.4.5.6'`).Scan(&ipID, &bdRaw)
	if ipID == 0 {
		t.Error("side-effect: IP asset not created for HTTP service IP")
	}
	var bd []string
	json.Unmarshal(bdRaw, &bd)
	hasDomain := false
	for _, dom := range bd {
		if dom == "tech-test.example.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}

	// side effect: IP open_ports should contain port 443
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='3.4.5.6'`).Scan(&portCnt)
	if portCnt == 0 {
		t.Error("side-effect: IP open_ports not set for HTTP service")
	}
}

// =====================================================================
// TestInsertAssetsOtherService
// 非 HTTP 服务：c_segment 自动生成，IP 资产含 open_ports 和 bound_domains
// =====================================================================
func TestInsertAssetsOtherService(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE
		(type='service' AND ip='10.20.30.40') OR
		(type='ip' AND ip='10.20.30.40') OR
		domain IN ('db.othersvc-test.com','othersvc-test.com')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{
				"type":         "service",
				"ip":           "10.20.30.40",
				"domain":       "db.othersvc-test.com",
				"port":         3306,
				"service_name": "mysql",
			},
		},
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}

	// c_segment should be auto-set on the service
	var cseg *string
	d.QueryRow(`SELECT c_segment::text FROM assets WHERE type='service' AND ip='10.20.30.40'`).Scan(&cseg)
	if cseg == nil || *cseg != "10.20.30.0/24" {
		t.Errorf("c_segment: want 10.20.30.0/24, got %v", cseg)
	}

	// IP side-effect: port 3306 in open_ports
	var portCnt int
	d.QueryRow(`SELECT cardinality(open_ports) FROM assets WHERE type='ip' AND ip='10.20.30.40'`).Scan(&portCnt)
	if portCnt == 0 {
		t.Error("side-effect: IP open_ports should contain port 3306")
	}

	// IP side-effect: bound_domains contains the service domain
	var bdRaw []byte
	d.QueryRow(`SELECT array_to_json(bound_domains)::text FROM assets WHERE type='ip' AND ip='10.20.30.40'`).Scan(&bdRaw)
	var bd []string
	json.Unmarshal(bdRaw, &bd)
	hasDomain := false
	for _, dom := range bd {
		if dom == "db.othersvc-test.com" {
			hasDomain = true
		}
	}
	if !hasDomain {
		t.Errorf("side-effect: IP bound_domains missing service domain, got %v", bd)
	}
}

// =====================================================================
// TestInsertAssetsMixedBatch
// 混合批量插入：一次调用插入多种类型
// =====================================================================
func TestInsertAssetsMixedBatch(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE
		domain IN ('batch-sub.batch-test.org','batch-test.org') OR
		ip='55.66.77.88' OR
		url='https://batch-test.org/api' OR
		(type='endpoint' AND url='https://batch-test.org/api/users')`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			// root_domain
			map[string]any{"type": "root_domain", "domain": "batch-test.org"},
			// subdomain with A record
			map[string]any{"type": "subdomain", "domain": "batch-sub.batch-test.org", "record_type": "A", "record_value": []string{"55.66.77.88"}},
			// HTTP service
			map[string]any{"type": "service", "url": "https://batch-test.org/api", "technologies": []string{"Go", "PostgreSQL"}, "status_code": 200},
			// endpoint
			map[string]any{"type": "endpoint", "url": "https://batch-test.org/api/users", "method": "GET"},
		},
		"task_id": 777,
	})

	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		t.Errorf("unexpected errors: %v", errs)
	}
	results, _ := out["results"].([]any)
	if len(results) != 4 {
		t.Errorf("mixed batch: want 4 results, got %d", len(results))
	}

	// verify all types exist in DB
	types := []string{"root_domain", "subdomain", "service", "endpoint"}
	for _, typ := range types {
		var cnt int
		switch typ {
		case "root_domain":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-test.org'`, typ).Scan(&cnt)
		case "subdomain":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND domain='batch-sub.batch-test.org'`, typ).Scan(&cnt)
		case "service":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api'`, typ).Scan(&cnt)
		case "endpoint":
			d.QueryRow(`SELECT COUNT(*) FROM assets WHERE type=$1 AND url='https://batch-test.org/api/users'`, typ).Scan(&cnt)
		}
		if cnt != 1 {
			t.Errorf("mixed batch: %s not found in DB", typ)
		}
	}
}

// =====================================================================
// TestInsertAssetsDedup
// 幂等写入：同一资产插入两次，返回相同 ID
// =====================================================================
func TestInsertAssetsDedup(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE domain='dedup-ia.deduptest.net' OR domain='deduptest.net'`)

	payload := map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "deduptest.net"},
		},
	}

	out1 := callInsertAssets(t, ts, payload)
	out2 := callInsertAssets(t, ts, payload)

	getID := func(out map[string]any) float64 {
		results, _ := out["results"].([]any)
		if len(results) == 0 {
			return 0
		}
		m, _ := results[0].(map[string]any)
		id, _ := m["id"].(float64)
		return id
	}

	id1, id2 := getID(out1), getID(out2)
	if id1 == 0 || id1 != id2 {
		t.Errorf("dedup: want same ID on double insert, got %v vs %v", id1, id2)
	}
}

// =====================================================================
// TestInsertAssetsRejectsHostnameIPPerItem
// 一批里混入 ip 填了主机名的一条 → 只有那条失败，其余照常入库，
// 且错误里带得上 index 和改正方法，Agent 下一轮能自己修好。
// =====================================================================
func TestInsertAssetsRejectsHostnameIPPerItem(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	defer d.Exec(`DELETE FROM assets WHERE ip IN ('198.51.100.23','cdn.badip-test.com') OR domain='badip-test.com'`)

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "root_domain", "domain": "badip-test.com"},
			map[string]any{"type": "ip", "ip": "cdn.badip-test.com"},
			map[string]any{"type": "ip", "ip": "198.51.100.23"},
		},
	})

	// The two valid entries must survive the bad one — a whole-batch failure
	// would make the agent re-send assets that were already fine.
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results=%v, want the 2 valid assets", out["results"])
	}

	errsRaw, _ := out["errors"].([]any)
	if len(errsRaw) != 1 {
		t.Fatalf("errors=%v, want exactly the invalid entry", out["errors"])
	}
	entry, _ := errsRaw[0].(map[string]any)
	if index, _ := entry["index"].(float64); int(index) != 1 {
		t.Fatalf("error index=%v, want 1", entry["index"])
	}
	message, _ := entry["error"].(string)
	for _, want := range []string{"cdn.badip-test.com", "type=subdomain", "A/AAAA"} {
		if !strings.Contains(message, want) {
			t.Fatalf("error message %q lacks %q — agent cannot act on it", message, want)
		}
	}

	// The rejected value must not have reached the table.
	var stored int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE ip='cdn.badip-test.com'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("rejected hostname still stored in assets.ip (%d rows)", stored)
	}
}

func newInsertAssetsTestTask(t *testing.T, description, goal string) (*db.DB, *db.Task, *ToolSet) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	task, err := d.CreateTask(description, goal, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`UPDATE assets SET task_ids=array_remove(task_ids, $1) WHERE $1=ANY(task_ids)`, task.ID); err != nil {
			t.Errorf("detach test task %d from retained assets: %v", task.ID, err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete test task %d: %v", task.ID, err)
		}
	})

	ts := NewToolSet(d.Exploration(task.ExplorationID), "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	return d, task, ts
}

// Refuse to upsert an existing natural key, including keys of derived host assets.
func trackInsertAssetsTestKeys(t *testing.T, d *db.DB, task *db.Task, domains, urls []string) {
	t.Helper()
	const selectIDs = `SELECT id FROM assets WHERE domain=ANY($1::text[]) OR url=ANY($2::text[])`
	var existing bool
	if err := d.QueryRow("SELECT EXISTS("+selectIDs+")", domains, urls).Scan(&existing); err != nil {
		t.Fatal(err)
	}
	if existing {
		t.Fatalf("generated fixture domains or URLs already exist: %v %v", domains, urls)
	}
	t.Cleanup(func() {
		tx, err := d.Begin()
		if err != nil {
			t.Error(err)
			return
		}
		defer tx.Rollback()
		// Lock just the candidate rows so concurrent task associations or anchors
		// cannot appear between reading the new IDs and checking their owners.
		var newIDs string
		if err := tx.QueryRow("SELECT ARRAY("+selectIDs+" FOR UPDATE)::text", domains, urls).Scan(&newIDs); err != nil {
			t.Error(err)
			return
		}
		_, err = tx.Exec(`DELETE FROM assets a
			WHERE a.id=ANY($1::bigint[]) AND a.task_ids=ARRAY[$2::bigint]
			  AND NOT EXISTS (SELECT 1 FROM exploration_anchors ea JOIN exploration_nodes n ON n.id=ea.node_id
			                  WHERE ea.asset_id=a.id AND n.exploration_id<>$3)
			  AND NOT EXISTS (SELECT 1 FROM task_asset_links l WHERE l.asset_id=a.id AND l.task_id<>$2)`,
			newIDs, task.ID, task.ExplorationID)
		if err != nil {
			t.Error(err)
			return
		}
		if err := tx.Commit(); err != nil {
			t.Error(err)
		}
	})
}

func TestInsertAssetsURLNormalizationAndSchemeValidation(t *testing.T) {
	d, task, ts := newInsertAssetsTestTask(t, "url norm scope", "verify normalized URL and scope")
	root := "urlnorm-" + strings.ToLower(rand.Text()) + ".example"
	portalHost, apiHost := "portal."+root, "api."+root
	serviceURL, endpointURL := "https://"+portalHost+"./app", "https://"+apiHost+".:8443/v1"
	badService, badEndpoint := portalHost+":8443/app", portalHost+"/api/v1"
	trackInsertAssetsTestKeys(t, d, task, []string{root, portalHost, apiHost, portalHost + ".", apiHost + "."},
		[]string{serviceURL, endpointURL, badService, badEndpoint})

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "service", "url": badService},
			map[string]any{"type": "endpoint", "url": badEndpoint, "method": "GET"},
			map[string]any{"type": "service", "url": "  https://" + strings.ToUpper(portalHost) + "./app  "},
			map[string]any{"type": "endpoint", "url": "  https://" + strings.ToUpper(apiHost) + ".:8443/v1  ", "method": "POST"},
		},
	})

	errsRaw, _ := out["errors"].([]any)
	if len(errsRaw) != 2 {
		t.Fatalf("errors=%v, want 2 scheme-less URL rejections", out["errors"])
	}
	results, _ := out["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results=%v, want 2 normalized URL writes", out["results"])
	}

	var svcDomain string
	if err := d.QueryRow(`SELECT COALESCE(domain,'') FROM assets WHERE type='service' AND url=$1`, serviceURL).Scan(&svcDomain); err != nil {
		t.Fatalf("normalized HTTP service missing: %v", err)
	}
	if svcDomain != portalHost+"." {
		t.Fatalf("service domain=%q, want %q", svcDomain, portalHost+".")
	}
	var epDomain string
	if err := d.QueryRow(`SELECT COALESCE(domain,'') FROM assets WHERE type='endpoint' AND url=$1 AND method='POST'`, endpointURL).Scan(&epDomain); err != nil {
		t.Fatalf("normalized endpoint missing: %v", err)
	}
	if epDomain != apiHost+"." {
		t.Fatalf("endpoint domain=%q, want %q", epDomain, apiHost+".")
	}

	for _, wantDomain := range []string{portalHost, apiHost} {
		var scopeCnt int
		if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='subdomain' AND domain=$2`, task.ID, wantDomain).Scan(&scopeCnt); err != nil || scopeCnt != 1 {
			t.Fatalf("task_scope missing %s: count=%d err=%v", wantDomain, scopeCnt, err)
		}
	}
	var badCnt int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url IN ($1, $2)`, badService, badEndpoint).Scan(&badCnt); err != nil || badCnt != 0 {
		t.Fatalf("scheme-less URLs were persisted: count=%d err=%v", badCnt, err)
	}
}

func TestInsertAssetsFuzzyURLRuleSeesRawTrailingSlash(t *testing.T) {
	d, task, ts := newInsertAssetsTestTask(t, "fuzzy url slash", "verify raw trailing slash matches fuzzy_url")
	suffix := strings.ToLower(rand.Text()) + ".example"
	blockedHost, allowedHost := "fuzzy-slash-"+suffix, "fuzzy-clean-"+suffix
	trackInsertAssetsTestKeys(t, d, task, []string{blockedHost, allowedHost},
		[]string{"https://" + blockedHost, "https://" + allowedHost})
	_, err := d.Assets().CreateTaskInterceptRule(task.ID, "block", "fuzzy_url", blockedHost+"/", "block root slash", true)
	if err != nil {
		t.Fatal(err)
	}

	out := callInsertAssets(t, ts, map[string]any{
		"assets": []any{
			map[string]any{"type": "service", "url": "https://" + blockedHost + "/"},
			map[string]any{"type": "service", "url": "https://" + allowedHost + "/"},
		},
	})

	errsRaw, _ := out["errors"].([]any)
	if len(errsRaw) != 1 {
		t.Fatalf("errors=%v, want 1 fuzzy_url block on trailing slash root URL", out["errors"])
	}
	entry, _ := errsRaw[0].(map[string]any)
	if idx, _ := entry["index"].(float64); int(idx) != 0 {
		t.Fatalf("error index=%v, want 0", entry["index"])
	}
	if msg, _ := entry["error"].(string); !strings.Contains(msg, blockedHost+"/") {
		t.Fatalf("error message %q should mention matched fuzzy_url rule", msg)
	}

	results, _ := out["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("results=%v, want 1 persisted non-matching root URL", out["results"])
	}
	res0, _ := results[0].(map[string]any)
	id, ok := res0["id"].(float64)
	if !ok || id <= 0 {
		t.Fatalf("invalid persisted asset ID: %v", res0["id"])
	}

	var storedURL string
	if err := d.QueryRow(`SELECT url FROM assets WHERE id=$1`, int64(id)).Scan(&storedURL); err != nil {
		t.Fatal(err)
	}
	if storedURL != "https://"+allowedHost {
		t.Fatalf("stored url = %q, want canonical %q", storedURL, "https://"+allowedHost)
	}
}

func TestInsertIPRejectsURLBeforeRecordingAsset(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("IP record validation", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec("DELETE FROM explorations WHERE id=$1", task.ExplorationID)
	defer d.Exec("DELETE FROM tasks WHERE id=$1", task.ID)
	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	const ip = "192.0.2.237"
	out := callInsertAssets(t, ts, map[string]any{"assets": []any{
		map[string]any{"type": "ip", "ip": ip, "url": "https://unrelated.invalid/"},
	}})
	errs, _ := out["errors"].([]any)
	if len(errs) != 1 || !strings.Contains(errs[0].(map[string]any)["error"].(string), "url") || out["results"] != nil {
		t.Fatalf("unexpected result: %v", out)
	}
	if assets, err := d.Assets().QueryByTask(task.ID, "ip", 10, 0); err != nil || len(assets) != 0 {
		t.Fatalf("invalid IP record persisted: %+v, %v", assets, err)
	}
	var count int
	if err := d.QueryRow("SELECT COUNT(*) FROM task_scope WHERE task_id=$1", task.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("invalid record added scope: count=%d err=%v", count, err)
	}
}
