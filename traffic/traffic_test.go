package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestRequestHeaderLinesIncludesHost(t *testing.T) {
	req := &mproxy.Request{
		URL:    &url.URL{Host: "target.example:8443"},
		Header: http.Header{"Accept": []string{"application/json"}},
	}
	got := requestHeaderLines(req)
	if !strings.Contains(got, "Host: target.example:8443\n") {
		t.Fatalf("request headers missing Host: %q", got)
	}
	if !strings.Contains(got, "Accept: application/json\n") {
		t.Fatalf("request headers missing regular header: %q", got)
	}
}

// TestDeleteHost verifies the delete contract: rows for hosts containing the
// substring are removed together with their file trees, non-matching hosts are
// untouched, and the count is right.
func TestDeleteHost(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Seed two hosts' index rows + trees directly (record() needs a live Flow).
	for i, h := range []string{"a.example.com", "b.example.com"} {
		id := fmt.Sprintf("1-%04d", i+1)
		exDir := filepath.Join(dir, h, "GET", id)
		if err := os.MkdirAll(exDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(exDir, "meta.json"), []byte(fmt.Sprintf(`{"id":%q,"host":%q}`, id, h)), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, i+1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); err != nil {
			t.Fatal(err)
		}
	}

	// Substring: "a.example" matches a.example.com only, leaves b.example.com.
	n, err := tr.DeleteHost("a.example")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted=%d, want 1", n)
	}
	// Tree removed for the target, intact for the other host.
	if _, err := os.Stat(filepath.Join(dir, "a.example.com")); !os.IsNotExist(err) {
		t.Fatalf("a.example.com tree still exists (stat err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.example.com")); err != nil {
		t.Fatalf("b.example.com tree removed: %v", err)
	}
	// Index reduced to the other host's single row.
	var c int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c != 1 {
		t.Fatalf("rows=%d, want 1", c)
	}
	// A substring matching nothing is a no-op, not an error.
	n, err = tr.DeleteHost("nope.example")
	if err != nil || n != 0 {
		t.Fatalf("DeleteHost(missing)=%d, err=%v; want 0, nil", n, err)
	}
	// A broader substring sweeps the remaining host too.
	if n, err = tr.DeleteHost("example.com"); err != nil || n != 1 {
		t.Fatalf("DeleteHost(example.com)=%d, err=%v; want 1, nil", n, err)
	}
	c = 0
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&c); err == nil && c != 0 {
		t.Fatalf("rows=%d, want 0 after full sweep", c)
	}
}

// TestHosts verifies the target picker contract: distinct hosts with counts,
// most recent activity first.
func TestHosts(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	for i, row := range []struct {
		host string
		ts   int64
	}{{"old.example.com", 1}, {"new.example.com", 3}, {"old.example.com", 2}} {
		id := fmt.Sprintf("1-%04d", i+1)
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, row.ts, row.host, "GET", "/", "http://"+row.host+"/", 200, "text/html", 0, 0, row.host+"/GET/"+id); err != nil {
			t.Fatal(err)
		}
	}
	hosts, err := tr.Hosts()
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts=%d, want 2", len(hosts))
	}
	// newest activity (ts=3) first
	if hosts[0].Host != "new.example.com" || hosts[0].Count != 1 {
		t.Fatalf("hosts[0]=%+v, want new.example.com/1", hosts[0])
	}
	if hosts[1].Host != "old.example.com" || hosts[1].Count != 2 {
		t.Fatalf("hosts[1]=%+v, want old.example.com/2", hosts[1])
	}
}

// TestDeleteHostsExact verifies the batch delete: exact host match only — a
// host whose name contains another as a substring is untouched — duplicates in
// the batch are harmless, and the per-host trees are removed.
func TestDeleteHostsExact(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	seed := func(id, h string) {
		exDir := filepath.Join(dir, h, "GET", id)
		if err := os.MkdirAll(exDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, 1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); err != nil {
			t.Fatal(err)
		}
	}
	// "api.example.com" is a substring of "api.example.com.cn".
	seed("1-0001", "api.example.com")
	seed("1-0002", "api.example.com.cn")
	seed("1-0003", "shop.example.com")

	// Duplicate entry in the batch must not double-delete or error.
	n, err := tr.DeleteHostsExact([]string{"api.example.com", "api.example.com", "shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted=%d, want 2", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "api.example.com")); !os.IsNotExist(err) {
		t.Fatalf("api.example.com tree still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "shop.example.com")); !os.IsNotExist(err) {
		t.Fatalf("shop.example.com tree still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "api.example.com.cn")); err != nil {
		t.Fatalf("api.example.com.cn removed by an exact delete that shouldn't match: %v", err)
	}
	var c int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&c); err != nil {
		t.Fatal(err)
	}
	if c != 1 {
		t.Fatalf("rows=%d, want 1 (api.example.com.cn only)", c)
	}
}

func TestDeleteHostsExactReportsTreeRemovalFailure(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "api.example.com"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"1-0001", 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/1-0001"); err != nil {
		t.Fatal(err)
	}

	notDir := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tr.dir = notDir

	n, err := tr.DeleteHostsExact([]string{host})
	if err == nil {
		t.Fatal("DeleteHostsExact returned nil after traffic tree removal failed")
	}
	if n != 0 {
		t.Fatalf("deleted=%d, want 0 after atomic rollback", n)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 1 {
		t.Fatalf("rolled-back index count=%d err=%v, want 1", count, err)
	}
}

func TestDeleteHostsExactRollsBackWholeIndexBatch(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	for i, host := range []string{"a.example.com", "b.example.com"} {
		id := fmt.Sprintf("1-%04d", i+1)
		if err := os.MkdirAll(filepath.Join(dir, host, "GET", id), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/"+id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.DB().Exec(`CREATE TRIGGER fail_second_host BEFORE DELETE ON exchanges
WHEN OLD.host='b.example.com' BEGIN SELECT RAISE(ABORT, 'forced delete failure'); END`); err != nil {
		t.Fatal(err)
	}

	if n, err := tr.DeleteHostsExact([]string{"a.example.com", "b.example.com"}); err == nil || n != 0 {
		t.Fatalf("DeleteHostsExact failure=(%d,%v), want (0,error)", n, err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("rolled-back index count=%d err=%v, want 2", count, err)
	}
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, err := os.Stat(filepath.Join(dir, host)); err != nil {
			t.Fatalf("tree %s changed despite index rollback: %v", host, err)
		}
	}
}

func TestStageDeleteHostsExactRollbackRestoresIndexAndTree(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "rollback.example.com"
	const id = "1-0001"
	tree := filepath.Join(dir, host, "GET", id)
	if err := os.MkdirAll(tree, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(tree, "request.http")
	if err := os.WriteFile(marker, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "http://"+host+"/", 200, "text/html", 0, 0, host+"/GET/"+id); err != nil {
		t.Fatal(err)
	}

	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if _, err := os.Stat(filepath.Join(dir, host)); !os.IsNotExist(err) {
		t.Fatalf("host tree was not staged: %v", err)
	}
	if err := stage.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(marker); err != nil || string(got) != "original" {
		t.Fatalf("restored tree content=%q err=%v", got, err)
	}
	var count int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE host=?`, host).Scan(&count); err != nil || count != 1 {
		t.Fatalf("restored index count=%d err=%v, want 1", count, err)
	}
}

func TestStageDeleteHostsExactRollbackReportsRestoreFailure(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const host = "conflict.example.com"
	hostDir := filepath.Join(dir, host)
	if err := os.MkdirAll(hostDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an out-of-band conflicting destination. Rollback must surface the
	// failed rename instead of claiming the external data was restored.
	if err := os.WriteFile(hostDir, []byte("conflict"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stage.Rollback(); err == nil || !strings.Contains(err.Error(), "restore") {
		t.Fatalf("rollback err=%v, want restore failure", err)
	}
	if _, err := os.Stat(stage.stageDir); err != nil {
		t.Fatalf("staging was removed after failed restore: %v", err)
	}
}

// TestDeleteHostGCBlobs verifies blob garbage collection: after a host's trees
// are removed, blobs referenced by no remaining exchange are deleted, while
// blobs still referenced (including shared ones) survive.
func TestDeleteHostGCBlobs(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Two distinct blobs + one shared blob (referenced by two hosts).
	blobA := filepath.Join(dir, "_blobs", "sha256", "aa", "aa", strings.Repeat("a", 64)+".bin")
	blobB := filepath.Join(dir, "_blobs", "sha256", "bb", "bb", strings.Repeat("b", 64)+".bin")
	blobC := filepath.Join(dir, "_blobs", "sha256", "cc", "cc", strings.Repeat("c", 64)+".bin")
	for _, b := range []string{blobA, blobB, blobC} {
		if err := os.MkdirAll(filepath.Dir(b), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(id, h, ref string) {
		exDir := filepath.Join(dir, h, "GET", id)
		if err := os.MkdirAll(exDir, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "no blob"
		if ref != "" {
			body = "@blob sha256:" + ref + " (len=1)"
		}
		if err := os.WriteFile(filepath.Join(exDir, "request.http"), []byte("GET / HTTP/1.1\n\n"+body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(exDir, "response.http"), []byte("HTTP 200 OK\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, 1, h, "GET", "/", "http://"+h+"/", 200, "text/html", 0, 0, h+"/GET/"+id); err != nil {
			t.Fatal(err)
		}
	}
	ha := strings.Repeat("a", 64)
	hb := strings.Repeat("b", 64)
	hc := strings.Repeat("c", 64)
	seed("1-0001", "a.example.com", ha) // sole reference to blobA
	seed("1-0002", "b.example.com", hb) // sole reference to blobB
	seed("1-0003", "c.example.com", hc) // shares blobC with d
	seed("1-0004", "d.example.com", hc)

	// Delete a: blobA orphaned → removed; blobB/blobC still referenced → kept.
	if n, err := tr.DeleteHost("a.example"); err != nil || n != 1 {
		t.Fatalf("DeleteHost(a.example)=%d, err=%v; want 1, nil", n, err)
	}
	if _, err := os.Stat(blobA); !os.IsNotExist(err) {
		t.Fatalf("orphaned blobA still exists: %v", err)
	}
	if _, err := os.Stat(blobB); err != nil {
		t.Fatalf("referenced blobB removed: %v", err)
	}
	if _, err := os.Stat(blobC); err != nil {
		t.Fatalf("shared blobC removed while d still references it: %v", err)
	}

	// Delete c (shares blobC with d): blobC must survive.
	if n, err := tr.DeleteHost("c.example"); err != nil || n != 1 {
		t.Fatalf("DeleteHost(c.example)=%d, err=%v; want 1, nil", n, err)
	}
	if _, err := os.Stat(blobC); err != nil {
		t.Fatalf("shared blobC removed after deleting one sharer: %v", err)
	}

	// Delete d: last reference gone → blobC collected.
	if n, err := tr.DeleteHost("d.example"); err != nil || n != 1 {
		t.Fatalf("DeleteHost(d.example)=%d, err=%v; want 1, nil", n, err)
	}
	if _, err := os.Stat(blobC); !os.IsNotExist(err) {
		t.Fatalf("blobC still exists after last reference removed: %v", err)
	}
}

func findTrafficTool(t *testing.T, tr *Traffic, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range tr.Tools() {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("traffic tool %q not found", name)
	return nil
}

func callTrafficTool(t *testing.T, tl actool.CoreTool, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s error: %v", tl.Name(), err)
	}
	if res.IsError {
		t.Fatalf("%s tool error: %s", tl.Name(), res.Flatten())
	}
	return res.Flatten()
}

func TestTrafficGetPaginationAndGrep(t *testing.T) {
	tr, _ := openTraffic(t)
	tget := findTrafficTool(t, tr, "traffic_get")

	// 1. 2KB exchange (small inline response)
	smallBody := []byte(strings.Repeat("{\"item\":\"ok\",\"msg\":\"中文测试\"}\n", 60)) // ~2KB
	tr.record(newFlow("small.example.com", "GET", "/api/small", nil, smallBody))

	// 2. 50KB exchange (SQLite inline 4KB-256KB window, no @blob), with UTF-8 Chinese
	// lines and a secret_token placed around byte offset 32,000.
	var midBuilder strings.Builder
	for lineIdx := 1; midBuilder.Len() < 32000; lineIdx++ {
		fmt.Fprintf(&midBuilder, "line-%04d: 常规响应数据段-含多字节UTF8中文边界校验-padding-0123456789\n", lineIdx)
	}
	midBuilder.WriteString("ctx-before-1: config_section=auth\n")
	midBuilder.WriteString("ctx-before-2: provider=internal_sso\n")
	midBuilder.WriteString("leak-target: secret_token=ARTEX_50KB_INLINE_SECRET_9981\n")
	midBuilder.WriteString("ctx-after-1: token_ttl=3600\n")
	midBuilder.WriteString("ctx-after-2: env=production\n")
	for lineIdx := 9000; midBuilder.Len() < 50*1024; lineIdx++ {
		fmt.Fprintf(&midBuilder, "tail-%04d: 尾部填充数据段-继续保持UTF8完整字符-abcdef0123456789\n", lineIdx)
	}
	midBody := []byte(midBuilder.String())
	if len(midBody) < 50*1024 || len(midBody) >= maxInlineBody {
		t.Fatalf("unexpected 50KB fixture size: %d", len(midBody))
	}
	tr.record(newFlow("inline.example.com", "POST", "/api/config", []byte(`{"op":"dump"}`), midBody))

	// 3. 300KB exchange (@blob spill > 256KB), with secret_token placed at ~285KB
	var bigBuilder strings.Builder
	for lineIdx := 1; bigBuilder.Len() < 285*1024; lineIdx++ {
		fmt.Fprintf(&bigBuilder, "blob-line-%05d: 大体积备份流数据行-0123456789abcdef0123456789abcdef\n", lineIdx)
	}
	bigBuilder.WriteString("blob-ctx-up: table=sys_credentials\n")
	bigBuilder.WriteString("blob-hit: secret_token=ARTEX_300KB_BLOB_SECRET_7742\n")
	bigBuilder.WriteString("blob-ctx-down: commit_tx=ok\n")
	for lineIdx := 1; bigBuilder.Len() < 300*1024; lineIdx++ {
		fmt.Fprintf(&bigBuilder, "blob-tail-%04d: 结尾填充块-fedcba9876543210\n", lineIdx)
	}
	bigBody := []byte(bigBuilder.String())
	if len(bigBody) <= maxInlineBody+blobPreview {
		t.Fatalf("unexpected 300KB fixture size: %d", len(bigBody))
	}
	tr.record(newFlow("blob.example.com", "GET", "/dump.sql", nil, bigBody, withRespType("text/plain")))

	// Resolve recorded exchange IDs by host.
	idByHost := func(host string) string {
		var id string
		if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host=?`, host).Scan(&id); err != nil {
			t.Fatalf("lookup id for %s: %v", host, err)
		}
		return id
	}
	smallID := idByHost("small.example.com")
	midID := idByHost("inline.example.com")
	bigID := idByHost("blob.example.com")

	// Assert 2KB returns completely with no truncation notice.
	smallOut := callTrafficTool(t, tget, map[string]any{"id": smallID})
	if strings.Contains(smallOut, "已截断") || strings.Contains(smallOut, "流量文件树") {
		t.Fatalf("2KB exchange should not truncate or mention 流量文件树:\n%s", smallOut)
	}
	if !strings.Contains(smallOut, "中文测试") {
		t.Fatalf("2KB exchange missing body content")
	}

	// Assert (2): section="headers" returns headers only and ZERO response body content.
	headersOut := callTrafficTool(t, tget, map[string]any{"id": midID, "section": "headers"})
	if !strings.Contains(headersOut, "POST /api/config HTTP/1.1") || !strings.Contains(headersOut, "HTTP 200") {
		t.Fatalf("section=headers missing request/response headers:\n%s", headersOut)
	}
	if strings.Contains(headersOut, "常规响应数据段") || strings.Contains(headersOut, "secret_token") || strings.Contains(headersOut, `{"op":"dump"}`) {
		t.Fatalf("section=headers leaked request or response body:\n%s", headersOut)
	}

	// Assert (1): 50KB inline response can be completely stitched back byte-for-byte
	// via offset pagination, valid UTF-8 on every page, and ZERO "流量文件树" text.
	_, wantFullResp, err := tr.Get(midID)
	if err != nil {
		t.Fatal(err)
	}
	nextOffRe := regexp.MustCompile(`offset=(\d+)\)`)
	const truncMarker = "\n... [已截断:"
	var stitched strings.Builder
	offset := 0
	pages := 0
	for {
		pages++
		if pages > 40 {
			t.Fatal("pagination took too many iterations")
		}
		pageOut := callTrafficTool(t, tget, map[string]any{
			"id":        midID,
			"section":   "resp",
			"offset":    offset,
			"max_chars": 4096,
		})
		if strings.Contains(pageOut, "流量文件树") {
			t.Fatalf("obsolete 流量文件树 notice appeared on page %d", pages)
		}
		if !utf8.ValidString(pageOut) {
			t.Fatalf("page %d broke UTF-8 rune boundary at offset=%d", pages, offset)
		}
		idx := strings.Index(pageOut, truncMarker)
		if idx < 0 {
			stitched.WriteString(pageOut)
			break
		}
		stitched.WriteString(pageOut[:idx])
		m := nextOffRe.FindStringSubmatch(pageOut[idx:])
		if len(m) != 2 {
			t.Fatalf("missing next offset in truncation notice: %s", pageOut[idx:])
		}
		nextOff, err := strconv.Atoi(m[1])
		if err != nil || nextOff <= offset {
			t.Fatalf("invalid next offset %q from offset %d", m[1], offset)
		}
		offset = nextOff
	}
	if pages < 10 {
		t.Fatalf("expected multi-page traversal for 50KB at 4096 max_chars, got %d pages", pages)
	}
	if stitched.String() != wantFullResp {
		t.Fatalf("stitched 50KB response mismatch: got len=%d, want len=%d", stitched.Len(), len(wantFullResp))
	}

	// Assert (3): grep="secret_token" directly hits the clue at ~32,000 bytes in 50KB inline response
	// with ±2 context lines, line numbers, and byte offsets.
	grepMid := callTrafficTool(t, tget, map[string]any{"id": midID, "grep": "secret_token"})
	for _, want := range []string{
		"ARTEX_50KB_INLINE_SECRET_9981",
		"ctx-before-1: config_section=auth",
		"ctx-before-2: provider=internal_sso",
		"ctx-after-1: token_ttl=3600",
		"ctx-after-2: env=production",
		"@offset=",
	} {
		if !strings.Contains(grepMid, want) {
			t.Fatalf("50KB grep output missing %q:\n%s", want, grepMid)
		}
	}

	// Assert 300KB @blob exchange: default view gives traffic_blob guidance (never "流量文件树"),
	// and grep streams the @blob file to find the clue at ~285KB!
	bigDefault := callTrafficTool(t, tget, map[string]any{"id": bigID})
	if strings.Contains(bigDefault, "流量文件树") {
		t.Fatalf("300KB output still mentions 流量文件树:\n%s", bigDefault)
	}
	if !strings.Contains(bigDefault, "traffic_blob") {
		t.Fatalf("300KB @blob output missing traffic_blob guidance:\n%s", bigDefault)
	}
	grepBig := callTrafficTool(t, tget, map[string]any{"id": bigID, "grep": "secret_token"})
	for _, want := range []string{
		"ARTEX_300KB_BLOB_SECRET_7742",
		"blob-ctx-up: table=sys_credentials",
		"blob-ctx-down: commit_tx=ok",
		"@offset=",
	} {
		if !strings.Contains(grepBig, want) {
			t.Fatalf("300KB @blob streaming grep missing %q:\n%s", want, grepBig)
		}
	}

	// Assert (4) [P1-1]: Using @offset reported by grep on a 300KB @blob response
	// directly in traffic_get(id=bigID, section="resp", offset=...) reads the exact
	// window inside head+"\n"+fullBlob without out-of-bounds errors!
	grepOffRe := regexp.MustCompile(`>\s+L\d+\s+@offset=(\d+):`)
	offMatch := grepOffRe.FindStringSubmatch(grepBig)
	if len(offMatch) != 2 {
		t.Fatalf("failed to extract match @offset from grepBig:\n%s", grepBig)
	}
	hitOffset, err := strconv.Atoi(offMatch[1])
	if err != nil || hitOffset < 250*1024 {
		t.Fatalf("unexpected 300KB @blob hitOffset=%d (raw=%q, err=%v)", hitOffset, offMatch[1], err)
	}
	blobRespWindow := callTrafficTool(t, tget, map[string]any{
		"id":        bigID,
		"section":   "resp",
		"offset":    hitOffset,
		"max_chars": 4096,
	})
	if strings.Contains(blobRespWindow, "已超出") {
		t.Fatalf("traffic_get section=resp rejected @blob grep @offset=%d:\n%s", hitOffset, blobRespWindow)
	}
	if !utf8.ValidString(blobRespWindow) {
		t.Fatalf("300KB @blob section=resp window broke UTF-8 at offset=%d", hitOffset)
	}
	for _, want := range []string{
		"ARTEX_300KB_BLOB_SECRET_7742",
		"blob-ctx-down: commit_tx=ok",
	} {
		if !strings.Contains(blobRespWindow, want) {
			t.Fatalf("300KB @blob section=resp at @offset=%d missing %q:\n%s", hitOffset, want, blobRespWindow)
		}
	}

	// Assert (5): Large (>256KB @blob) REQUEST body grep truncation recommends section="req"
	// (never hardcoded section="resp"), and its @offset reads back accurately via section="req"!
	var bigReqBuf strings.Builder
	for i := 1; i <= 4200; i++ {
		fmt.Fprintf(&bigReqBuf, "req_upload_chunk_%04d: payload=%s\n", i, strings.Repeat("Q", 60))
	}
	tr.record(newFlow("bigreq.example.com", "POST", "/api/import", []byte(bigReqBuf.String()), []byte(`{"ok":true}`), withRespType("application/json")))
	bigReqID := idByHost("bigreq.example.com")
	grepReqTrunc := callTrafficTool(t, tget, map[string]any{
		"id":        bigReqID,
		"grep":      "req_upload_chunk_",
		"max_chars": 1200,
	})
	if !strings.Contains(grepReqTrunc, `section="req"`) || strings.Contains(grepReqTrunc, `section="resp"`) {
		t.Fatalf("request-side grep truncation gave wrong section hint:\n%s", grepReqTrunc)
	}
	reqMatches := grepOffRe.FindAllStringSubmatch(grepReqTrunc, -1)
	if len(reqMatches) == 0 {
		t.Fatalf("failed to extract request @offset from:\n%s", grepReqTrunc)
	}
	lastReqOff, _ := strconv.Atoi(reqMatches[len(reqMatches)-1][1])
	reqWindow := callTrafficTool(t, tget, map[string]any{
		"id":        bigReqID,
		"section":   "req",
		"offset":    lastReqOff,
		"max_chars": 1024,
	})
	if strings.Contains(reqWindow, "已超出") || !strings.Contains(reqWindow, "req_upload_chunk_") {
		t.Fatalf("request @blob section=req readback failed at @offset=%d:\n%s", lastReqOff, reqWindow)
	}
}
