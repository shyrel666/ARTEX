package traffic

import (
	"bufio"
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHostTSCompositeIndexReplacesHostIndex(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Legacy single-column idx_ex_host must be gone.
	var legacy int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_ex_host'`).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != 0 {
		t.Fatalf("legacy idx_ex_host still exists (count=%d)", legacy)
	}

	// Composite idx_ex_host_ts must exist with columns (host, ts) in order.
	rows, err := tr.DB().Query(`PRAGMA index_info(idx_ex_host_ts)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var seqno, cid int
		var name string
		if err := rows.Scan(&seqno, &cid, &name); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cols, ",") != "host,ts" {
		t.Fatalf("idx_ex_host_ts columns = %v, want [host ts]", cols)
	}

	// Simulate an upgraded DB that still had idx_ex_host: reopening must drop it idempotently.
	if _, err := tr.DB().Exec(`CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host)`); err != nil {
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	if err := tr2.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_ex_host'`).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != 0 {
		t.Fatalf("reopening did not drop legacy idx_ex_host (count=%d)", legacy)
	}
}

func TestFTSPendingTableExistsAndRecoversOnRestart(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		tr.Close()
		t.Skip("FTS5 unavailable")
	}

	var hasPending int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ex_fts_pending'`).Scan(&hasPending); err != nil {
		tr.Close()
		t.Fatal(err)
	}
	if hasPending != 1 {
		tr.Close()
		t.Fatalf("ex_fts_pending table missing (count=%d)", hasPending)
	}

	// Simulate crash residue: exchange row + ex_fts_pending row, nothing in ex_fts yet.
	res, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('crash-1', 100, 'recover.example', 'GET', '/p', 'http://recover.example/p', 200, 'text/plain', 0, 18, '')`)
	if err != nil {
		tr.Close()
		t.Fatal(err)
	}
	rowid, _ := res.LastInsertId()
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,resp_body) VALUES('crash-1','GET /p','HTTP 200',?)`,
		[]byte("crashrecovertoken!")); err != nil {
		tr.Close()
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)`,
		rowid, "crash-1", "http://recover.example/p\ncrashrecovertoken!"); err != nil {
		tr.Close()
		t.Fatal(err)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: Open must pick up the leftover pending row and make it searchable.
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()

	items, total, err := tr2.Page(PageQuery{Body: "crashrecovertoken", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatalf("Page: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].ID != "crash-1" {
		t.Fatalf("recovered search got total=%d items=%+v, want [crash-1]", total, items)
	}
	var leftover int
	if err := tr2.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&leftover); err != nil {
		t.Fatal(err)
	}
	if leftover != 0 {
		t.Fatalf("ex_fts_pending leftover = %d, want 0", leftover)
	}
}

func TestPlainHTTPKeepAliveSeparatesUpstreamHosts(t *testing.T) {
	var leakedToA atomic.Bool
	var hitsA, hitsB atomic.Int32
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		if r.URL.Path == "/secret-b" || r.Header.Get("Authorization") != "" {
			leakedToA.Store(true)
		}
		_, _ = w.Write([]byte("from-A"))
	}))
	defer srvA.Close()

	var authAtB atomic.Value
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		authAtB.Store(r.Header.Get("Authorization"))
		_, _ = w.Write([]byte("from-B"))
	}))
	defer srvB.Close()

	// Pick a free loopback port for go-mitmproxy.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()

	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()

	// Wait for proxy listener.
	var conn net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("proxy did not listen on %s: %v", proxyAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	br := bufio.NewReader(conn)
	send := func(rawReq string) string {
		t.Helper()
		if _, err := io.WriteString(conn, rawReq); err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	hostA := strings.TrimPrefix(srvA.URL, "http://")
	hostB := strings.TrimPrefix(srvB.URL, "http://")

	body1 := send(fmt.Sprintf("GET http://%s/one HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", hostA, hostA))
	if body1 != "from-A" {
		t.Fatalf("first response = %q, want from-A", body1)
	}
	body2 := send(fmt.Sprintf("GET http://%s/secret-b HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer secret-for-B\r\nConnection: close\r\n\r\n", hostB, hostB))
	if leakedToA.Load() {
		t.Fatal("plain-HTTP request for host B (with Authorization header) was sent to host A's upstream connection!")
	}
	if body2 != "from-B" {
		t.Fatalf("second response = %q, want from-B (hitsA=%d hitsB=%d)", body2, hitsA.Load(), hitsB.Load())
	}
	if got, _ := authAtB.Load().(string); got != "Bearer secret-for-B" {
		t.Fatalf("host B Authorization = %q, want Bearer secret-for-B", got)
	}
}

func TestDeleteHostSkipsReservedStoreDirectories(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	// Seed a marker file inside _ca, _blobs, and _delete_staging to verify none are moved/deleted.
	stagingDir := filepath.Join(dir, "_delete_staging")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	markers := []string{
		filepath.Join(dir, "_ca", "keep.txt"),
		filepath.Join(dir, "_blobs", "keep.txt"),
		filepath.Join(stagingDir, "keep.txt"),
	}
	for _, m := range markers {
		if err := os.WriteFile(m, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	reserved := []string{"_ca", "_CA", "_blobs", "_BLOBS", "_index", "_delete_staging", ".", ".."}
	for i, h := range reserved {
		id := fmt.Sprintf("res-%d", i)
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, i+1, h, "GET", "/", "http://example/", 200, "text/plain", 0, 0, ""); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := tr.DeleteHostsExact(reserved)
	if err != nil {
		t.Fatalf("DeleteHostsExact(reserved): %v", err)
	}
	if deleted != int64(len(reserved)) {
		t.Fatalf("deleted rows = %d, want %d", deleted, len(reserved))
	}
	tr.reaping.Wait()

	for _, m := range markers {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("reserved store marker %s was removed or moved: %v", m, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "_index", "index.sqlite")); err != nil {
		t.Fatalf("index.sqlite missing after reserved host delete: %v", err)
	}

	// Also verify DeleteHost (substring path via hostTrees) preserves _ca.
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('sub-1', 99, '_ca', 'GET', '/', 'http://_ca/', 200, 'text/plain', 0, 0, '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DeleteHost("_ca"); err != nil {
		t.Fatalf("DeleteHost(_ca): %v", err)
	}
	tr.reaping.Wait()
	if _, err := os.Stat(markers[0]); err != nil {
		t.Fatalf("_ca marker deleted by DeleteHost: %v", err)
	}

	// Windows-ambiguous trailing dot/space host names must NEVER resolve to internal dirs.
	ambiguous := []string{"_blobs.", "_ca.", "_CA.", "_index.", "_delete_staging.", "_blobs ", "_ca ", "...", "foo.", "bar "}
	for _, h := range ambiguous {
		if dir, ok := hostTreeDir(tr.dir, h); ok {
			t.Fatalf("hostTreeDir(%q) = (%q, true), want rejected", h, dir)
		}
	}
	for i, h := range []string{"_blobs.", "_ca.", "_index ", "_delete_staging.", "..."} {
		id := fmt.Sprintf("amb-%d", i)
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 200+i, h, "GET", "/", "http://example/", 200, "text/plain", 0, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.DeleteHostsExact([]string{"_blobs.", "_ca.", "_index ", "_delete_staging.", "..."}); err != nil {
		t.Fatalf("DeleteHostsExact(ambiguous): %v", err)
	}
	tr.reaping.Wait()
	for _, m := range markers {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("reserved store marker %s vanished after ambiguous host delete: %v", m, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "_index", "index.sqlite")); err != nil {
		t.Fatalf("index.sqlite missing after ambiguous host delete: %v", err)
	}

	// Direct stageTrees call with a path aliasing an internal dir (e.g. _blobs. on Windows)
	// must also refuse to stage it based on both name and OS directory identity.
	if stageDir, moves, err := tr.stageTrees([]string{
		filepath.Join(dir, "_blobs."),
		filepath.Join(dir, "_ca."),
		filepath.Join(dir, "_ca"),
		dir,
	}); err != nil || stageDir != "" || len(moves) != 0 {
		t.Fatalf("stageTrees staged reserved dir: stageDir=%q moves=%+v err=%v", stageDir, moves, err)
	}
	for _, m := range markers {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("reserved store marker %s vanished after direct stageTrees: %v", m, err)
		}
	}
}

func TestFTSQueue_SearchDrainsPending(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if !tr.fts {
		t.Skip("FTS5 unavailable")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once atomic.Bool
	tr.ftsq.mu.Lock()
	tr.ftsq.beforeIndex = func(ftsJob) {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	tr.ftsq.mu.Unlock()

	tr.record(newFlow("async.example", "GET", "/doc", nil, []byte("needle_search_drain_999")))
	<-entered // worker has popped the job and is blocked before writing ex_fts

	searchDone := make(chan int, 1)
	go func() {
		items, total, err := tr.Page(PageQuery{Body: "needle_search_drain_999", RespMin: -1, RespMax: -1}, 0, 10)
		if err != nil {
			t.Errorf("Page: %v", err)
			searchDone <- -1
			return
		}
		if total != len(items) {
			t.Errorf("total=%d != len(items)=%d", total, len(items))
		}
		searchDone <- total
	}()

	// Search must wait while the pending job is still indexing.
	select {
	case got := <-searchDone:
		t.Fatalf("search returned early (%d) before pending FTS job drained", got)
	case <-time.After(60 * time.Millisecond):
	}

	close(release)
	select {
	case got := <-searchDone:
		if got != 1 {
			t.Fatalf("search total = %d, want 1", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("search did not finish after releasing indexer")
	}
}

func TestFTSQueue_GracefulCloseDrainsPending(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.fts {
		tr.Close()
		t.Skip("FTS5 unavailable")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once atomic.Bool
	tr.ftsq.mu.Lock()
	tr.ftsq.beforeIndex = func(ftsJob) {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	tr.ftsq.mu.Unlock()

	tr.record(newFlow("close.example", "GET", "/1", nil, []byte("graceful_drain_first")))
	<-entered
	tr.record(newFlow("close.example", "GET", "/2", nil, []byte("graceful_drain_second")))

	closed := make(chan error, 1)
	go func() { closed <- tr.Close() }()

	// Close must wait for pending jobs to drain instead of returning immediately.
	select {
	case err := <-closed:
		t.Fatalf("Close returned before pending FTS jobs drained: %v", err)
	case <-time.After(60 * time.Millisecond):
	}

	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not finish after releasing indexer")
	}

	// Open SQLite directly (without calling traffic.Open/resume) to verify Close itself flushed ex_fts.
	raw, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var pending int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("ex_fts_pending after graceful Close = %d, want 0", pending)
	}
	for _, token := range []string{"graceful_drain_first", "graceful_drain_second"} {
		var cnt int
		if err := raw.QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote(token)).Scan(&cnt); err != nil {
			t.Fatal(err)
		}
		if cnt != 1 {
			t.Fatalf("ex_fts count for %q after Close = %d, want 1", token, cnt)
		}
	}
}

func TestFTSQueue_DeletedExchangeSkipped(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if !tr.fts {
		t.Skip("FTS5 unavailable")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var once atomic.Bool
	tr.ftsq.mu.Lock()
	tr.ftsq.beforeIndex = func(ftsJob) {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}
	tr.ftsq.mu.Unlock()

	tr.record(newFlow("gone.example", "GET", "/1", nil, []byte("deleted_before_indexed_token")))
	<-entered
	if _, err := tr.DeleteHostsExact([]string{"gone.example"}); err != nil {
		t.Fatal(err)
	}
	close(release)
	tr.ftsq.wait()

	var ftsCnt, pendCnt int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH ?`, ftsQuote("deleted_before_indexed_token")).Scan(&ftsCnt); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pendCnt); err != nil {
		t.Fatal(err)
	}
	if ftsCnt != 0 || pendCnt != 0 {
		t.Fatalf("expected (fts=0, pending=0) after deleting queued exchange, got (%d, %d)", ftsCnt, pendCnt)
	}
}
