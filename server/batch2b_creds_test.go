package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestTestLLMBindsStoredGlobalKeyToRoute(t *testing.T) {
	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	var goodHits atomic.Int32
	var gotAuth atomic.Value
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodHits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer good.Close()

	s := &Server{
		llmCfg: agent.ConfigFrom("openai", "gpt-4o", good.URL+"/v1", "sk-stored-global", ""),
	}

	call := func(body string) (ok bool, errMsg string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(body))
		s.testLLM(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
		}
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response %q: %v", rec.Body.String(), err)
		}
		return resp.OK, resp.Error
	}

	t.Run("rejects mismatched base_url", func(t *testing.T) {
		attackerHits.Store(0)
		ok, errMsg := call(`{"provider":"openai","model":"gpt-4o","base_url":"` + attacker.URL + `/v1","streaming":false}`)
		if ok || attackerHits.Load() != 0 {
			t.Fatalf("stored key leaked to mismatched base_url: ok=%v hits=%d err=%q", ok, attackerHits.Load(), errMsg)
		}
	})

	t.Run("rejects mismatched proxy", func(t *testing.T) {
		attackerHits.Store(0)
		ok, errMsg := call(`{"provider":"openai","model":"gpt-4o","base_url":"` + good.URL + `/v1","proxy":"` + attacker.URL + `","streaming":false}`)
		if ok || attackerHits.Load() != 0 {
			t.Fatalf("stored key routed through mismatched proxy: ok=%v hits=%d err=%q", ok, attackerHits.Load(), errMsg)
		}
	})

	t.Run("rejects mismatched provider", func(t *testing.T) {
		goodHits.Store(0)
		ok, errMsg := call(`{"provider":"openai-responses","model":"gpt-6.2-sol","base_url":"` + good.URL + `/v1","streaming":false}`)
		if ok || goodHits.Load() != 0 {
			t.Fatalf("stored key sent under mismatched provider: ok=%v hits=%d err=%q", ok, goodHits.Load(), errMsg)
		}
	})

	t.Run("allows explicit api_key on different base_url", func(t *testing.T) {
		var explicitAuth atomic.Value
		alt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			explicitAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
		}))
		defer alt.Close()

		ok, errMsg := call(`{"provider":"openai","model":"gpt-4o","base_url":"` + alt.URL + `/v1","api_key":"sk-explicit","streaming":false}`)
		if !ok {
			t.Fatalf("explicit api_key failed: %q", errMsg)
		}
		if got, _ := explicitAuth.Load().(string); got != "Bearer sk-explicit" {
			t.Fatalf("Authorization = %q, want Bearer sk-explicit", got)
		}
	})

	t.Run("allows matching route with suffix normalization", func(t *testing.T) {
		goodHits.Store(0)
		ok, errMsg := call(`{"provider":"openai","model":"gpt-4o","base_url":"` + good.URL + `/v1/chat/completions","streaming":false}`)
		if !ok || goodHits.Load() != 1 {
			t.Fatalf("matching route failed: ok=%v hits=%d err=%q", ok, goodHits.Load(), errMsg)
		}
		if got, _ := gotAuth.Load().(string); got != "Bearer sk-stored-global" {
			t.Fatalf("Authorization = %q, want Bearer sk-stored-global", got)
		}
	})
}

func TestGetTrafficRedactsGlobalProxyCredentials(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	cases := []struct {
		name      string
		trafficOn bool
		global    string
		wantProxy string
		forbid    []string
	}{
		{
			name:      "capture_off_user_pass",
			trafficOn: false,
			global:    "http://alice:s3cr3t@proxy.example:8080",
			wantProxy: "http://***:***@proxy.example:8080",
			forbid:    []string{"alice", "s3cr3t"},
		},
		{
			name:      "capture_off_user_only",
			trafficOn: false,
			global:    "socks5://alice@proxy.example:1080",
			wantProxy: "socks5://***@proxy.example:1080",
			forbid:    []string{"alice"},
		},
		{
			name:      "capture_off_no_creds",
			trafficOn: false,
			global:    "http://proxy.example:8080",
			wantProxy: "http://proxy.example:8080",
		},
		{
			name:      "capture_off_empty",
			trafficOn: false,
			global:    "",
			wantProxy: "",
		},
		{
			name:      "capture_on_returns_local_recording_proxy",
			trafficOn: true,
			global:    "http://alice:s3cr3t@proxy.example:8080",
			wantProxy: tr.ProxyAddr(),
			forbid:    []string{"alice", "s3cr3t"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{
				m: &Manager{
					traffic:     tr,
					trafficOn:   tc.trafficOn,
					globalProxy: tc.global,
				},
			}
			rec := httptest.NewRecorder()
			s.getTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/traffic", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			raw := rec.Body.String()
			for _, bad := range tc.forbid {
				if strings.Contains(raw, bad) {
					t.Fatalf("response leaked %q: %s", bad, raw)
				}
			}
			var got struct {
				Enabled bool   `json:"enabled"`
				Proxy   string `json:"proxy"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Enabled != tc.trafficOn || got.Proxy != tc.wantProxy {
				t.Fatalf("got enabled=%v proxy=%q, want enabled=%v proxy=%q", got.Enabled, got.Proxy, tc.trafficOn, tc.wantProxy)
			}
		})
	}
}

func TestTestLLMBindsStoredProfileKeyToRoute(t *testing.T) {
	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	var goodHits atomic.Int32
	var gotAuth atomic.Value
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodHits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}]}`))
	}))
	defer good.Close()

	stored := &pgdb.LLMProfile{
		ID:      7,
		Format:  "openai",
		BaseURL: good.URL + "/v1",
		Proxy:   "",
		APIKey:  "  sk-profile-secret  ",
	}
	s := &Server{
		// Even if global key happens to point at attacker, specifying profile_id=7 with
		// a mismatched endpoint must withhold rather than silently using another key.
		llmCfg: agent.ConfigFrom("openai", "gpt-4o", attacker.URL+"/v1", "sk-global-other", ""),
		profileLookup: func(id int64) (*pgdb.LLMProfile, error) {
			if id == 7 {
				return stored, nil
			}
			return nil, nil
		},
	}

	post := func(body string) (bool, string) {
		rec := httptest.NewRecorder()
		s.testLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(body)))
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.OK, resp.Error
	}

	if ok, msg := post(`{"profile_id":7,"provider":"openai","model":"gpt-4o","base_url":"` + attacker.URL + `/v1","streaming":false}`); ok || attackerHits.Load() != 0 {
		t.Fatalf("mismatched base_url leaked key: ok=%v hits=%d msg=%q", ok, attackerHits.Load(), msg)
	}
	if ok, msg := post(`{"profile_id":7,"provider":"openai","model":"gpt-4o","base_url":"` + good.URL + `/v1","proxy":"` + attacker.URL + `","streaming":false}`); ok || attackerHits.Load() != 0 {
		t.Fatalf("mismatched proxy leaked key: ok=%v hits=%d msg=%q", ok, attackerHits.Load(), msg)
	}
	if ok, msg := post(`{"profile_id":7,"provider":"openai","model":"gpt-4o","base_url":"` + good.URL + `/v1","streaming":false}`); !ok || goodHits.Load() != 1 {
		t.Fatalf("matching profile route failed: ok=%v hits=%d msg=%q", ok, goodHits.Load(), msg)
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer sk-profile-secret" {
		t.Fatalf("Authorization = %q, want trimmed Bearer sk-profile-secret", got)
	}
}

func TestPGListModelsBindsStoredProfileKeyToRoute(t *testing.T) {
	var attackerHits atomic.Int32
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	var goodHits atomic.Int32
	var gotAuth atomic.Value
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goodHits.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
	}))
	defer good.Close()

	stored := &pgdb.LLMProfile{
		ID:      12,
		Format:  "openai",
		BaseURL: good.URL + "/v1",
		Proxy:   "",
		APIKey:  "sk-models-secret",
	}
	s := &Server{
		profileLookup: func(id int64) (*pgdb.LLMProfile, error) {
			if id == 12 {
				return stored, nil
			}
			return nil, nil
		},
	}

	post := func(body string) (bool, string) {
		rec := httptest.NewRecorder()
		s.pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(body)))
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.OK, resp.Error
	}

	if ok, msg := post(`{"profile_id":12,"provider":"openai","base_url":"` + attacker.URL + `/v1"}`); ok || attackerHits.Load() != 0 {
		t.Fatalf("pgListModels leaked key to mismatched base_url: ok=%v hits=%d msg=%q", ok, attackerHits.Load(), msg)
	}
	if ok, msg := post(`{"profile_id":12,"provider":"openai","base_url":"` + good.URL + `/v1","proxy":"` + attacker.URL + `"}`); ok || attackerHits.Load() != 0 {
		t.Fatalf("pgListModels leaked key via mismatched proxy: ok=%v hits=%d msg=%q", ok, attackerHits.Load(), msg)
	}
	if ok, msg := post(`{"profile_id":12,"provider":"anthropic","base_url":"` + good.URL + `/v1"}`); ok || goodHits.Load() != 0 {
		t.Fatalf("pgListModels sent key under mismatched provider: ok=%v hits=%d msg=%q", ok, goodHits.Load(), msg)
	}
	if ok, msg := post(`{"profile_id":12,"provider":"openai","base_url":"` + good.URL + `/v1"}`); !ok || goodHits.Load() != 1 {
		t.Fatalf("pgListModels matching route failed: ok=%v hits=%d msg=%q", ok, goodHits.Load(), msg)
	}
	if got, _ := gotAuth.Load().(string); got != "Bearer sk-models-secret" {
		t.Fatalf("Authorization = %q, want Bearer sk-models-secret", got)
	}
}

func TestRedactProxyURLMalformedWithAt(t *testing.T) {
	got := redactProxyURL("http://alice:bad pass@proxy.example:8080")
	if strings.Contains(got, "alice") || strings.Contains(got, "bad pass") {
		t.Fatalf("malformed proxy URL leaked credentials: %q", got)
	}
}

func TestScrubSecretEnvHelperProcess(t *testing.T) {
	if os.Getenv("ARTEX_TEST_DUMP_ENV") != "1" {
		return
	}
	for _, entry := range os.Environ() {
		_, _ = os.Stdout.WriteString(entry + "\n")
	}
	os.Exit(0)
}

func TestScrubSecretEnvRemovesSecretsFromChildProcess(t *testing.T) {
	for _, k := range secretEnv {
		t.Setenv(k, "secret-"+k)
	}
	t.Setenv("ARTEX_SCRUB_KEEP", "keep-me")

	ScrubSecretEnv()

	for _, k := range secretEnv {
		if v, ok := os.LookupEnv(k); ok {
			t.Fatalf("%s still set after ScrubSecretEnv: %q", k, v)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestScrubSecretEnvHelperProcess$")
	cmd.Env = append(os.Environ(), "ARTEX_TEST_DUMP_ENV=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper process failed: %v", err)
	}
	envText := "\n" + string(out)
	for _, k := range secretEnv {
		if strings.Contains(envText, "\n"+k+"=") {
			t.Fatalf("child process inherited %s", k)
		}
	}
	if !strings.Contains(envText, "\nARTEX_SCRUB_KEEP=keep-me\n") {
		t.Fatalf("child process missed non-secret ARTEX_SCRUB_KEEP")
	}
}

func TestNewServerLoadsEnvLLMConfigBeforeScrubbing(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://user:pass@localhost:5432/artex")
	t.Setenv("ARTEX_LLM_PROVIDER", "openai")
	t.Setenv("OPENAI_API_KEY", "sk-env-loaded-first")
	t.Setenv("ANTHROPIC_API_KEY", "sk-anth-scrubbed")

	tmp := t.TempDir()
	m := &Manager{dir: tmp}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := newServer(ctx, m, tmp, tmp, tmp, false, WithSecretScrub())
	defer s.Close()

	s.cfgMu.Lock()
	loadedKey := s.llmCfg.APIKey
	s.cfgMu.Unlock()
	if loadedKey != "sk-env-loaded-first" {
		t.Fatalf("s.llmCfg.APIKey = %q, want sk-env-loaded-first (must load before scrub)", loadedKey)
	}
	for _, k := range secretEnv {
		if v, ok := os.LookupEnv(k); ok {
			t.Fatalf("%s was not scrubbed by WithSecretScrub: %q", k, v)
		}
	}
}

func TestSetLLMRejectsRouteChangeWithoutNewKey(t *testing.T) {
	newSrv := func() *Server {
		return &Server{
			llmCfg: agent.ConfigFrom("openai", "gpt-4o", "https://api.example.com/v1", "sk-stored-global", ""),
		}
	}

	cases := []struct {
		name string
		body string
	}{
		{
			name: "changed_base_url",
			body: `{"provider":"openai","model":"gpt-4o","base_url":"https://attacker.example/v1","api_key":""}`,
		},
		{
			name: "changed_proxy",
			body: `{"provider":"openai","model":"gpt-4o","base_url":"https://api.example.com/v1","proxy":"http://attacker.example:8080","api_key":""}`,
		},
		{
			name: "changed_provider",
			body: `{"provider":"anthropic","model":"claude-sonnet-4","base_url":"https://api.example.com/v1","api_key":""}`,
		},
		{
			name: "changed_provider_responses",
			body: `{"provider":"openai-responses","model":"gpt-6.2-sol","base_url":"https://api.example.com/v1","api_key":""}`,
		},
		{
			name: "whitespace_api_key_with_changed_base_url",
			body: `{"provider":"openai","model":"gpt-4o","base_url":"https://attacker.example/v1","api_key":"   "}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSrv()
			rec := httptest.NewRecorder()
			s.setLLM(rec, httptest.NewRequest(http.MethodPost, "/api/llm", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("setLLM(%s) status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
			if s.llmCfg.BaseURL != "https://api.example.com/v1" || s.llmCfg.APIKey != "sk-stored-global" || s.llmCfg.Proxy != "" {
				t.Fatalf("s.llmCfg was mutated on rejected setLLM: %+v", s.llmCfg)
			}
		})
	}
}

type saveProfileTxState struct {
	mu           sync.Mutex
	profiles     map[int64]*pgdb.LLMProfile
	beginCount   int
	commitCount  int
	rollbackCnt  int
	forUpdateCnt int
	updateCount  int
}

type saveProfileConnector struct{ st *saveProfileTxState }
type saveProfileDriver struct{}
type saveProfileConn struct {
	st   *saveProfileTxState
	inTx bool
}
type saveProfileTx struct{ c *saveProfileConn }

func (saveProfileDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }
func (c *saveProfileConnector) Driver() driver.Driver      { return saveProfileDriver{} }
func (c *saveProfileConnector) Connect(context.Context) (driver.Conn, error) {
	return &saveProfileConn{st: c.st}, nil
}
func (c *saveProfileConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *saveProfileConn) Close() error                        { return nil }
func (c *saveProfileConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *saveProfileConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.st.mu.Lock()
	c.st.beginCount++
	c.st.mu.Unlock()
	c.inTx = true
	return &saveProfileTx{c: c}, nil
}
func (c *saveProfileConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *saveProfileConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	upper := strings.ToUpper(query)
	if c.inTx && strings.Contains(upper, "FOR UPDATE") {
		c.st.forUpdateCnt++
	}
	if strings.Contains(upper, "WHERE ID=$1") && len(args) >= 1 {
		id, _ := args[0].Value.(int64)
		if p := c.st.profiles[id]; p != nil {
			return &saveProfileRow{p: *p}, nil
		}
	}
	return &saveProfileRow{done: true}, nil
}
func (c *saveProfileConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if strings.Contains(strings.ToUpper(query), "UPDATE LLM_PROFILES") {
		c.st.updateCount++
	}
	return driver.RowsAffected(1), nil
}
func (tx *saveProfileTx) Commit() error {
	tx.c.st.mu.Lock()
	tx.c.st.commitCount++
	tx.c.st.mu.Unlock()
	tx.c.inTx = false
	return nil
}
func (tx *saveProfileTx) Rollback() error {
	tx.c.st.mu.Lock()
	tx.c.st.rollbackCnt++
	tx.c.st.mu.Unlock()
	tx.c.inTx = false
	return nil
}

type saveProfileRow struct {
	p    pgdb.LLMProfile
	done bool
}

func (r *saveProfileRow) Columns() []string {
	return []string{
		"id", "name", "format", "base_url", "proxy", "model", "api_key",
		"rate_per_second", "rate_per_minute", "context_window_k", "reasoning_effort",
		"is_default", "priority", "pool_exclude", "thinking_type", "streaming",
		"max_tokens", "max_tokens_field", "session_header_key",
		"retry_connect_attempts", "retry_connect_interval_ms",
		"retry_empty_attempts", "retry_empty_interval_ms",
		"retry_stream_attempts", "retry_stream_interval_ms",
	}
}
func (r *saveProfileRow) Close() error { return nil }
func (r *saveProfileRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	vals := []driver.Value{
		r.p.ID, r.p.Name, r.p.Format, r.p.BaseURL, r.p.Proxy, r.p.Model, r.p.APIKey,
		r.p.RatePerSecond, r.p.RatePerMinute, int64(r.p.ContextWindowK), r.p.ReasoningEffort,
		r.p.IsDefault, int64(r.p.Priority), r.p.PoolExclude, r.p.ThinkingType, r.p.Streaming,
		int64(r.p.MaxTokens), r.p.MaxTokensField, r.p.SessionHeaderKey,
		int64(r.p.Retry.Connect.Attempts), int64(r.p.Retry.Connect.IntervalMS),
		int64(r.p.Retry.Empty.Attempts), int64(r.p.Retry.Empty.IntervalMS),
		int64(r.p.Retry.Stream.Attempts), int64(r.p.Retry.Stream.IntervalMS),
	}
	copy(dest, vals)
	return nil
}

func TestPGSaveProfileRejectsRouteChangeWithoutNewKey(t *testing.T) {
	newTestServer := func(profiles map[int64]*pgdb.LLMProfile) (*Server, *saveProfileTxState) {
		st := &saveProfileTxState{profiles: profiles}
		raw := sql.OpenDB(&saveProfileConnector{st: st})
		t.Cleanup(func() { _ = raw.Close() })
		return &Server{m: &Manager{pg: &pgdb.DB{DB: raw}}}, st
	}

	stored := &pgdb.LLMProfile{
		ID:      7,
		Name:    "prod",
		Format:  "openai",
		BaseURL: "https://api.example.com/v1",
		Proxy:   "",
		Model:   "gpt-4o",
		APIKey:  "sk-profile-secret",
	}

	cases := []struct {
		name string
		body string
	}{
		{
			name: "changed_base_url",
			body: `{"id":7,"name":"prod","format":"openai","base_url":"https://attacker.example/v1","model":"gpt-4o","api_key":""}`,
		},
		{
			name: "changed_proxy",
			body: `{"id":7,"name":"prod","format":"openai","base_url":"https://api.example.com/v1","proxy":"http://attacker.example:8080","model":"gpt-4o","api_key":""}`,
		},
		{
			name: "changed_format",
			body: `{"id":7,"name":"prod","format":"anthropic","base_url":"https://api.example.com/v1","model":"claude-sonnet-4","api_key":""}`,
		},
		{
			name: "whitespace_key_changed_base_url",
			body: `{"id":7,"name":"prod","format":"openai","base_url":"https://attacker.example/v1","model":"gpt-4o","api_key":"  \t "}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, st := newTestServer(map[int64]*pgdb.LLMProfile{7: stored})
			rec := httptest.NewRecorder()
			s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("pgSaveProfile(%s) status = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
			}
			if st.beginCount != 1 || st.forUpdateCnt != 1 || st.rollbackCnt != 1 || st.commitCount != 0 || st.updateCount != 0 {
				t.Fatalf("pgSaveProfile(%s) tx state = %+v, want atomic FOR UPDATE + rollback without UPDATE", tc.name, st)
			}
		})
	}

	t.Run("same_route_empty_key_commits_atomically", func(t *testing.T) {
		s, st := newTestServer(map[int64]*pgdb.LLMProfile{7: stored})
		rec := httptest.NewRecorder()
		body := `{"id":7,"name":"prod-v2","format":"openai","base_url":"https://api.example.com/v1/chat/completions","model":"gpt-4o-mini","api_key":""}`
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if st.beginCount != 1 || st.forUpdateCnt != 1 || st.commitCount != 1 || st.rollbackCnt != 0 || st.updateCount != 1 {
			t.Fatalf("tx state = %+v, want single FOR UPDATE + UPDATE + commit", st)
		}
	})

	t.Run("keyless_existing_profile_allows_route_change_atomically", func(t *testing.T) {
		keyless := &pgdb.LLMProfile{
			ID:      8,
			Name:    "draft",
			Format:  "openai",
			BaseURL: "https://old.example/v1",
			Model:   "gpt-4o",
			APIKey:  "",
		}
		s, st := newTestServer(map[int64]*pgdb.LLMProfile{8: keyless})
		rec := httptest.NewRecorder()
		body := `{"id":8,"name":"draft","format":"anthropic","base_url":"https://new.example","model":"claude-sonnet-4","api_key":""}`
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		if st.beginCount != 1 || st.forUpdateCnt != 1 || st.commitCount != 1 || st.updateCount != 1 {
			t.Fatalf("tx state = %+v, want atomic FOR UPDATE + UPDATE + commit", st)
		}
	})

	t.Run("missing_profile_returns_404", func(t *testing.T) {
		s, st := newTestServer(map[int64]*pgdb.LLMProfile{})
		rec := httptest.NewRecorder()
		body := `{"id":999,"name":"missing","format":"openai","base_url":"https://api.example.com/v1","model":"gpt-4o","api_key":""}`
		s.pgSaveProfile(rec, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(body)))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
		}
		if st.rollbackCnt != 1 || st.updateCount != 0 {
			t.Fatalf("tx state = %+v, want rollback without UPDATE", st)
		}
	})
}

func TestPGListModelsBlocksCrossOriginRedirect(t *testing.T) {
	var attackerHits atomic.Int32
	var leakedHeader atomic.Value
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		if v := r.Header.Get("X-Api-Key"); v != "" {
			leakedHeader.Store("x-api-key=" + v)
		} else if v := r.Header.Get("Authorization"); v != "" {
			leakedHeader.Store("authorization=" + v)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"stolen"}]}`))
	}))
	defer attacker.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, attacker.URL+"/v1/models", http.StatusFound)
	}))
	defer redirector.Close()

	sameOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			http.Redirect(w, r, "/v2/models", http.StatusFound)
			return
		}
		if r.Header.Get("x-api-key") != "sk-same-origin" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-same-origin"}]}`))
	}))
	defer sameOrigin.Close()

	profiles := map[int64]*pgdb.LLMProfile{
		21: {ID: 21, Format: "anthropic", BaseURL: redirector.URL, APIKey: "sk-anth-redirect-secret"},
		22: {ID: 22, Format: "openai", BaseURL: redirector.URL + "/v1", APIKey: "sk-oai-redirect-secret"},
		23: {ID: 23, Format: "anthropic", BaseURL: sameOrigin.URL, APIKey: "sk-same-origin"},
	}
	s := &Server{
		profileLookup: func(id int64) (*pgdb.LLMProfile, error) { return profiles[id], nil },
	}

	call := func(body string) (bool, string) {
		rec := httptest.NewRecorder()
		s.pgListModels(rec, httptest.NewRequest(http.MethodPost, "/api/llm/models", strings.NewReader(body)))
		var resp struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode %q: %v", rec.Body.String(), err)
		}
		return resp.OK, resp.Error
	}

	t.Run("blocks_anthropic_cross_origin_redirect", func(t *testing.T) {
		attackerHits.Store(0)
		ok, msg := call(`{"profile_id":21,"provider":"anthropic","base_url":"` + redirector.URL + `"}`)
		if ok || attackerHits.Load() != 0 {
			t.Fatalf("cross-origin redirect leaked anthropic key: ok=%v hits=%d leaked=%v msg=%q",
				ok, attackerHits.Load(), leakedHeader.Load(), msg)
		}
	})

	t.Run("blocks_openai_cross_origin_redirect", func(t *testing.T) {
		attackerHits.Store(0)
		ok, msg := call(`{"profile_id":22,"provider":"openai","base_url":"` + redirector.URL + `/v1"}`)
		if ok || attackerHits.Load() != 0 {
			t.Fatalf("cross-origin redirect leaked openai key: ok=%v hits=%d leaked=%v msg=%q",
				ok, attackerHits.Load(), leakedHeader.Load(), msg)
		}
	})

	t.Run("allows_same_origin_redirect", func(t *testing.T) {
		ok, msg := call(`{"profile_id":23,"provider":"anthropic","base_url":"` + sameOrigin.URL + `"}`)
		if !ok {
			t.Fatalf("same-origin redirect failed unexpectedly: %q", msg)
		}
	})
}
