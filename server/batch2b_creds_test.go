package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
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
