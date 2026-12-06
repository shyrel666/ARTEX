package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestConfigFromOpenAIResponses locks the openai-responses format wiring:
// ConfigFrom resolves the Responses format, strips a full /responses endpoint
// back to the API base, and Provider() round-trips the short name. NewProvider
// must build a working provider for it.
func TestConfigFromOpenAIResponses(t *testing.T) {
	c := ConfigFrom("openai-responses", "gpt-5", "https://gw.example/v1/responses", "sk-x", "")
	if c.Format != llm.FormatOpenAIResponses {
		t.Fatalf("format=%v, want FormatOpenAIResponses", c.Format)
	}
	if c.BaseURL != "https://gw.example/v1" {
		t.Fatalf("base_url=%q, want the /responses suffix stripped", c.BaseURL)
	}
	if c.Provider() != "openai-responses" {
		t.Fatalf("Provider()=%q", c.Provider())
	}
	if !c.Stream { // default streaming preserved
		t.Fatal("Stream should default true")
	}
	if _, err := c.NewProvider(); err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
}

func TestOpenAIResponsesDefaultModel(t *testing.T) {
	c := ConfigFrom("openai-responses", "", "https://gw.example/v1", "sk-x", "")
	if c.Model != defaultOpenAIResponsesModel {
		t.Fatalf("ConfigFrom default model = %q, want %q", c.Model, defaultOpenAIResponsesModel)
	}
	t.Setenv("ARTEX_LLM_PROVIDER", "openai-responses")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("OPENAI_API_KEY", "sk-x")
	envCfg, ok := FromEnv()
	if !ok {
		t.Fatal("FromEnv ok=false, want true")
	}
	if envCfg.Model != defaultOpenAIResponsesModel {
		t.Fatalf("FromEnv default model = %q, want %q", envCfg.Model, defaultOpenAIResponsesModel)
	}
}

func TestTestConnectionSendsNoTools(t *testing.T) {
	var seenTools []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			w.WriteHeader(500)
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("unmarshal body: %v", err)
			w.WriteHeader(400)
			return
		}
		if raw, ok := payload["tools"]; ok && raw != nil {
			if list, ok := raw.([]any); ok {
				seenTools = list
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","model":"test-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}}`))
	}))
	defer srv.Close()

	cfg := ConfigFrom("openai", "test-model", srv.URL+"/v1", "sk-test", "")
	cfg.Stream = false
	_, reply, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	if reply != "OK" {
		t.Fatalf("reply = %q, want OK", reply)
	}
	if len(seenTools) != 0 {
		t.Fatalf("TestConnection sent %d tool(s), want 0 (tools=%v)", len(seenTools), seenTools)
	}
}
