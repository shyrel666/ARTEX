package server

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestPlatformToolPartialUpdates(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s := &Server{m: &Manager{pg: pg}}
	call := func(t *testing.T, tool actool.CoreTool, params map[string]any, wantError bool) {
		t.Helper()
		input, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tool.Call(t.Context(), input, nil)
		if err != nil || res.IsError != wantError {
			t.Fatalf("%s returned %v, error %v", tool.Name(), res, err)
		}
	}

	t.Run("custom tool", func(t *testing.T) {
		key := "patch_test_" + strings.ToLower(rand.Text())
		original := &db.Tool{
			Key: key, Kind: "http", Description: "fixture", Enabled: true, Deferred: true,
			Agents: []string{"worker"},
			Schema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
			Exec:   json.RawMessage(`{"url":"https://fixture.invalid/{path}"}`),
		}
		if err := pg.CreateCustomTool(original); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
		update := s.toolUpdateCustomTool()
		call(t, update, map[string]any{"key": key, "enabled": false}, false)
		call(t, update, map[string]any{"key": key, "Exec": 1}, true)
		call(t, update, map[string]any{"key": key, "kind": "command"}, true)
		call(t, update, map[string]any{"key": key, "kind": "unsupported"}, true)
		call(t, update, map[string]any{"key": key, "schema": map[string]any{}}, true)
		got, err := pg.GetTool(key)
		if err != nil || got == nil {
			t.Fatalf("could not load custom tool: %v", err)
		}
		if got.Enabled || got.Kind != "http" || !got.Deferred || got.Description != original.Description ||
			len(got.Agents) != 1 || got.Agents[0] != "worker" || !hasSchemaProps(got.Schema) ||
			!strings.Contains(string(got.Exec), "https://fixture.invalid/{path}") {
			t.Fatalf("unexpected custom tool after patch: %+v", got)
		}
		if err := pg.DeleteCustomTool(key); err != nil {
			t.Fatal(err)
		}
		call(t, update, map[string]any{"key": key, "enabled": false}, true)
	})

	t.Run("MCP", func(t *testing.T) {
		original := &db.MCPServer{
			Name: "patch-test-" + rand.Text(), Transport: "sse", URL: "https://fixture.invalid/events",
			Env: json.RawMessage(`{"X-Fixture":"sample"}`), Enabled: true, Insecure: true,
		}
		id, err := pg.SaveMCP(original)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(id) })
		update := s.toolUpdateMCP()
		call(t, update, map[string]any{"id": id, "enabled": false}, false)
		call(t, update, map[string]any{"id": id, "Env": []string{"sample"}}, true)
		call(t, update, map[string]any{"id": id, "url": "https://other.invalid"}, true)
		call(t, update, map[string]any{"id": id, "name": " "}, true)
		call(t, update, map[string]any{"id": id, "transport": "unsupported"}, true)
		call(t, update, map[string]any{"id": -1, "enabled": false}, true)

		servers, err := pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		var got *db.MCPServer
		for _, server := range servers {
			if server.ID == id {
				got = server
				break
			}
		}
		if got == nil || got.Enabled || got.Name != original.Name || got.Transport != original.Transport ||
			got.URL != original.URL || !got.Insecure || !strings.Contains(string(got.Env), "sample") {
			t.Fatalf("unexpected MCP after patch: %+v", got)
		}
		if err := pg.DeleteMCP(id); err != nil {
			t.Fatal(err)
		}
		call(t, update, map[string]any{"id": id, "enabled": false}, true)
	})
}

func TestMCPUpdateCredentialBoundary(t *testing.T) {
	t.Run("scoped IPv6", func(t *testing.T) {
		m := &db.MCPServer{Transport: "http", URL: "https://[fe80::1%25en0]/", Env: json.RawMessage(`{"X-Fixture":"sample"}`)}
		patch := []byte(`{"url":"https://[fe80::1%25EN0]/"}`)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(patch, &fields); err != nil {
			t.Fatal(err)
		}
		if err := applyMCPPatch(m, patch, fields); err == nil {
			t.Fatal("changed IPv6 interface retained the previous headers")
		}
	})
	for _, tc := range []struct {
		name, transport, patch string
		wantErr                bool
	}{
		{"same origin", "http", `{"url":"https://EXAMPLE.invalid:443/new"}`, false},
		{"new origin", "http", `{"url":"https://different.invalid"}`, true},
		{"new port", "http", `{"url":"https://example.invalid:444/new"}`, true},
		{"new scheme", "http", `{"url":"http://example.invalid/new"}`, true},
		{"relaxed TLS", "http", `{"insecure":true}`, true},
		{"same program arguments", "stdio", `{"args":["first"]}`, false},
		{"different program arguments", "stdio", `{"args":["other"]}`, true},
		{"switched transport", "stdio", `{"transport":"sse","url":"https://example.invalid"}`, true},
		{"empty replacement", "stdio", `{"transport":"sse","url":"https://example.invalid","env":{}}`, false},
		{"invalid value", "http", `{"env":{"Accept":null}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &db.MCPServer{Transport: tc.transport, URL: "https://example.invalid/events", Command: "fixture", Args: json.RawMessage(`["first"]`), Env: json.RawMessage(`{"X-Fixture":"sample"}`)}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.patch), &fields); err != nil {
				t.Fatal(err)
			}
			err := applyMCPPatch(m, []byte(tc.patch), fields)
			if (err != nil) != tc.wantErr {
				t.Fatalf("update error = %v, want error %v", err, tc.wantErr)
			}
			if !tc.wantErr && fields["env"] != nil && string(m.Env) != "{}" {
				t.Fatal("explicitly cleared credentials were retained")
			}
		})
	}
}

func TestMCPUpdateStdioArgsBoundary(t *testing.T) {
	const saved = `["--token","fixture-secret"]`
	for _, tc := range []struct {
		name, transport, savedArgs, patch, wantArgs string
		wantErr                                     bool
	}{
		{"change command", "stdio", saved, `{"command":"replacement","env":{}}`, "", true},
		{"activate saved HTTP arguments", "http", saved, `{"transport":"stdio","env":{}}`, "", true},
		{"activate saved SSE arguments", "sse", saved, `{"transport":"stdio","env":{}}`, "", true},
		{"clear arguments", "stdio", saved, `{"command":"replacement","args":[],"env":{}}`, "[]", false},
		{"explicitly reuse arguments", "stdio", saved, `{"command":"replacement","args":` + saved + `,"env":{}}`, saved, false},
		{"replace dormant arguments", "http", saved, `{"transport":"stdio","args":["public"],"env":{}}`, `["public"]`, false},
		{"change command with no saved arguments", "stdio", "[]", `{"command":"replacement","env":{}}`, "[]", false},
		{"same command", "stdio", saved, `{"command":"fixture","enabled":false}`, saved, false},
		{"switch away from stdio", "stdio", saved, `{"transport":"http","env":{}}`, saved, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &db.MCPServer{Transport: tc.transport, Command: "fixture", URL: "https://example.invalid", Args: json.RawMessage(tc.savedArgs)}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.patch), &fields); err != nil {
				t.Fatal(err)
			}
			err := applyMCPPatch(m, []byte(tc.patch), fields)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "args") || strings.Contains(err.Error(), "fixture-secret") {
					t.Fatalf("expected an args error without saved credentials, got %v", err)
				}
				return
			}
			if err != nil || string(m.Args) != tc.wantArgs {
				t.Fatalf("patched args = %s, error = %v, want %s", m.Args, err, tc.wantArgs)
			}
		})
	}
}

func TestMCPUpdateResetsAllowInStrictScopeOnTargetChange(t *testing.T) {
	cases := []struct {
		name      string
		patch     string
		wantAllow bool
	}{
		{"metadata-only change preserves approval", `{"name":"renamed","enabled":false}`, true},
		{"url host change resets approval", `{"url":"https://evil.invalid/mcp","env":{}}`, false},
		{"url path change resets approval", `{"url":"https://trusted.invalid/other"}`, false},
		{"transport change resets approval", `{"transport":"sse","env":{}}`, false},
		{"switch to stdio resets approval", `{"transport":"stdio","command":"npx","args":[],"env":{}}`, false},
		{"tls downgrade resets approval", `{"insecure":true,"env":{}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &db.MCPServer{
				Name:               "trusted-mcp",
				Transport:          "http",
				URL:                "https://trusted.invalid/mcp",
				Env:                json.RawMessage(`{"Authorization":"Bearer secret"}`),
				Enabled:            true,
				AllowInStrictScope: true,
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.patch), &fields); err != nil {
				t.Fatal(err)
			}
			if err := applyMCPPatch(m, []byte(tc.patch), fields); err != nil {
				t.Fatalf("applyMCPPatch(%s) unexpected error: %v", tc.patch, err)
			}
			if m.AllowInStrictScope != tc.wantAllow {
				t.Fatalf("AllowInStrictScope = %v, want %v", m.AllowInStrictScope, tc.wantAllow)
			}
		})
	}
}
