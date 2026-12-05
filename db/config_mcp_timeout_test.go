package db

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPTimeoutValidation(t *testing.T) {
	for _, valid := range []int{0, MinMCPTimeoutSeconds, 300, MaxMCPTimeoutSeconds} {
		m := &MCPServer{Name: "mcp-valid", Transport: "http", TimeoutSeconds: valid}
		if err := validateMCP(m); err != nil {
			t.Errorf("validateMCP(timeout=%d) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []int{-10, -1, 1, MinMCPTimeoutSeconds - 1, MaxMCPTimeoutSeconds + 1, 9999} {
		m := &MCPServer{Name: "mcp-invalid", Transport: "http", TimeoutSeconds: invalid}
		err := validateMCP(m)
		if err == nil {
			t.Errorf("validateMCP(timeout=%d) succeeded, want validation error", invalid)
			continue
		}
		if !strings.Contains(err.Error(), "timeout_seconds") {
			t.Errorf("validateMCP(timeout=%d) error = %q, want mention of timeout_seconds", invalid, err)
		}
	}
}

func TestMCPTimeoutRoundTripAndZeroPreserve(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	findByID := func(t *testing.T, id int64) *MCPServer {
		t.Helper()
		list, err := d.ListMCP()
		if err != nil {
			t.Fatalf("ListMCP: %v", err)
		}
		for _, m := range list {
			if m.ID == id {
				return m
			}
		}
		t.Fatalf("MCP server id=%d not found in ListMCP", id)
		return nil
	}

	suffix := strings.ToLower(rand.Text())

	// 1. Default 0 persists as 0 and serializes as timeout_seconds.
	defID, err := d.SaveMCP(&MCPServer{
		Name:      "t-mcp-timeout-def-" + suffix,
		Transport: "http",
		URL:       "http://127.0.0.1:18080/mcp",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("SaveMCP default timeout: %v", err)
	}
	t.Cleanup(func() { execDBCleanup(t, d, `DELETE FROM mcp_servers WHERE id=$1`, defID) })

	defRow := findByID(t, defID)
	if defRow.TimeoutSeconds != 0 {
		t.Fatalf("default TimeoutSeconds = %d, want 0", defRow.TimeoutSeconds)
	}
	rawJSON, err := json.Marshal(defRow)
	if err != nil || !strings.Contains(string(rawJSON), `"timeout_seconds":0`) {
		t.Fatalf("marshaled MCPServer = %s, err = %v; want timeout_seconds:0", rawJSON, err)
	}

	// 2. Boundary custom timeouts [10, 1800] persist accurately.
	for _, want := range []int{MinMCPTimeoutSeconds, 300, MaxMCPTimeoutSeconds} {
		name := "t-mcp-timeout-" + suffix + "-" + strings.ToLower(rand.Text())
		id, err := d.SaveMCP(&MCPServer{
			Name:           name,
			Transport:      "sse",
			URL:            "http://127.0.0.1:18080/sse",
			Enabled:        true,
			TimeoutSeconds: want,
		})
		if err != nil {
			t.Fatalf("SaveMCP(timeout=%d): %v", want, err)
		}
		t.Cleanup(func() { execDBCleanup(t, d, `DELETE FROM mcp_servers WHERE id=$1`, id) })
		got := findByID(t, id)
		if got.TimeoutSeconds != want {
			t.Fatalf("TimeoutSeconds = %d, want %d", got.TimeoutSeconds, want)
		}
	}

	// 3. Invalid timeout values are rejected on insert without writing rows.
	for _, bad := range []int{-1, 1, 9, 1801} {
		if _, err := d.SaveMCP(&MCPServer{
			Name:           "t-mcp-timeout-bad-" + suffix,
			Transport:      "http",
			URL:            "http://127.0.0.1:18080/mcp",
			TimeoutSeconds: bad,
		}); err == nil {
			t.Fatalf("SaveMCP insert with timeout=%d succeeded, want error", bad)
		}
	}

	// 4. Unmodified frontend update sending timeout_seconds=0 preserves DB custom timeout.
	customID, err := d.SaveMCP(&MCPServer{
		Name:           "t-mcp-timeout-custom-" + suffix,
		Transport:      "stdio",
		Command:        "fixture-cmd",
		Args:           json.RawMessage(`["--serve"]`),
		Env:            json.RawMessage(`{}`),
		Enabled:        true,
		TimeoutSeconds: 300,
	})
	if err != nil {
		t.Fatalf("SaveMCP custom timeout: %v", err)
	}
	t.Cleanup(func() { execDBCleanup(t, d, `DELETE FROM mcp_servers WHERE id=$1`, customID) })

	if _, err := d.SaveMCP(&MCPServer{
		ID:             customID,
		Name:           "t-mcp-timeout-custom-" + suffix,
		Transport:      "stdio",
		Command:        "fixture-cmd",
		Args:           json.RawMessage(`["--serve"]`),
		Env:            json.RawMessage(`{}`),
		Enabled:        false,
		TimeoutSeconds: 0, // unmodified frontend omits timeout_seconds -> 0
	}); err != nil {
		t.Fatalf("SaveMCP update with 0 timeout: %v", err)
	}
	afterZeroSave := findByID(t, customID)
	if afterZeroSave.Enabled {
		t.Fatal("Enabled should have been updated to false")
	}
	if afterZeroSave.TimeoutSeconds != 300 {
		t.Fatalf("TimeoutSeconds after update with 0 = %d, want preserved 300", afterZeroSave.TimeoutSeconds)
	}

	// 5. Updating with a valid positive timeout overwrites the stored custom timeout.
	afterZeroSave.TimeoutSeconds = 600
	if _, err := d.SaveMCP(afterZeroSave); err != nil {
		t.Fatalf("SaveMCP update with 600: %v", err)
	}
	if got := findByID(t, customID); got.TimeoutSeconds != 600 {
		t.Fatalf("TimeoutSeconds after update to 600 = %d, want 600", got.TimeoutSeconds)
	}

	// 6. Invalid timeout values on update are rejected and leave the row untouched.
	for _, bad := range []int{-1, 5, 1801} {
		attempt := *afterZeroSave
		attempt.TimeoutSeconds = bad
		if _, err := d.SaveMCP(&attempt); err == nil {
			t.Fatalf("SaveMCP update with timeout=%d succeeded, want error", bad)
		}
	}
	if got := findByID(t, customID); got.TimeoutSeconds != 600 {
		t.Fatalf("TimeoutSeconds changed after invalid updates: got %d, want 600", got.TimeoutSeconds)
	}

	// 7. PatchMCP honors zero preservation, valid updates, and validation errors.
	if err := d.PatchMCP(context.Background(), customID, func(m *MCPServer) error {
		m.TimeoutSeconds = 0
		return nil
	}); err != nil {
		t.Fatalf("PatchMCP with 0: %v", err)
	}
	if got := findByID(t, customID); got.TimeoutSeconds != 600 {
		t.Fatalf("TimeoutSeconds after PatchMCP(0) = %d, want preserved 600", got.TimeoutSeconds)
	}
	if err := d.PatchMCP(context.Background(), customID, func(m *MCPServer) error {
		m.TimeoutSeconds = 180
		return nil
	}); err != nil {
		t.Fatalf("PatchMCP with 180: %v", err)
	}
	if got := findByID(t, customID); got.TimeoutSeconds != 180 {
		t.Fatalf("TimeoutSeconds after PatchMCP(180) = %d, want 180", got.TimeoutSeconds)
	}
	if err := d.PatchMCP(context.Background(), customID, func(m *MCPServer) error {
		m.TimeoutSeconds = 9
		return nil
	}); err == nil {
		t.Fatal("PatchMCP with invalid timeout=9 succeeded, want error")
	}
	if got := findByID(t, customID); got.TimeoutSeconds != 180 {
		t.Fatalf("TimeoutSeconds after failed PatchMCP = %d, want 180", got.TimeoutSeconds)
	}

	// 8. Database CHECK constraint enforces (timeout_seconds = 0 OR BETWEEN 10 AND 1800).
	for _, bad := range []int{-1, 9, 1801} {
		if _, err := d.Exec(`UPDATE mcp_servers SET timeout_seconds=$1 WHERE id=$2`, bad, customID); err == nil {
			t.Fatalf("raw SQL UPDATE timeout_seconds=%d bypassed CHECK constraint", bad)
		}
	}
}
