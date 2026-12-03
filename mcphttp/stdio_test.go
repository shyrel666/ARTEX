package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const stdioTestEnv = "ARTEX_MCP_STDIO_TEST_MODE"

func newStdioFixture(ctx context.Context, t *testing.T, mode string) (*Client, error) {
	t.Helper()
	command, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return NewStdio(ctx, "fixture", command, map[string]string{stdioTestEnv: mode},
		"-test.run=^TestStdioFixtureProcess$")
}

func TestStdioFixtureProcess(t *testing.T) {
	mode := os.Getenv(stdioTestEnv)
	if mode == "" {
		return
	}
	waitWithoutReading := func() {
		for {
			time.Sleep(time.Hour)
		}
	}
	if mode == "no-handshake" {
		waitWithoutReading()
	}

	scanner := bufio.NewScanner(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var request rpcRequest
		if json.Unmarshal(scanner.Bytes(), &request) != nil {
			os.Exit(2)
		}
		var result json.RawMessage
		switch request.Method {
		case "initialize":
			result = json.RawMessage(`{}`)
		case "notifications/initialized":
			continue
		case "tools/list":
			result = json.RawMessage(`{"tools":[{"name":"echo","inputSchema":{"type":"object"}}]}`)
		case "tools/call":
			result = json.RawMessage(`{"content":[{"type":"text","text":"fixture reply"}]}`)
		default:
			os.Exit(2)
		}
		if encoder.Encode(rpcResponse{JSONRPC: "2.0", ID: request.ID, Result: result}) != nil {
			os.Exit(2)
		}
		if mode == "no-tool-read" && request.Method == "tools/list" {
			waitWithoutReading()
		}
	}
	os.Exit(0)
}

func TestStdioRoundTripAndOwnerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, err := newStdioFixture(ctx, t, "respond")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	tools, err := c.Tools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name() != ToolName("fixture", "echo") {
		t.Fatalf("unexpected tool list: %v, %v", tools, err)
	}
	res, err := tools[0].Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || len(res.Content) == 0 || res.Content[0].Text != "fixture reply" {
		t.Fatalf("unexpected tool result: %+v, %v", res, err)
	}
	cancel()
	select {
	case <-c.stdio.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("canceling the owning context did not close and reap the MCP process")
	}
}

func TestStdioToolCancellationUnblocksPipeWrite(t *testing.T) {
	c, err := newStdioFixture(t.Context(), t, "no-tool-read")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	tools, err := c.Tools(t.Context())
	if err != nil || len(tools) != 1 {
		t.Fatalf("unexpected tool list: %v, %v", tools, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := json.RawMessage(`{"text":"` + strings.Repeat("x", 2<<20) + `"}`)
	type outcome struct {
		result actool.Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := tools[0].Call(ctx, input, nil)
		done <- outcome{result: res, err: err}
	}()

	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for len(c.stdio.writeSlot) == 0 {
		select {
		case res := <-done:
			t.Fatalf("the tool returned before writing to the pipe: %+v", res)
		case <-deadline.C:
			t.Fatal("the tool did not start writing to the pipe")
		case <-tick.C:
		}
	}
	cancel()
	select {
	case got := <-done:
		res := got.result
		if got.err != nil || !res.IsError || len(res.Content) == 0 || !strings.Contains(res.Content[0].Text, context.Canceled.Error()) {
			t.Fatalf("unexpected interrupted result: %+v, %v", res, got.err)
		}
	case <-deadline.C:
		t.Fatal("the tool write stayed blocked after cancellation")
	}
	select {
	case <-c.stdio.closed:
	case <-deadline.C:
		t.Fatal("the MCP process survived its blocked write")
	}
}

func TestStdioHandshakeObservesCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if c, err := newStdioFixture(ctx, t, "no-handshake"); !errors.Is(err, context.DeadlineExceeded) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("handshake returned %v, want deadline exceeded", err)
	}
}
