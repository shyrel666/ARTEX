package llmusage

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Autumn-27/norma/llm"
)

func TestUsageObserverSkipsOversizedFramesAndPreservesResponse(t *testing.T) {
	wire := "data: " + strings.Repeat("x", maxFrameBytes) + "\r\n\r\n" +
		"event: message_delta\r\n" +
		"data: {\"type\":\"message_delta\",\r\n" +
		"data: \"usage\":{\"input_tokens\":17,\"cache_creation_input_tokens\":3}}\r\n"

	body := &usageBody{ReadCloser: io.NopCloser(iotest.OneByteReader(strings.NewReader(wire)))}
	gotWire, err := io.ReadAll(body)
	if err != nil || string(gotWire) != wire {
		t.Fatalf("observed response changed: %d bytes, error %v", len(gotWire), err)
	}
	meter := Stream{body: body}
	got := meter.Total(llm.Usage{InputTokens: 5, CacheReadTokens: 5, OutputTokens: 9})
	want := llm.Usage{InputTokens: 25, CacheReadTokens: 5, CacheWriteTokens: 3, OutputTokens: 9}
	if got != want {
		t.Fatalf("usage = %+v, want %+v", got, want)
	}
}
