// Package llmusage observes provider accounting for ARTEX's ledger and displays.
package llmusage

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/Autumn-27/norma/llm"
)

type streamKey struct{}

// Stream tracks usage reported on the wire for one logical streaming call.
type Stream struct {
	body *usageBody
}

// WithStream shares an observation when one consumer wraps another.
func WithStream(ctx context.Context) (context.Context, *Stream) {
	if stream, ok := ctx.Value(streamKey{}).(*Stream); ok {
		return ctx, stream
	}
	stream := &Stream{}
	return context.WithValue(ctx, streamKey{}, stream), stream
}

// ObserveResponse tees usage metadata from successful Anthropic streams.
// Reading the body still returns the provider's original bytes and errors.
func ObserveResponse(req *http.Request, resp *http.Response) {
	stream, ok := req.Context().Value(streamKey{}).(*Stream)
	if !ok || resp.Body == nil || resp.StatusCode != http.StatusOK ||
		req.Header.Get("Anthropic-Version") == "" || req.Header.Get("Accept") != "text/event-stream" {
		return
	}
	body := &usageBody{ReadCloser: resp.Body}
	stream.body = body
	resp.Body = body
}

// Add folds a normalized event into the totals for this call. Anthropic
// stream counters are cumulative, including output in message_delta.
func (s *Stream) Add(total *llm.Usage, usage llm.Usage) {
	if s.body == nil {
		total.Add(usage)
		return
	}
	uncached := usage.InputTokens - usage.CacheReadTokens - usage.CacheWriteTokens
	mergeInput(total, uncached, usage.CacheReadTokens, usage.CacheWriteTokens)
	total.OutputTokens = max(total.OutputTokens, usage.OutputTokens)
}

// Total supplements Norma's normalized counters with the raw fields it omits.
// Each input component is merged before recomputing the total, since gateways
// can report cached and uncached usage in different frames.
func (s *Stream) Total(normalized llm.Usage) llm.Usage {
	if s.body == nil {
		return normalized
	}
	wire := s.body.usage
	mergeInput(&normalized, wire.InputTokens, wire.CacheReadTokens, wire.CacheWriteTokens)
	return normalized
}

func mergeInput(total *llm.Usage, uncached, cacheRead, cacheWrite int) {
	previousUncached := total.InputTokens - total.CacheReadTokens - total.CacheWriteTokens
	total.CacheReadTokens = max(total.CacheReadTokens, cacheRead)
	total.CacheWriteTokens = max(total.CacheWriteTokens, cacheWrite)
	total.InputTokens = max(previousUncached, uncached) + total.CacheReadTokens + total.CacheWriteTokens
}

// Only one bounded SSE frame is held in memory. Oversized frames are skipped
// and normalized SDK usage remains available as a fallback.
const maxFrameBytes = 64 * 1024

type usageBody struct {
	io.ReadCloser
	line       []byte
	data       []byte
	lineTooBig bool
	skipFrame  bool
	usage      anthropicUsage
}

type anthropicUsage struct {
	InputTokens      int `json:"input_tokens"`
	CacheReadTokens  int `json:"cache_read_input_tokens"`
	CacheWriteTokens int `json:"cache_creation_input_tokens"`
}

func (b *usageBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	for chunk := p[:n]; len(chunk) > 0; {
		part, rest, complete := bytes.Cut(chunk, []byte("\n"))
		if len(b.line)+len(part) > maxFrameBytes {
			b.lineTooBig = true
		}
		if !b.lineTooBig {
			b.line = append(b.line, part...)
		}
		if !complete {
			break
		}
		b.endLine()
		chunk = rest
	}
	if err == io.EOF {
		// Match the SDK: dispatch preceding complete lines at EOF even when
		// the final blank line is missing.
		b.endFrame()
	}
	return n, err
}

func (b *usageBody) endLine() {
	line := bytes.TrimSuffix(b.line, []byte("\r"))
	switch {
	case b.lineTooBig:
		b.skipFrame = true
	case len(line) == 0:
		b.endFrame()
	case !b.skipFrame && bytes.HasPrefix(line, []byte("data:")):
		data := bytes.TrimPrefix(line[len("data:"):], []byte(" "))
		if len(b.data)+len(data)+1 > maxFrameBytes {
			b.skipFrame = true
		} else {
			b.data = append(b.data, data...)
			b.data = append(b.data, '\n')
		}
	}
	b.line = b.line[:0]
	b.lineTooBig = false
}

func (b *usageBody) endFrame() {
	if !b.skipFrame && len(b.data) > 0 {
		b.recordFrame()
	}
	b.data = b.data[:0]
	b.skipFrame = false
}

func (b *usageBody) recordFrame() {
	var frame struct {
		Type    string         `json:"type"`
		Usage   anthropicUsage `json:"usage"`
		Message struct {
			Usage anthropicUsage `json:"usage"`
		} `json:"message"`
	}
	if json.Unmarshal(b.data, &frame) != nil {
		return
	}
	usage := frame.Usage
	switch frame.Type {
	case "message_start":
		usage = frame.Message.Usage
	case "message_delta":
	default:
		return
	}
	b.usage.InputTokens = max(b.usage.InputTokens, usage.InputTokens)
	b.usage.CacheReadTokens = max(b.usage.CacheReadTokens, usage.CacheReadTokens)
	b.usage.CacheWriteTokens = max(b.usage.CacheWriteTokens, usage.CacheWriteTokens)
}
