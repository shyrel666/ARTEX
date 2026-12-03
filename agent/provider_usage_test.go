package agent

import (
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	_ "modernc.org/sqlite"
)

func TestAnthropicStreamUsageInLedgerAndSideAnswer(t *testing.T) {
	tests := []struct {
		name       string
		startUsage string
		deltas     []string
		retry      bool
		want       llm.Usage
	}{
		{
			name:       "usage first reported in final delta",
			startUsage: `{"input_tokens":0,"output_tokens":1,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}`,
			deltas: []string{
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":19,"output_tokens":7,"cache_read_input_tokens":11,"cache_creation_input_tokens":5}}`,
			},
			retry: true,
			// Norma's InputTokens includes cache reads and writes.
			want: llm.Usage{InputTokens: 35, OutputTokens: 7, CacheReadTokens: 11, CacheWriteTokens: 5},
		},
		{
			name:       "repeated and partial usage across deltas",
			startUsage: `{"input_tokens":23,"output_tokens":1,"cache_read_input_tokens":13}`,
			deltas: []string{
				`{"type":"message_delta","usage":{"input_tokens":23,"output_tokens":4,"cache_read_input_tokens":13}}`,
				`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":23,"output_tokens":8,"cache_creation_input_tokens":9}}`,
			},
			want: llm.Usage{InputTokens: 45, OutputTokens: 8, CacheReadTokens: 13, CacheWriteTokens: 9},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frames := []string{
				`event: message_start`,
				`data: {"type":"message_start","message":{"id":"msg_usage_test","usage":` + tt.startUsage + `}}`,
				"",
				`event: content_block_delta`,
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}`,
				"",
			}
			for _, delta := range tt.deltas {
				frames = append(frames, "event: message_delta", "data: "+delta, "")
			}
			frames = append(frames, "event: message_stop", `data: {"type":"message_stop"}`, "", "")
			wire := strings.Join(frames, "\r\n")

			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 1 && tt.retry {
					http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				if _, err := io.WriteString(w, wire); err != nil {
					t.Errorf("write SSE response: %v", err)
				}
			}))
			t.Cleanup(srv.Close)

			// Exercise the real ledger insert with in-memory storage and no external database.
			database, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = database.Close() })
			database.SetMaxOpenConns(1)
			if _, err := database.Exec(`
CREATE TABLE llm_usage (
    task_id TEXT, exploration_id INTEGER, worker TEXT, model TEXT, profile_name TEXT,
    latency_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER,
    cache_write INTEGER, status TEXT
)`); err != nil {
				t.Fatal(err)
			}

			cfg := Config{
				Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "test-key", Model: "claude-usage-test",
				Retry: RetryConfig{ConnectAttempts: 1, ConnectInterval: time.Millisecond},
			}
			provider, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			recorder := llmrec.Wrap(provider, &db.DB{DB: database}, cfg.Model, "usage-test", "", "", func() bool { return false })
			service := sidequestion.SideQuestionService{Provider: recorder}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var liveUsage []llm.Usage
			answer, err := service.Answer(ctx, llm.CompletionRequest{
				Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("Say hello")}}},
			}, true, func(update sidequestion.Answer) {
				liveUsage = append(liveUsage, update.Usage)
			})
			if err != nil {
				t.Fatal(err)
			}
			if answer.Text != "hello" || answer.Usage != tt.want {
				t.Errorf("answer = %q, usage %+v; want hello, usage %+v", answer.Text, answer.Usage, tt.want)
			}
			// The final usage delta is followed by message_stop.
			if n := len(liveUsage); n < 2 || liveUsage[n-2] != tt.want {
				t.Errorf("live usage before message_stop = %+v; want %+v in final delta", liveUsage, tt.want)
			}
			if tt.retry && requests.Load() != 2 {
				t.Errorf("HTTP requests = %d; want two attempts", requests.Load())
			}

			var count int
			var got llm.Usage
			var status string
			err = database.QueryRow(`
SELECT count(*), COALESCE(sum(input_tokens), 0), COALESCE(sum(output_tokens), 0),
       COALESCE(sum(cache_read), 0), COALESCE(sum(cache_write), 0), COALESCE(max(status), '')
FROM llm_usage WHERE profile_name = $1`, "usage-test").Scan(
				&count, &got.InputTokens, &got.OutputTokens, &got.CacheReadTokens, &got.CacheWriteTokens, &status)
			if err != nil {
				t.Fatal(err)
			}
			if count != 1 || got != tt.want || status != "ok" {
				t.Errorf("ledger = %d rows, usage %+v, status %q; want one row, usage %+v, status ok", count, got, status, tt.want)
			}
		})
	}
}
