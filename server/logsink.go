package server

import (
	"context"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// LogLine is one captured backend log entry exposed by the /api/logs endpoints.
type LogLine struct {
	Seq   int64  `json:"seq"`
	DBID  int64  `json:"db_id,omitempty"` // server_logs.id; 0 for pre-persistence entries
	TS    string `json:"ts"`
	Level string `json:"level"` // info | warn | error
	Tag   string `json:"tag"`   // the leading [tag] (pg / planner / activity / …), if any
	Text  string `json:"text"`
}

// dbWriteReq carries a log line to the async DB writer.
type dbWriteReq struct {
	seq int64
	ll  LogLine
}

type logDBWriter struct {
	requests chan dbWriteReq
	cancel   context.CancelFunc
	done     chan struct{}
}

func (w *logDBWriter) stop() {
	w.cancel()
	<-w.done
}

// logSinkT tees the standard logger into an in-memory ring buffer and fans new
// lines out to SSE subscribers, so the UI can show a live backend log stream.
// It still passes everything through to stderr (the terminal keeps working).
type logSinkT struct {
	mu   sync.Mutex
	ring []LogLine
	cap  int
	seq  int64
	subs map[chan LogLine]struct{}
	out  io.Writer // passthrough (stderr)

	historyOnce sync.Once // restore history once per in-memory ring
	writer      *logDBWriter
}

var logSink = &logSinkT{cap: 3000, subs: map[chan LogLine]struct{}{}, out: os.Stderr}

// StartLogCapture redirects the standard log package through the in-memory sink
// (still writing to stderr). Call once at startup, as early as possible.
func StartLogCapture() { log.SetOutput(logSink) }

// SetDB binds persistence to this server's lifetime. Rebinding retires the
// previous writer. The returned function waits only for the writer it owns.
func (s *logSinkT) SetDB(ctx context.Context, pg *db.DB) func() {
	if pg == nil || ctx.Err() != nil {
		return func() {}
	}
	return s.bindWriter(ctx, pg)
}

type logDatabase interface {
	RecentLogsContext(context.Context, int) ([]*db.DBLog, error)
	InsertLogContext(context.Context, string, string, string) (int64, error)
}

func (s *logSinkT) bindWriter(parent context.Context, pg logDatabase) func() {
	ctx, cancel := context.WithCancel(parent)
	w := &logDBWriter{requests: make(chan dbWriteReq, 2000), cancel: cancel, done: make(chan struct{})}
	s.mu.Lock()
	prev := s.writer
	s.writer = w
	s.mu.Unlock()
	if prev != nil {
		prev.stop()
	}
	s.historyOnce.Do(func() {
		// Restore last 100 rows from DB → prepend to ring as history context.
		if logs, err := pg.RecentLogsContext(ctx, 100); err == nil && len(logs) > 0 {
			s.mu.Lock()
			restored := make([]LogLine, 0, len(logs))
			for _, l := range logs {
				s.seq++
				restored = append(restored, LogLine{
					Seq:   s.seq,
					DBID:  l.ID,
					TS:    l.CreatedAt.Format(time.RFC3339),
					Level: l.Level,
					Tag:   l.Tag,
					Text:  l.Text,
				})
			}
			// Prepend history before any in-memory startup logs already in ring.
			s.ring = append(restored, s.ring...)
			if len(s.ring) > s.cap {
				s.ring = s.ring[len(s.ring)-s.cap:]
			}
			s.mu.Unlock()
		}
	})
	go func() {
		defer func() {
			cancel()
			s.mu.Lock()
			if s.writer == w {
				s.writer = nil
			}
			s.mu.Unlock()
			close(w.done)
		}()
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case req := <-w.requests:
				id, err := pg.InsertLogContext(ctx, req.ll.Level, req.ll.Tag, req.ll.Text)
				if err != nil {
					if ctx.Err() == nil {
						_, _ = os.Stderr.Write([]byte("[logsink] db write: " + err.Error() + "\n"))
					}
					continue
				}
				s.mu.Lock()
				for i := range s.ring {
					if s.ring[i].Seq == req.seq {
						s.ring[i].DBID = id
						break
					}
				}
				s.mu.Unlock()
			}
		}
	}()
	return w.stop
}

// Write implements io.Writer for the log package: one call per log.Printf line.
func (s *logSinkT) Write(p []byte) (int, error) {
	_, _ = s.out.Write(p) // keep the terminal output
	line := strings.TrimRight(string(p), "\n")
	if strings.TrimSpace(line) != "" {
		s.add(parseLog(line))
	}
	return len(p), nil
}

func (s *logSinkT) add(l LogLine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	l.Seq = s.seq
	s.ring = append(s.ring, l)
	if len(s.ring) > s.cap {
		s.ring = s.ring[len(s.ring)-s.cap:]
	}
	// Async DB write (non-blocking; drops if channel is full under extreme load).
	if s.writer != nil {
		select {
		case s.writer.requests <- dbWriteReq{seq: l.Seq, ll: l}:
		default:
		}
	}

	// Keep the lock through fan-out so unsubscribe cannot close a channel mid-send.
	for sub := range s.subs {
		select {
		case sub <- l:
		default:
		}
	}
}

// recent returns ring lines with Seq > since (capped to limit), and the latest seq.
func (s *logSinkT) recent(since int64, limit int) (lines []LogLine, cursor int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor = s.seq
	if limit <= 0 || limit > s.cap {
		limit = s.cap
	}
	for _, l := range s.ring {
		if l.Seq > since {
			lines = append(lines, l)
		}
	}
	if len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, cursor
}

func (s *logSinkT) subscribe() (<-chan LogLine, func()) {
	ch := make(chan LogLine, 256)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.subs, ch)
			close(ch)
		})
	}
}

// parseLog pulls a level + [tag] out of a standard-logger line; the timestamp is
// the capture time (RFC3339).
func parseLog(line string) LogLine {
	msg := line
	// strip the "2006/01/02 15:04:05" LstdFlags prefix if present
	if len(msg) >= 20 && msg[4] == '/' && msg[7] == '/' && msg[10] == ' ' {
		msg = strings.TrimSpace(msg[19:])
	}
	tag := ""
	if strings.HasPrefix(msg, "[") {
		if i := strings.IndexByte(msg, ']'); i > 1 {
			tag = msg[1:i]
		}
	}
	return LogLine{TS: time.Now().Format(time.RFC3339), Level: levelOf(msg), Tag: tag, Text: msg}
}

func levelOf(msg string) string {
	low := strings.ToLower(msg)
	for _, k := range []string{"fatal", "panic", "error", "err:", "失败", "丢弃", "拒绝", "✕", "不可达"} {
		if strings.Contains(low, k) {
			return "error"
		}
	}
	for _, k := range []string{"warn", "disabled", "禁用", "skip", "stopped", "⚠", "重试"} {
		if strings.Contains(low, k) {
			return "warn"
		}
	}
	return "info"
}
