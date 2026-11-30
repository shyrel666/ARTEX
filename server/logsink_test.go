package server

import (
	"sync"
	"testing"
)

func TestLogSinkConcurrentWritesAndUnsubscribe(t *testing.T) {
	sink := &logSinkT{cap: 16, subs: make(map[chan LogLine]struct{})}
	const count = 200
	start := make(chan struct{})
	var workers sync.WaitGroup
	workers.Go(func() {
		<-start
		for i := 0; i < count; i++ {
			sink.add(LogLine{Text: "background log"})
		}
	})
	workers.Go(func() {
		<-start
		for i := 0; i < count; i++ {
			_, unsubscribe := sink.subscribe()
			unsubscribe()
		}
	})
	close(start)
	workers.Wait()

	lines, cursor := sink.recent(0, 0)
	if len(lines) != sink.cap || cursor != count {
		t.Fatalf("ring contains %d logs with cursor %d, want %d and %d", len(lines), cursor, sink.cap, count)
	}
	if len(sink.subs) != 0 {
		t.Fatalf("%d subscriptions remain after unsubscribe", len(sink.subs))
	}
}
