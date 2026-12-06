package traffic

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClosedTrafficRejectsLateCallbacks(t *testing.T) {
	tr, _ := openTraffic(t)
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tr.Start(); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Start after Close returned %v", err)
	}
	before := tr.seq.Load()
	tr.record(newFlow("localhost", "GET", "/", nil, nil))
	if tr.seq.Load() != before {
		t.Fatal("late callback recorded a flow after Close")
	}
	if _, err := tr.DeleteHost("localhost"); err == nil {
		t.Fatal("DeleteHost after Close should return error")
	}
	if _, _, err := tr.DeleteAll(); err == nil {
		t.Fatal("DeleteAll after Close should return error")
	}
	if _, err := tr.StageDeleteHostsExact([]string{"localhost"}); err == nil {
		t.Fatal("StageDeleteHostsExact after Close should return error")
	}
}

func TestCloseSynchronizesWMUBeforeReapingWait(t *testing.T) {
	tr, dir := openTraffic(t)
	const host = "inflight.example"
	tr.record(newFlow(host, "GET", "/1", nil, []byte("hello")))
	legacyDir := filepath.Join(dir, host)
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "request.http"), []byte("GET /"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Stage holds wmu; call Close concurrently and verify Close blocks until
	// Commit finishes (so reapStage/reclaim run strictly before reaping.Wait).
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- tr.Close()
	}()

	// Wait until Close has signaled stopping().
	deadline := time.Now().Add(2 * time.Second)
	for !tr.stopping() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !tr.stopping() {
		t.Fatal("Close did not signal stopping promptly")
	}

	// Close must still be waiting on wmu while stage is in-flight.
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned while HostDeleteStage still held wmu: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	// New delete attempts must be rejected once stopping() is signaled.
	lateDelete := make(chan error, 1)
	go func() {
		_, err := tr.DeleteHost("other.example")
		lateDelete <- err
	}()

	if err := stage.Commit(); err != nil {
		t.Fatalf("in-flight stage.Commit failed: %v", err)
	}

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not finish after stage.Commit")
	}

	select {
	case err := <-lateDelete:
		if err == nil {
			t.Fatal("late DeleteHost succeeded after Close signaled stopping")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("late DeleteHost hung")
	}
}
