package traffic

import (
	"errors"
	"net/http"
	"testing"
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
}
