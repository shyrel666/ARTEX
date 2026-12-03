package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

func TestConversationReservationCanBeCanceledBeforeStart(t *testing.T) {
	s := &Server{
		ctx:        context.Background(),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	const id = int64(42)
	key := s.convBusyKey(id)
	ctx, cancel, ok := s.reserveConversationRun(id, key)
	if !ok {
		t.Fatal("initial reservation failed")
	}
	if _, _, ok := s.reserveConversationRun(id, key); ok {
		t.Fatal("concurrent conversation reservation succeeded")
	}
	s.cancelConversation(id)
	if ctx.Err() == nil {
		t.Fatal("stop did not cancel the reserved turn before it started")
	}
	s.releaseConversationRun(cancel, key)
	if _, cancel, ok := s.reserveConversationRun(id, key); !ok {
		t.Fatal("cancellation left conversation marked busy")
	} else {
		s.releaseConversationRun(cancel, key)
	}
}

func TestPendingRetestRejectsConversationMessage(t *testing.T) {
	s, fid := newRetestServer(t)
	_, c, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	rec := retestRequest(s.pgSendConversationMessage, http.MethodPost, c.ID, `{"message":"ordinary message"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("pending conversation send = %d, want 409", rec.Code)
	}
	items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("pending conversation activities = %d, err = %v", len(items), err)
	}
}

func TestConversationStopCancelsBlockedInsert(t *testing.T) {
	s, _ := newRetestServer(t)
	s.chatAgent = &agent.ChatAgent{}
	c, err := s.m.pg.CreateConversation("test-blocked-conversation-insert", "draft", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(c.ID) })
	tx, err := s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid int
	if err := tx.QueryRow(`SELECT pg_backend_pid() FROM conversations WHERE id=$1 FOR UPDATE`, c.ID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	callDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		callDone <- retestRequest(s.pgSendConversationMessage, http.MethodPost, c.ID, `{"message":"cancel before persistence"}`)
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var blocked bool
		if err := s.m.pg.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("message insert did not reach the held row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.cancelConversation(c.ID)
	select {
	case rec := <-callDone:
		if rec.Code != http.StatusConflict {
			t.Fatalf("stopped send status = %d, want 409", rec.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled send kept waiting for the row lock")
	}
	items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 10)
	if err != nil || len(items) != 0 {
		t.Fatalf("persisted activities = %d, err = %v", len(items), err)
	}
}

func TestConversationListRunningState(t *testing.T) {
	s, _ := newRetestServer(t)
	var ids []int64
	for _, key := range []string{"auto", "reporter", "retester"} {
		c, err := s.m.pg.CreateConversation(key, "runtime status test", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	t.Cleanup(func() {
		s.chatMu.Lock()
		clear(s.chatBusy)
		s.chatMu.Unlock()
		for _, id := range ids {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, id)
		}
	})
	check := func(want map[int64]bool) {
		t.Helper()
		w := retestRequest(s.pgListConversations, http.MethodGet, 0, "")
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body)
		}
		var body struct {
			Conversations []conversationListItem `json:"conversations"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, item := range body.Conversations {
			if expected, ok := want[item.ID]; ok {
				found++
				if item.Running != expected || item.Title != "runtime status test" {
					t.Fatalf("conversation %d: running=%v want=%v title=%q", item.ID, item.Running, expected, item.Title)
				}
			}
		}
		if found != len(want) {
			t.Fatalf("found %d of %d conversations", found, len(want))
		}
	}
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(ids[1])] = true
	s.chatBusy[s.convBusyKey(ids[2])] = true
	s.chatBusy["unrelated-task"] = true
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: true, ids[2]: true})
	s.chatMu.Lock()
	clear(s.chatBusy)
	s.chatMu.Unlock()
	check(map[int64]bool{ids[0]: false, ids[1]: false, ids[2]: false})
}

func TestConversationSendReturns202WhenStoppedAfterMessagePersists(t *testing.T) {
	for _, stop := range []string{"manual", "shutdown"} {
		t.Run(stop, func(t *testing.T) { checkStopAfterMessagePersists(t, stop) })
	}
}

func checkStopAfterMessagePersists(t *testing.T, stop string) {
	t.Helper()
	useIsolatedServerSchema(t)
	s, _ := newRetestServer(t)
	s.chatAgent = &agent.ChatAgent{}
	// Use a dedicated unbound agent key so a valid LLM profile bound to the
	// shared "auto" agent in the test DB never bypasses the chatAgent stub.
	c, err := s.m.pg.CreateConversation("test-send-stop-race", "新对话", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })

	// Hold FOR NO KEY UPDATE on the conversation row: AppendConvActivity only
	// needs FOR KEY SHARE and commits immediately, while RenameConversation
	// blocks right after the message is durably stored.
	lockTx, err := s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	var lockedID int64
	if err := lockTx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR NO KEY UPDATE`, c.ID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/conversations/"+strconv.FormatInt(c.ID, 10)+"/messages",
		strings.NewReader(`{"message":"hello after stop race"}`))
	req.SetPathValue("id", strconv.FormatInt(c.ID, 10))
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.pgSendConversationMessage(rec, req)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for {
		items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("user message did not commit before timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Keep the row lock until the request and the cancelled turn have exited.
	closed := make(chan struct{})
	if stop == "shutdown" {
		go func() { s.Close(); close(closed) }()
	} else {
		s.cancelConversation(c.ID)
		close(closed)
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("send handler kept waiting on the row lock")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("server shutdown kept waiting on the row lock")
	}
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s, want 202 after user message persisted", rec.Code, rec.Body.String())
	}

	// The cancelled turn must unwind and clear chatBusy without executing the LLM.
	busyKey := s.convBusyKey(c.ID)
	deadline = time.Now().Add(3 * time.Second)
	for {
		s.chatMu.Lock()
		busy := s.chatBusy[busyKey]
		s.chatMu.Unlock()
		if !busy {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("conversation remained marked busy after cancelled turn")
		}
		time.Sleep(10 * time.Millisecond)
	}
	items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != "user" || items[0].Summary != "hello after stop race" {
		t.Fatalf("unexpected persisted messages: %+v", items)
	}
	detail, err := s.m.pg.ConvActivityDetail(c.ID, items[0].ID)
	if err != nil || detail != "hello after stop race" {
		t.Fatalf("unexpected persisted detail: %q err=%v", detail, err)
	}
}
