package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJudgeConfigTimeouts(t *testing.T) {
	useIsolatedServerSchema(t)
	s := &Server{m: openRouteTestManager(t)}
	put := func(t *testing.T, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/intercept/judge", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.interceptSetJudgeConfig(w, req)
		if w.Code != want {
			t.Fatalf("PUT %s: got %d, want %d (%s)", body, w.Code, want, w.Body.String())
		}
	}
	const base = `{"enabled":false,"fail_action":"ask","ask_timeout_action":"deny"`
	for _, tc := range []struct {
		name, fields string
		timeout, ask int
	}{
		{"both explicit", `,"timeout_seconds":30,"ask_timeout_seconds":450`, 30, 450},
		{"both omitted", "", 15, 300},
		{"judge timeout omitted", `,"ask_timeout_seconds":90`, 15, 90},
		{"approval timeout omitted", `,"timeout_seconds":22`, 22, 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			put(t, base+tc.fields+"}", http.StatusOK)
			got, err := s.m.interceptor.ReadJudgeConfig()
			if err != nil || got.Enabled || got.FailAction != "ask" || got.AskTimeoutAction != "deny" ||
				got.TimeoutSeconds != tc.timeout || got.AskTimeoutSeconds != tc.ask {
				t.Fatalf("read saved settings: timeouts %d/%d, enabled %t, actions %s/%s, err %v",
					got.TimeoutSeconds, got.AskTimeoutSeconds, got.Enabled, got.FailAction, got.AskTimeoutAction, err)
			}
		})
	}
	before, err := s.m.interceptor.ReadJudgeConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"timeout_seconds", "ask_timeout_seconds"} {
		for _, value := range []string{"0", "-1", "2147483648", "null"} {
			put(t, base+`,"`+field+`":`+value+"}", http.StatusBadRequest)
		}
	}
	after, err := s.m.interceptor.ReadJudgeConfig()
	if err != nil || before != after {
		t.Fatalf("rejected update changed saved settings or failed to read them: %v", err)
	}
}
