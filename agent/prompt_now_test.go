package agent

import (
	"strings"
	"testing"
	"time"
)

// TestChatNowVarRenders verifies the universal {{.Now}} runtime variable: a custom
// (chat) agent prompt referencing it renders the live server time each turn, rather
// than failing template execution and falling back to DefaultAssistantPrompt.
func TestChatNowVarRenders(t *testing.T) {
	prev := PromptOverride
	defer func() { PromptOverride = prev }()

	PromptOverride = func(key string) (string, bool) {
		if key == "tec_benchmark" {
			return "当前时间：{{.Now}}", true
		}
		return "", false
	}

	out := chatSystem("tec_benchmark", "/app/data", "/tmp/x")
	if !strings.Contains(out, "当前时间：") {
		t.Fatalf("custom prompt body missing, likely fell back to default: %q", out)
	}
	year := time.Now().Format("2006")
	if !strings.Contains(out, year) {
		t.Fatalf("{{.Now}} did not render the live time (want year %s): %q", year, out)
	}
}

// TestChatDataDirVarRenders verifies the universal {{.DataDir}} runtime variable:
// a custom prompt referencing it renders the server data root (s.m.dir), rather
// than failing template execution and falling back to DefaultAssistantPrompt.
func TestChatDataDirVarRenders(t *testing.T) {
	prev := PromptOverride
	defer func() { PromptOverride = prev }()

	PromptOverride = func(key string) (string, bool) {
		return "数据根目录：{{.DataDir}}", true
	}

	out := chatSystem("tec_benchmark", "/app/data", "/tmp/x")
	if !strings.Contains(out, "数据根目录：/app/data") {
		t.Fatalf("{{.DataDir}} did not render the data root: %q", out)
	}
}

// TestChatUnknownVarFallsBack verifies an out-of-catalog {{.X}} still degrades
// safely to the default assistant prompt (never a half-rendered prompt).
func TestChatUnknownVarFallsBack(t *testing.T) {
	prev := PromptOverride
	defer func() { PromptOverride = prev }()

	PromptOverride = func(key string) (string, bool) {
		return "引用了不存在的变量：{{.Bogus}}", true
	}

	out := chatSystem("whatever", "/app/data", "/tmp/x")
	if strings.Contains(out, "引用了不存在的变量") {
		t.Fatalf("broken template should have fallen back, got custom body: %q", out)
	}
	if !strings.Contains(out, DefaultAssistantPrompt) {
		t.Fatalf("expected fallback to DefaultAssistantPrompt, got: %q", out)
	}
}

func TestNowStrIsDayGranularAndWorkerStaticSystemIdenticalAcrossIntents(t *testing.T) {
	now := nowStr()
	if strings.Contains(now, ":") {
		t.Fatalf("nowStr()=%q still contains time-of-day colons; want day-level YYYY-MM-DD MST", now)
	}
	if !strings.HasPrefix(now, time.Now().Format("2006-01-02 ")) {
		t.Fatalf("nowStr()=%q missing YYYY-MM-DD prefix", now)
	}

	sys1 := workerSystemCtxWithOptions(t.Context(), "http://127.0.0.1:8080", true, true, "/data/artex", "/data/artex/tasks/7/i101")
	sys2 := workerSystemCtxWithOptions(t.Context(), "http://127.0.0.1:8080", true, true, "/data/artex", "/data/artex/tasks/7/i999")
	if sys1 != sys2 {
		t.Fatalf("worker static system prompt differs across intents:\nsys1=%s\nsys2=%s", sys1, sys2)
	}
	if strings.Contains(sys1, "i101") || strings.Contains(sys2, "i999") {
		t.Fatalf("worker static system prompt still leaks per-intent runDir: %q", sys1)
	}
}
