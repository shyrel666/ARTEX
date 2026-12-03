package intercept

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/tool"
)

func TestRestrictiveRulesInspectEffectiveInput(t *testing.T) {
	for _, tc := range []struct{ name, input, field, pattern string }{
		{"Read", `{"file_path":"dr\u0061ft"}`, "", "draft"},
		{"shell_send", `{"session_id":"example","text":"dr","hex":["61","66","74"]}`, "", "draft"},
		{"shell_send", `{"session_id":"example","text":"draft","submit":true}`, "submit", "true"},
		{"Bash", `{"command":"pwd","timeout_ms":17}`, "timeout_ms", "17"},
	} {
		r := db.InterceptRule{Enabled: true, MatchTarget: "tool_input", Pattern: tc.pattern, Action: "deny"}
		if tc.field != "" {
			r.MatchFields = []string{tc.field}
		}
		i, err := NewStatic([]string{tc.name}, []db.InterceptRule{r})
		if err != nil {
			t.Fatal(err)
		}
		d, reviewed, err := i.Review(t.Context(), ToolCall{Name: tc.name, Input: []byte(tc.input)}, nil)
		if err != nil || !reviewed || d.Action != "deny" {
			t.Fatalf("%s %s: %+v %v", tc.name, tc.field, d, err)
		}
	}
}

func TestInputGrantsRequireDeclaredFieldsAndToolScope(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"items": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"tag": map[string]any{"type": "string"}}}},
	}}
	ctx := WithToolSchemas(t.Context(), []tool.CoreTool{
		tool.Build(tool.Spec{Name: "Catalog", Schema: schema}),
		tool.Build(tool.Spec{Name: "Journal", Schema: schema}),
	})
	const marker = "draft"
	restriction := db.InterceptRule{Enabled: true, MatchTarget: "tool_name", Pattern: "", Action: "deny"}
	for _, tc := range []struct{ name, scope, field, input, want string }{
		{"Catalog", "Catalog", "items.tag", `{"items":[{"tag":"draft"},{"tag":"draft"}]}`, "allow"},
		{"Journal", "Catalog", "items.tag", `{"items":[{"tag":"draft"}]}`, "deny"},
		{"Catalog", "", "items.tag", `{"items":[{"tag":"draft"}]}`, "deny"},
		{"Catalog", "Catalog", "items.tag", `{"items":[{"tag":"draft"},{"tag":"final"}]}`, "deny"},
		{"Catalog", "Catalog", "items.tag", `{"items":[{"tag":"draft"},{}]}`, "deny"},
		{"Catalog", "Catalog", "items.tag", `{"items":[]}`, "deny"},
		{"Catalog", "Catalog", "label", `{"label":"draft"}`, "deny"},
		{"Catalog", "Catalog", "", `{"label":"draft"}`, "deny"},
	} {
		g := db.InterceptRule{Enabled: true, MatchTarget: "tool_input", Action: "allow", Pattern: marker, ToolScope: tc.scope}
		if tc.field != "" {
			g.MatchFields = []string{tc.field}
		}
		i, err := NewStatic([]string{tc.name}, []db.InterceptRule{g, restriction})
		if err != nil {
			t.Fatal(err)
		}
		d, ok, err := i.Review(ctx, ToolCall{Name: tc.name, Input: []byte(tc.input)}, nil)
		if err != nil || !ok || d.Action != tc.want {
			t.Fatalf("%+v: %+v %v", tc, d, err)
		}
	}
	i, _ := NewStatic([]string{"Catalog"}, []db.InterceptRule{
		{Enabled: true, MatchTarget: "tool_input", Action: "allow", Pattern: marker},
	})
	d, ok, err := i.Review(ctx, ToolCall{Name: "Catalog", Input: []byte(`{"items":[{"tag":"draft"}]}`)}, nil)
	if err != nil || !ok || d.Action != "ask" || d.TimeoutAction != "deny" {
		t.Fatalf("legacy policy: %+v %v", d, err)
	}
}

func TestForwarderDoesNotGrantThroughUnscopedInput(t *testing.T) {
	w := ToolCall{Name: "ExecuteExtraTool", Input: []byte(`{"tool_name":"Catalog","params":{}}`)}
	for _, tc := range []struct{ scope, want string }{{"", "deny"}, {"ExecuteExtraTool", "allow"}} {
		i, err := NewStatic([]string{w.Name}, []db.InterceptRule{
			{Enabled: true, ToolScope: tc.scope, MatchTarget: "tool_input", MatchFields: []string{"tool_name"}, Action: "allow", Pattern: "Catalog"},
			{Enabled: true, MatchTarget: "tool_name", Action: "deny", Pattern: "Catalog"},
		})
		if err != nil {
			t.Fatal(err)
		}
		d, ok, err := i.Review(t.Context(), ToolCall{Name: "Catalog", Input: []byte("{}")}, &w)
		if err != nil || !ok || d.Action != tc.want {
			t.Fatalf("%q: %+v %v", tc.scope, d, err)
		}
	}
}

func TestUnreviewableArgumentsRequireHumanDecision(t *testing.T) {
	cfg := JudgeConfig{Enabled: true, TimeoutSeconds: 1, AskTimeoutSeconds: 1, FailAction: "allow", AskTimeoutAction: "allow"}
	i := &Interceptor{reviewer: func(context.Context, int64, string, ReviewInput) (Decision, error) {
		t.Fatal("oversized arguments reached reviewer")
		return Decision{}, nil
	}}
	raw, _ := json.Marshal(strings.Repeat("a", 64<<10))
	d, ok, err := i.judgeWithConfig(t.Context(), "Catalog", raw, cfg, nil)
	if err != nil || !ok || d.Action != "ask" || d.TimeoutAction != "deny" {
		t.Fatalf("%+v %v", d, err)
	}
	badTimeouts := []int{-1, 0}
	if strconv.IntSize == 64 {
		badTimeouts = append(badTimeouts, int(^uint(0)>>1))
	}
	for _, seconds := range badTimeouts {
		cfg.TimeoutSeconds = seconds
		if _, _, err := i.judgeWithConfig(t.Context(), "Catalog", raw, cfg, nil); err == nil {
			t.Fatalf("invalid timeout %d accepted", seconds)
		}
	}
}

func TestHiddenConfiguredDefaultsRequireHumanReview(t *testing.T) {
	cfg := JudgeConfig{Enabled: true, TimeoutSeconds: 1, AskTimeoutSeconds: 12, FailAction: "allow", AskTimeoutAction: "allow"}
	i := &Interceptor{reviewer: func(context.Context, int64, string, ReviewInput) (Decision, error) {
		t.Fatal("reviewer was called with incomplete arguments")
		return Decision{}, nil
	}}
	d, ok, err := i.judgeWithConfig(t.Context(), "Catalog", nil, cfg, errConfiguredDefaultsHidden)
	if err != nil || !ok || d.Action != "ask" || !d.ModelFallback || d.TimeoutSeconds != 12 || d.TimeoutAction != "deny" || len(d.ModelInput) != 0 {
		t.Fatalf("got %+v, reviewed=%v, err=%v", d, ok, err)
	}
	if !strings.Contains(d.Message, errConfiguredDefaultsHidden.Error()) {
		t.Fatalf("approval reason did not say why the model skipped review: %q", d.Message)
	}
}

func TestStoredJudgeTimeoutUsesDefaultsForLegacyValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"0", 15},
		{" -4 ", 15},
		{"21", 21},
		{"2147483648", 0},
		{"invalid", 0},
	} {
		if got := storedJudgeTimeout(tc.raw, 15); got != tc.want {
			t.Errorf("stored timeout %q: got %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestStrictJSONLimitsAndUnicodeFolding(t *testing.T) {
	for _, raw := range []string{`{"K":1,"K":2}`, strings.Repeat("[", 300) + strings.Repeat("]", 300), strings.Repeat(" ", maxPolicyInput+1)} {
		if _, _, err := ParseStrictJSON([]byte(raw)); err == nil {
			t.Fatal("invalid input admitted")
		}
	}
}

func TestObservedAmbiguousHooksDoNotBecomeLateHooks(t *testing.T) {
	ctx, tr := WithTrace(t.Context(), "", nil)
	defer tr.Finish()
	input := []byte("{}")
	tr.Start("first", "Catalog", input)
	tr.Start("second", "Catalog", input)
	a := WithCall(ctx, "Catalog", input)
	b := WithCall(ctx, "Catalog", input)
	ReleaseCall(a)
	if b.Err() != nil {
		t.Fatal("releasing first hook cancelled its peer")
	}
	tr.Complete("first", "tool execution interrupted", true)
	tr.Complete("second", "tool execution interrupted", true)
	ReleaseCall(b)
	tr.Start("next", "Catalog", input)
	retry := WithCall(ctx, "Catalog", input)
	defer ReleaseCall(retry)
	if retry.Err() != nil || retry.Value(callKey{}).(callContext).audit.ToolUseID != "next" {
		t.Fatal("already observed hooks blocked a new call")
	}
}
