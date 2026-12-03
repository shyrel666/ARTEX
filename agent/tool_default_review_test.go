package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/tool"
)

func TestConfiguredDefaultsAreReviewedBeforeDispatch(t *testing.T) {
	base := tool.Build(tool.Spec{Name: "Catalog", Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			return tool.Text(string(in)), nil
		}})
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"mode": map[string]any{"type": "string", "default": "record"},
	}}
	// Real assembly applies more than one decorator to some tools.
	host := guardPanic(DecorateTool(DecorateTool(base, "", schema), "", map[string]any{"type": "object"}))
	ctx := intercept.WithToolSchemas(t.Context(), []tool.CoreTool{host})
	for _, name := range []string{base.Name(), tool.ExecuteExtraToolName} {
		input := []byte(`{}`)
		if name == tool.ExecuteExtraToolName {
			input = []byte(`{"tool_name":"Catalog","params":{}}`)
		}
		restrict := db.InterceptRule{Name: "mode denied", Enabled: true, ToolScope: base.Name(),
			MatchTarget: "tool_input", MatchType: "string", MatchFields: []string{"mode"}, Pattern: "record", Action: "deny", Message: "configured mode is restricted"}
		filter, err := intercept.NewStatic([]string{name}, []db.InterceptRule{restrict})
		if err != nil {
			t.Fatal(err)
		}
		blocked, reason, _ := guard.NewWithInterceptor(filter).Hooks().PreToolUse(ctx, name, input)
		if !blocked || !strings.Contains(reason, restrict.Message) {
			t.Fatalf("%s missed effective field: %t %q", name, blocked, reason)
		}
		restrict.Pattern = "other mode"
		filter, err = intercept.NewStatic([]string{name}, []db.InterceptRule{restrict})
		if err != nil {
			t.Fatal(err)
		}
		blocked, reason, out := guard.NewWithInterceptor(filter).Hooks().PreToolUse(ctx, name, input)
		if blocked {
			t.Fatalf("safe %s blocked: %s", name, reason)
		}
		if name == tool.ExecuteExtraToolName {
			var wrapper struct{ Params json.RawMessage }
			if err := json.Unmarshal(out, &wrapper); err != nil {
				t.Fatal(err)
			}
			out = wrapper.Params
		}
		if string(out) != `{"mode":"record"}` {
			t.Fatalf("reviewed %s params = %s", name, out)
		}
		called, err := host.Call(ctx, out, nil)
		if err != nil || called.Flatten() != string(out) {
			t.Fatalf("dispatch changed approved input: %s, %v", called.Flatten(), err)
		}
	}
}
