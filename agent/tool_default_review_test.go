package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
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

type captureToolsProvider struct {
	lastTools []llm.ToolSchema
}

func (p *captureToolsProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.lastTools = append([]llm.ToolSchema(nil), req.Tools...)
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "本轮已有活跃意图，无需新增。"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *captureToolsProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.lastTools = append([]llm.ToolSchema(nil), req.Tools...)
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("本轮已有活跃意图，无需新增。")},
	}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func TestPlannerSchemasExcludeOffDutyToolsAndDeferredWithoutMCP(t *testing.T) {
	oldResolve, oldAugment, oldPolicy := ToolResolve, ToolAugment, FindingTrafficBindingEnabled
	t.Cleanup(func() {
		ToolResolve, ToolAugment, FindingTrafficBindingEnabled = oldResolve, oldAugment, oldPolicy
	})
	ToolResolve = nil
	ToolAugment = nil
	FindingTrafficBindingEnabled = nil

	prov := &captureToolsProvider{}
	pl := NewPlanner(prov, "claude-planner-test", t.TempDir(), nil, 128000, 3)

	// Nil ExplorationStore safety check: construct a minimal Planner session via Plan?
	// Plan calls ts.ListByKind in graphOverviewData, so exercise Plan with a real
	// Planner or verify via agentcore session built with Planner's exact tool assembly.
	// Wait: let's check if ExplorationStore can wrap an nil/mock or let's check both!
	ts := NewToolSet(nil, "planner")
	base := append(ts.DropCoverageTools(ts.PlannerTools()), plannerDefaultCoreTools()...)
	tools, def, cleanup := AugmentTools(t.Context(), "planner", base)
	defer cleanup()
	if len(def.Deferred) != 0 {
		t.Fatalf("Planner without MCP must not enable DeferredTools, got %v", def.Deferred)
	}

	// Drive a real Planner session through captureRun with Planner's exact options
	// (DisableBackgroundTasks: true, Todos: non-nil, Tools: tools) so norma's full
	// session registry assembly runs and sends the actual wire Schemas() to prov.
	_, _, err := pl.runForSchemaTest(t.Context(), tools, def)
	if err != nil {
		t.Fatalf("planner test run failed: %v", err)
	}

	got := map[string]bool{}
	for _, sc := range prov.lastTools {
		got[sc.Name] = true
	}
	for _, keep := range []string{"Bash", "Read", "LS", "TodoWrite", "add_intent", "prove_goal"} {
		if !got[keep] {
			t.Errorf("Planner Schemas() missing expected tool %q (got=%v)", keep, got)
		}
	}
	excluded := []string{
		// 6 removed from DefaultTools()
		"Write", "Edit", "MultiEdit", "Glob", "Grep", "Sleep",
		// 4 removed by DisableBackgroundTasks: true
		"TaskOutput", "TaskStop", "TaskList", "Monitor",
		// 2 deferred access meta-tools must not appear when no MCP is configured
		tool.SearchExtraToolsName, tool.ExecuteExtraToolName,
	}
	for _, bad := range excluded {
		if got[bad] {
			t.Errorf("Planner Schemas() still exposes excluded tool %q", bad)
		}
	}
}

func TestSlimmedBuiltinToolDefinitionsContract(t *testing.T) {
	byKey := map[string]ToolSeed{}
	for _, sd := range BuiltinToolSeeds() {
		byKey[sd.Key] = sd
	}

	goTool := byKey["graph_overview"]
	if strings.Contains(goTool.Desc, "规划时先调它") || !strings.Contains(goTool.Desc, "自动预取") {
		t.Fatalf("graph_overview description not updated: %q", goTool.Desc)
	}

	rfTool := byKey["record_fact"]
	if strings.Contains(rfTool.Desc, "手段没穷尽") {
		t.Fatalf("record_fact still contains conflicting legacy exhaustion rule: %q", rfTool.Desc)
	}
	rfBytes, _ := json.Marshal(map[string]any{"name": rfTool.Key, "description": rfTool.Desc, "input_schema": rfTool.Schema})
	if len(rfBytes) > 1200 {
		t.Fatalf("record_fact serialized definition too large: %d bytes (target ~260 tokens)", len(rfBytes))
	}

	iaTool := byKey["insert_assets"]
	if strings.Contains(iaTool.Desc, "各类型必填字段：root_domain") {
		t.Fatalf("insert_assets top-level description still duplicates field-level required rules: %q", iaTool.Desc)
	}
	iaBytes, _ := json.Marshal(map[string]any{"name": iaTool.Key, "description": iaTool.Desc, "input_schema": iaTool.Schema})
	if len(iaBytes) > 2100 {
		t.Fatalf("insert_assets serialized definition too large: %d bytes (target ~450 tokens)", len(iaBytes))
	}
	itemsProps := iaTool.Schema["properties"].(map[string]any)["assets"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	for _, field := range []string{"type", "domain", "ip", "app_name", "url", "service_name", "port", "method", "params", "auth", "technologies"} {
		if _, ok := itemsProps[field]; !ok {
			t.Fatalf("insert_assets lost schema property %q", field)
		}
	}
}
