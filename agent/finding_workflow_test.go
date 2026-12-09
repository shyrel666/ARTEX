package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestFindingWorkflowSharedAssemblyAndSwitch(t *testing.T) {
	oldPolicy, oldResolve, oldAugment := FindingTrafficBindingEnabled, ToolResolve, ToolAugment
	t.Cleanup(func() { FindingTrafficBindingEnabled, ToolResolve, ToolAugment = oldPolicy, oldResolve, oldAugment })
	ToolAugment = nil
	on := false
	FindingTrafficBindingEnabled = func() bool { return on }
	ts := NewToolSet(nil, "fixture")
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		out := make([]actool.CoreTool, len(base))
		for i, tool := range base {
			out[i] = DecorateTool(tool, "CUSTOM DESCRIPTION", tool.InputSchema())
		}
		return out
	}
	for _, role := range []string{"worker", "planner", "mainagent", "auto", "pentest", "custom-agent"} {
		for _, enabled := range []bool{false, true, false} {
			on = enabled
			out, def, cleanup := AugmentTools(t.Context(), role, []actool.CoreTool{ts.addFinding(), ts.addHint()})
			cleanup()
			system, _ := deferredSystem("USER CUSTOM PROMPT", def)
			if !strings.HasPrefix(system[0], "USER CUSTOM PROMPT") {
				t.Fatal("custom prompt replaced")
			}
			if strings.Contains(system[0], "traffic_refs") != on {
				t.Fatalf("%s: guidance ignored switch: %v", role, on)
			}
			if on && (!strings.Contains(system[0], "TCP") || !strings.Contains(system[0], "evidence_hint_id")) {
				t.Fatal("missing optional/handoff contract")
			}
			for _, tool := range out {
				if !strings.HasPrefix(tool.Description(), "CUSTOM DESCRIPTION") {
					t.Fatal("custom description replaced")
				}
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				json.Unmarshal(raw, &schema)
				props := schema["properties"].(map[string]any)
				if (props["traffic_refs"] != nil) != on {
					t.Fatalf("%s: binding schema ignored switch", role)
				}
				if tool.Name() == "add_hint" {
					nested := props["hints"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
					if (nested["traffic_refs"] != nil) != on {
						t.Fatal("nested hint schema ignored switch")
					}
				}
			}
		}
	}
	on = true
	ToolResolve = func(context.Context, string, []actool.CoreTool) []actool.CoreTool { return nil }
	out, def, cleanup := AugmentTools(t.Context(), "planner", []actool.CoreTool{ts.addFinding()})
	defer cleanup()
	if len(out) != 0 || def.FindingGuidance != "" {
		t.Fatal("reintroduced disabled tool or its guidance")
	}
}

func TestFindingWorkflowDeduplicatesIDGuidanceAndOneStepBinding(t *testing.T) {
	oldPolicy, oldResolve, oldAugment := FindingTrafficBindingEnabled, ToolResolve, ToolAugment
	t.Cleanup(func() { FindingTrafficBindingEnabled, ToolResolve, ToolAugment = oldPolicy, oldResolve, oldAugment })
	FindingTrafficBindingEnabled = func() bool { return true }
	ToolResolve = nil
	ToolAugment = nil

	stub := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        name,
			Description: "base desc for " + name,
			Schema:      map[string]any{"type": "object", "properties": map[string]any{}},
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}

	ts := NewToolSet(nil, "reporter")
	idTools := []string{
		"get_finding_traffic", "bind_finding_traffic",
		"list_findings", "list_task_findings",
		"node_detail", "get_task_node_detail",
		"update_finding_report",
	}
	base := []actool.CoreTool{ts.addFinding()}
	for _, name := range idTools {
		base = append(base, stub(name))
	}

	out, def, cleanup := AugmentTools(t.Context(), "reporter", base)
	defer cleanup()

	// 1) None of the 7 ID tools may duplicate findingIDGuidance in tool.Description().
	byName := map[string]actool.CoreTool{}
	for _, tool := range out {
		byName[tool.Name()] = tool
	}
	for _, name := range idTools {
		if strings.Contains(byName[name].Description(), "漏洞编号约定") {
			t.Fatalf("tool %s still duplicates findingIDGuidance in Description(): %q", name, byName[name].Description())
		}
	}

	// 2) System prompt FindingGuidance injects findingIDGuidance exactly ONCE.
	if n := strings.Count(def.FindingGuidance, "漏洞编号约定"); n != 1 {
		t.Fatalf("FindingGuidance should contain findingIDGuidance once, got %d:\n%s", n, def.FindingGuidance)
	}

	// 3) One-step binding guidance present for both submitter and reporter.
	if !strings.Contains(byName["report_finding"].Description(), "一步提交绑定") {
		t.Fatalf("report_finding missing one-step binding note: %q", byName["report_finding"].Description())
	}
	if !strings.Contains(def.FindingGuidance, "第一步先调 get_finding_traffic") ||
		!strings.Contains(def.FindingGuidance, "get_task_graph") {
		t.Fatalf("reporter FindingGuidance missing one-step get_finding_traffic fast-path:\n%s", def.FindingGuidance)
	}
}
