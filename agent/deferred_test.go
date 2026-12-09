package agent

import (
	"context"
	"encoding/json"
	"iter"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestDeferredSystem_NoGlobal(t *testing.T) {
	// No global MCP names → single static system segment, still cacheable (boundary == 1).
	sys, boundary := deferredSystem("SYS", DeferredInfo{})
	if len(sys) != 1 || sys[0] != "SYS" || boundary != 1 {
		t.Fatalf("expected [SYS],1 — got %v,%d", sys, boundary)
	}
}

func TestDeferredSystem_WithGlobal(t *testing.T) {
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__browser__click"},
		GlobalNames: []string{"mcp__browser__navigate", "mcp__browser__click"},
	}
	sys, boundary := deferredSystem("SYS", def)
	if len(sys) != 2 || sys[0] != "SYS" {
		t.Fatalf("expected [SYS, block], got %v", sys)
	}
	if !strings.Contains(sys[1], "<available-deferred-tools>") ||
		!strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatalf("block missing names:\n%s", sys[1])
	}
	if boundary != len(sys) {
		t.Fatalf("boundary=%d want %d (whole prompt cached)", boundary, len(sys))
	}
}

func TestDeferredSystem_GatedNotInBlock(t *testing.T) {
	// A skill-gated server's tools are deferred but NOT in the global block.
	def := DeferredInfo{
		Deferred:    []string{"mcp__browser__navigate", "mcp__secret__do"},
		GlobalNames: []string{"mcp__browser__navigate"}, // secret gated → excluded
	}
	sys, _ := deferredSystem("SYS", def)
	if strings.Contains(sys[1], "mcp__secret__do") {
		t.Fatalf("gated tool must not appear in global block:\n%s", sys[1])
	}
	if !strings.Contains(sys[1], "mcp__browser__navigate") {
		t.Fatal("global tool should appear in block")
	}
}

func TestSeedUnlockFromHistory(t *testing.T) {
	skillCall := func(name string) llm.ContentBlock {
		return llm.ContentBlock{Type: llm.BlockToolUse, Name: "Skill", Input: json.RawMessage(`{"name":"` + name + `"}`)}
	}
	msgs := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{skillCall("browsing")}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, Name: "Bash", Input: json.RawMessage(`{}`)}, // ignored
			skillCall("recon"),
		}},
	}
	var got []string
	seedUnlockFromHistory(msgs, func(name string) { got = append(got, name) })
	if strings.Join(got, ",") != "browsing,recon" {
		t.Fatalf("unlocked=%v want [browsing recon]", got)
	}
	seedUnlockFromHistory(msgs, nil) // nil → no-op, no panic
}

// TestUnlockGatingFlow mirrors what OnInvoke / seedUnlockFromHistory do: a gated
// tool starts locked and becomes callable only after its skill unlocks it.
func TestUnlockGatingFlow(t *testing.T) {
	serverTools := map[string][]string{"secret": {"mcp__secret__do"}}
	unlock := actool.NewUnlockSet("mcp__browser__navigate") // global only
	unlockSkill := func(name string) {
		if name == "unlock-secret" {
			unlock.Add(serverTools["secret"]...)
		}
	}
	if unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should start locked")
	}
	unlockSkill("unlock-secret")
	if !unlock.Has("mcp__secret__do") {
		t.Fatal("gated tool should be unlocked after skill load")
	}
}

type systemBoundaryCaptureProvider struct {
	lastReq llm.CompletionRequest
}

func (p *systemBoundaryCaptureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.lastReq = req
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 10}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn", Usage: llm.Usage{OutputTokens: 3}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *systemBoundaryCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.lastReq = req
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("done")},
	}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 3}, nil
}

func TestWorkerDynamicBoundaryIdenticalAcrossIntentsWithAndWithoutNoa(t *testing.T) {
	def := DeferredInfo{
		Deferred:        []string{"mcp__scanner__probe"},
		GlobalNames:     []string{"mcp__scanner__probe"},
		Unlock:          actool.NewUnlockSet("mcp__scanner__probe"),
		FindingGuidance: "\n\n**漏洞编号约定**：测试静态引导段。",
	}

	intent1 := &db.Node{ID: 101, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"探测 https://a.target.local/login SQLi","asset_ids":[11]}`)}
	intent2 := &db.Node{ID: 202, Kind: db.KindIntent, State: "running", Payload: json.RawMessage(`{"summary":"测试 https://b.target.local/upload RCE","asset_ids":[22]}`)}
	asset1 := []*db.Asset{{ID: 11, Type: "endpoint", URL: "https://a.target.local/login", Method: "POST"}}
	asset2 := []*db.Asset{{ID: 22, Type: "endpoint", URL: "https://b.target.local/upload", Method: "POST"}}

	for _, tc := range []struct {
		name       string
		noaEnabled bool
	}{
		{name: "noa_disabled", noaEnabled: false},
		{name: "noa_enabled", noaEnabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workDir := t.TempDir()
			runOne := func(intent *db.Node, assets []*db.Asset) llm.CompletionRequest {
				t.Helper()
				prov := &systemBoundaryCaptureProvider{}
				runDir := ensureRunDir(workDir, 7, intent.ID)
				staticRole := workerSystemCtxWithOptions(t.Context(), "http://127.0.0.1:8080", true, false, workDir, "")
				dynTail := "\n\n【操作约束】：禁止 DoS" +
					renderIntentTask(intent) +
					"\n\n本意图 asset_ids 对应的目标资产：\n" + marshalCompactAssetsForWorker(assets) +
					"\n\n本次意图专属工作目录（当前默认 CWD）：" + runDir +
					"\n\n开始执行上面这条意图：只做它、只产生事实、assets、finding、做完即停。"

				dummyDeferredTool := actool.Build(actool.Spec{
					Name:        "mcp__scanner__probe",
					Description: "deferred mcp scanner",
					Schema:      map[string]any{"type": "object"},
					Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
						return actool.Text("ok"), nil
					},
				})
				opts := agentcore.Options{
					Provider:               prov,
					Tools:                  []actool.CoreTool{dummyDeferredTool},
					DeferredTools:          def.Deferred,
					UnlockSet:              def.Unlock,
					PermissionMode:         permission.ModeBypass,
					WorkingDir:             runDir,
					MaxTurns:               1,
					Compaction:             compactionConfig(128000),
					DisableBackgroundTasks: true,
				}
				noaSession := WorkerSessionID(7, intent.ID)
				applyWorkerSystemPromptAndNoa(&opts, staticRole, def, dynTail, func() bool { return tc.noaEnabled }, workDir, noaSession)

				sess, tracker := newTrackedSessionWithSettlementBlock(opts, workerSettlementBlockedTools)
				defer sess.Close()
				defer tracker.CloseAndWait()
				if _, _, err := captureRunTrackedSession(t.Context(), sess, tracker, "局部态势快照", nil); err != nil {
					t.Fatalf("run intent #%d: %v", intent.ID, err)
				}
				return prov.lastReq
			}

			req1 := runOne(intent1, asset1)
			req2 := runOne(intent2, asset2)

			if req1.DynamicBoundary <= 0 || req1.DynamicBoundary >= len(req1.System) {
				t.Fatalf("invalid DynamicBoundary=%d for len(System)=%d", req1.DynamicBoundary, len(req1.System))
			}
			if req1.DynamicBoundary != req2.DynamicBoundary {
				t.Fatalf("DynamicBoundary mismatch across intents: %d vs %d", req1.DynamicBoundary, req2.DynamicBoundary)
			}

			// Static prefix System[:DynamicBoundary] MUST be 100% byte-identical across intents!
			prefix1 := req1.System[:req1.DynamicBoundary]
			prefix2 := req2.System[:req2.DynamicBoundary]
			if !slices.Equal(prefix1, prefix2) {
				t.Fatalf("System[:DynamicBoundary] differs across intents!\nprefix1=%q\nprefix2=%q", prefix1, prefix2)
			}

			joinedStatic := strings.Join(prefix1, "\n")
			if strings.Contains(joinedStatic, "a.target.local") || strings.Contains(joinedStatic, "i101") || strings.Contains(joinedStatic, "禁止 DoS") {
				t.Fatalf("dynamic intent/asset/runDir/constraint leaked into static System[:DynamicBoundary]:\n%s", joinedStatic)
			}
			if tc.noaEnabled && !strings.Contains(joinedStatic, "NOA TAGS") {
				t.Fatalf("noa static resident prompt should reside inside System[:DynamicBoundary]:\n%s", joinedStatic)
			}

			// Dynamic intent content MUST reside strictly in System[DynamicBoundary:]!
			dyn1 := strings.Join(req1.System[req1.DynamicBoundary:], "\n")
			dyn2 := strings.Join(req2.System[req2.DynamicBoundary:], "\n")
			if !strings.Contains(dyn1, "a.target.local/login") || !strings.Contains(dyn1, "i101") {
				t.Fatalf("intent #1 dynamic segment missing expected content:\n%s", dyn1)
			}
			if !strings.Contains(dyn2, "b.target.local/upload") || !strings.Contains(dyn2, "i202") {
				t.Fatalf("intent #2 dynamic segment missing expected content:\n%s", dyn2)
			}
		})
	}
}
