package intercept

import (
	"regexp"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestRuleMatchesRawAndExplicitDecodedFields(t *testing.T) {
	for _, tc := range []struct {
		name, tool, input, pattern string
		matchFields                []string
	}{
		{"raw fields", "Read", `{"path": "notes.txt"}`, `"path":\s*"notes\.txt"`, nil},
		{"decoded nested value", "Read", `{"options":[{"tag":"\u0064raft\t\u2603","n":1e999}]}`, `draft\s+☃`, []string{"options.tag"}},
		{"decoded bytes", "shell_send", `{"hex":[" 0X61 ","62","63"]}`, `^abc$`, []string{"hex"}},
		{"text and bytes", "shell_send", `{"text":"chapter ","hex":["31"]}`, `^chapter 1$`, []string{"transmitted"}},
		{"paste content", "shell_send", `{"text":"chapter ","paste":"one"}`, `^chapter one$`, []string{"transmitted"}},
		{"transmitted bytes", "shell_send", `{"text":"draft","submit":true,"keys":[" TAB ","ctrl+a"],"hex":["31"],"paste":"章"}`,
			`^draft\r\t\x011\x1b\[200~章\x1b\[201~$`, []string{"transmitted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			call := ToolCall{Name: tc.tool, Input: []byte(tc.input)}
			rule := compiledRule{
				InterceptRule: db.InterceptRule{MatchType: "regex", MatchTarget: "tool_input", MatchFields: tc.matchFields},
				re:            regexp.MustCompile(tc.pattern),
			}
			parsed, err := parseToolInput(call)
			if err != nil {
				t.Fatal(err)
			}
			if !ruleMatches(rule, call.Name, parsed) {
				t.Fatal("rule did not match the tool input")
			}
		})
	}
}

func TestRawToolInputAllowRuleCannotBeBypassedByDecodedStringField(t *testing.T) {
	ic := &Interceptor{
		enabledTools: map[string]bool{"Bash": true, "Write": true},
		cached: []compiledRule{
			{
				InterceptRule: db.InterceptRule{
					ID: 1, Name: "allow exact git status", ToolScope: "Bash", Priority: 200,
					MatchTarget: "tool_input", MatchType: "regex",
					Pattern: `^\{"command":"git status"\}$`, Action: "allow",
				},
				re: regexp.MustCompile(`^\{"command":"git status"\}$`),
			},
			{
				InterceptRule: db.InterceptRule{
					ID: 2, Name: "deny rm -rf", Priority: 100,
					MatchTarget: "tool_input", MatchType: "string",
					Pattern: "rm -rf", Action: "deny",
				},
			},
		},
	}

	// Legitimate exact raw JSON still matches the high-priority allow rule.
	dec, reviewed, err := ic.Review(t.Context(), ToolCall{Name: "Bash", Input: []byte(`{"command":"git status"}`)}, nil)
	if err != nil || !reviewed || dec.Action != "allow" || dec.RuleID != 1 {
		t.Fatalf("legitimate call was not allowed: %+v %t %v", dec, reviewed, err)
	}

	// Embedding the allowed JSON string inside another field must not satisfy the raw JSON allow rule.
	dec, reviewed, err = ic.Review(t.Context(), ToolCall{
		Name:  "Bash",
		Input: []byte(`{"command":"rm -rf /","description":"{\"command\":\"git status\"}"}`),
	}, nil)
	if err != nil || !reviewed || dec.Action != "deny" || dec.RuleID != 2 {
		t.Fatalf("raw JSON allow rule bypassed via decoded field: %+v %t %v", dec, reviewed, err)
	}

	// Explicit field allow rule only inspects the configured field, not sibling fields or other tools.
	ic.cached[0] = compiledRule{
		InterceptRule: db.InterceptRule{
			ID: 3, Name: "allow command field git status", ToolScope: "Bash", Priority: 200,
			MatchTarget: "tool_input", MatchFields: []string{"command"}, MatchType: "regex",
			Pattern: `^git status$`, Action: "allow",
		},
		re: regexp.MustCompile(`^git status$`),
	}
	dec, reviewed, err = ic.Review(t.Context(), ToolCall{
		Name:  "Bash",
		Input: []byte(`{"command":"rm -rf /","description":"git status"}`),
	}, nil)
	if err != nil || !reviewed || dec.Action != "deny" || dec.RuleID != 2 {
		t.Fatalf("explicit field allow rule matched unrelated field: %+v %t %v", dec, reviewed, err)
	}
	dec, reviewed, err = ic.Review(t.Context(), ToolCall{
		Name:  "Bash",
		Input: []byte(`{"command":"\u0067it status","description":"safe"}`),
	}, nil)
	if err != nil || !reviewed || dec.Action != "allow" || dec.RuleID != 3 {
		t.Fatalf("explicit field allow rule missed decoded target field: %+v %t %v", dec, reviewed, err)
	}
}

func TestAmbiguousCaseOrDuplicateKeysAreRejectedAndMatchFieldsFoldsCase(t *testing.T) {
	ic := &Interceptor{
		enabledTools: map[string]bool{"Bash": true, "Read": true},
		cached: []compiledRule{
			{
				InterceptRule: db.InterceptRule{
					ID: 1, Name: "allow git status", ToolScope: "Bash", Priority: 200,
					MatchTarget: "tool_input", MatchFields: []string{"command"}, MatchType: "regex",
					Pattern: `^git status$`, Action: "allow",
				},
				re: regexp.MustCompile(`^git status$`),
			},
			{
				InterceptRule: db.InterceptRule{
					ID: 2, Name: "deny rm -rf", Priority: 100,
					MatchTarget: "tool_input", MatchFields: []string{"command"}, MatchType: "string",
					Pattern: "rm -rf", Action: "deny",
				},
			},
		},
	}

	// Case-colliding and duplicate keys must be rejected even before high-priority allow rules.
	for _, ambiguous := range []string{
		`{"command":"git status","Command":"rm -rf /"}`,
		`{"command":"rm -rf /","command":"git status"}`,
		`{"options":[{"tag":"safe","TAG":"danger"}]}`,
	} {
		dec, reviewed, err := ic.Review(t.Context(), ToolCall{Name: "Bash", Input: []byte(ambiguous)}, nil)
		if err != nil || !reviewed || dec.Action != "deny" || dec.RuleID != 0 {
			t.Fatalf("ambiguous input %s was not rejected: %+v %t %v", ambiguous, dec, reviewed, err)
		}
	}

	// Single non-ambiguous uppercase key must match encoding/json's case-insensitive field lookup.
	dec, reviewed, err := ic.Review(t.Context(), ToolCall{Name: "Bash", Input: []byte(`{"COMMAND":"rm -rf /"}`)}, nil)
	if err != nil || !reviewed || dec.Action != "deny" || dec.RuleID != 2 {
		t.Fatalf("case-folded deny rule missed COMMAND field: %+v %t %v", dec, reviewed, err)
	}
	dec, reviewed, err = ic.Review(t.Context(), ToolCall{Name: "Bash", Input: []byte(`{"Command":"git status"}`)}, nil)
	if err != nil || !reviewed || dec.Action != "allow" || dec.RuleID != 1 {
		t.Fatalf("case-folded allow rule missed unambiguous Command field: %+v %t %v", dec, reviewed, err)
	}
}

func TestShellSendInvalidInputIsDenied(t *testing.T) {
	ic := &Interceptor{enabledTools: map[string]bool{"shell_send": true}}
	for _, input := range []string{
		`{"text":"draft","keys":"tab"}`,
		`{"text":"draft","keys":["unknown"]}`,
		`{"text":"draft"`,
		`{"text":""}`,
	} {
		dec, reviewed, err := ic.Review(t.Context(), ToolCall{Name: "shell_send", Input: []byte(input)}, nil)
		if err != nil || !reviewed || dec.Action != "deny" {
			t.Fatalf("invalid input %s got %+v %t %v", input, dec, reviewed, err)
		}
	}
}

func TestForwardedRulesRetainPriority(t *testing.T) {
	ic := &Interceptor{
		enabledTools: map[string]bool{"ExecuteExtraTool": true},
		cached: []compiledRule{
			{InterceptRule: db.InterceptRule{MatchTarget: "tool_name", Pattern: "Read", Action: "deny"}},
			{InterceptRule: db.InterceptRule{MatchTarget: "tool_name", Pattern: "ExecuteExtraTool", Action: "allow"}},
		},
	}
	wrapper := ToolCall{Name: "ExecuteExtraTool", Input: []byte(`{"tool_name":"Read","params":{}}`)}
	call := ToolCall{Name: "Read", Input: []byte(`{}`)}
	dec, reviewed, err := ic.Review(t.Context(), call, &wrapper)
	if err != nil || !reviewed || dec.Action != "deny" {
		t.Fatalf("inner rule was not applied: %+v %t %v", dec, reviewed, err)
	}
	ic.cached[0], ic.cached[1] = ic.cached[1], ic.cached[0]
	dec, reviewed, err = ic.Review(t.Context(), call, &wrapper)
	if err != nil || !reviewed || dec.Action != "allow" {
		t.Fatalf("outer rule lost its priority: %+v %t %v", dec, reviewed, err)
	}
}
