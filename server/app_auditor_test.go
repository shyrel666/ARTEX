package server

import (
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func appAuditorBoundTools(t *testing.T, pg *db.DB) ([]string, map[string]int) {
	t.Helper()
	tools, err := pg.ListTools()
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var bound []string
	counts := make(map[string]int)
	for _, tool := range tools {
		n := 0
		for _, ak := range tool.Agents {
			if ak == appAuditorAgentKey {
				n++
			}
		}
		if n > 0 {
			bound = append(bound, tool.Key)
			counts[tool.Key] = n
		}
	}
	sort.Strings(bound)
	return bound, counts
}

func TestAppAuditorSeedFirstRunAndIdempotentRestart(t *testing.T) {
	m := openRouteTestManager(t)
	preserveTestAgentHooks(t)
	s1 := newRouteTestServer(t, m)

	a, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil {
		t.Fatalf("GetAgentByKey: %v", err)
	}
	if a == nil {
		t.Fatal("app_auditor agent was not seeded on first startup")
	}
	if a.Key != appAuditorAgentKey {
		t.Fatalf("key = %q, want %q", a.Key, appAuditorAgentKey)
	}
	if a.Name != appAuditorAgentName {
		t.Fatalf("name = %q, want %q", a.Name, appAuditorAgentName)
	}
	if a.Description == "" {
		t.Fatal("expected non-empty description")
	}
	if a.Role != "assistant" {
		t.Fatalf("role = %q, want assistant", a.Role)
	}
	if a.Builtin {
		t.Fatal("builtin = true, want false")
	}
	if !a.Enabled {
		t.Fatal("enabled = false, want true")
	}
	if a.RunSecs != 0 {
		t.Fatalf("run_seconds = %d, want 0", a.RunSecs)
	}
	if a.InteractiveShell {
		t.Fatal("interactive_shell = true, want false")
	}

	prompt, err := m.pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatalf("CurrentPrompt: %v", err)
	}
	if prompt != agent.AppAuditorDefaultPrompt {
		t.Fatalf("seeded prompt mismatch: len=%d want=%d", len(prompt), len(agent.AppAuditorDefaultPrompt))
	}
	for _, want := range []string{
		"app-static-audit",
		"triage_package.py",
		"build_index.py",
		"scan_patterns.py",
		"verify_findings.py",
		"D1",
		"D8",
		"tier1",
		"tier2",
		"三问对抗式证伪",
		"不可信被测数据",
		"严禁向从安装包中提取出的公网 URL",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("AppAuditorDefaultPrompt missing required contract clause %q", want)
		}
	}

	skills, err := m.pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatalf("AgentSkillNames: %v", err)
	}
	if !slices.Equal(skills, []string{appAuditorSkillName}) {
		t.Fatalf("skills = %v, want [%s]", skills, appAuditorSkillName)
	}

	wantTools := slices.Clone(appAuditorDefaultTools)
	sort.Strings(wantTools)
	boundTools, counts := appAuditorBoundTools(t, m.pg)
	if !slices.Equal(boundTools, wantTools) {
		t.Fatalf("bound tools = %v, want %v", boundTools, wantTools)
	}
	for _, k := range wantTools {
		if counts[k] != 1 {
			t.Fatalf("tool %q bound %d times, want 1", k, counts[k])
		}
	}

	var triggers int
	if err := m.pg.QueryRow(`SELECT count(*) FROM agent_triggers WHERE agent_key=$1`, appAuditorAgentKey).Scan(&triggers); err != nil {
		t.Fatalf("count agent_triggers: %v", err)
	}
	if triggers != 0 {
		t.Fatalf("unexpected automatic triggers = %d, want 0", triggers)
	}

	flagVal, ok, err := m.pg.GetSetting(appAuditorSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag = (%q, %v, %v), want (true, true, nil)", flagVal, ok, err)
	}

	// Verify existing built-in agents are untouched and do not receive app-static-audit visibility.
	for _, builtinKey := range []string{"planner", "worker", "mainagent", "goals", "auto", "pentest"} {
		ba, err := m.pg.GetAgentByKey(builtinKey)
		if err != nil || ba == nil {
			t.Fatalf("existing builtin agent %q missing: agent=%v err=%v", builtinKey, ba, err)
		}
		bSkills, err := m.pg.AgentSkillNames(ba.ID)
		if err != nil {
			t.Fatalf("AgentSkillNames(%s): %v", builtinKey, err)
		}
		if slices.Contains(bSkills, appAuditorSkillName) {
			t.Fatalf("builtin agent %q unexpectedly received skill %q", builtinKey, appAuditorSkillName)
		}
	}

	// Simulate restart + explicit re-seed call: must remain idempotent with no duplicates.
	if err := s1.seedAppAuditor(); err != nil {
		t.Fatalf("direct repeat seedAppAuditor: %v", err)
	}
	_ = newRouteTestServer(t, m)

	after, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil || after == nil || after.ID != a.ID {
		t.Fatalf("agent after restart = %+v (err=%v), want id=%d", after, err, a.ID)
	}
	var promptCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM agent_prompts WHERE agent_id=$1`, a.ID).Scan(&promptCount); err != nil {
		t.Fatalf("count agent_prompts: %v", err)
	}
	if promptCount != 1 {
		t.Fatalf("prompt versions after restart = %d, want 1", promptCount)
	}
	var skillCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM agent_skill_visibility WHERE agent_id=$1`, a.ID).Scan(&skillCount); err != nil {
		t.Fatalf("count agent_skill_visibility: %v", err)
	}
	if skillCount != 1 {
		t.Fatalf("skill visibility rows after restart = %d, want 1", skillCount)
	}
	boundAfter, countsAfter := appAuditorBoundTools(t, m.pg)
	if !slices.Equal(boundAfter, wantTools) {
		t.Fatalf("bound tools after restart = %v, want %v", boundAfter, wantTools)
	}
	for _, k := range wantTools {
		if countsAfter[k] != 1 {
			t.Fatalf("tool %q duplicated after restart: count=%d", k, countsAfter[k])
		}
	}
}

func TestAppAuditorSeedPreservesUserEditsAcrossRestart(t *testing.T) {
	m := openRouteTestManager(t)
	preserveTestAgentHooks(t)
	_ = newRouteTestServer(t, m)

	a, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil || a == nil {
		t.Fatalf("seeded app_auditor missing: %v", err)
	}

	const (
		customName   = "自定义移动审计"
		customDesc   = "团队定制静态审计流程"
		customPrompt = "customized app auditor prompt"
	)
	if err := m.pg.UpdateAgentMeta(appAuditorAgentKey, customName, customDesc); err != nil {
		t.Fatalf("UpdateAgentMeta: %v", err)
	}
	if err := m.pg.SetAgentRunSeconds(appAuditorAgentKey, 1800); err != nil {
		t.Fatalf("SetAgentRunSeconds: %v", err)
	}
	if err := m.pg.SetAgentInteractiveShell(appAuditorAgentKey, true); err != nil {
		t.Fatalf("SetAgentInteractiveShell: %v", err)
	}
	if _, err := m.pg.SavePrompt(a.ID, customPrompt, "user edit", "tester"); err != nil {
		t.Fatalf("SavePrompt: %v", err)
	}
	if err := m.pg.ToggleSkillVisibility(a.ID, appAuditorSkillName, false); err != nil {
		t.Fatalf("ToggleSkillVisibility: %v", err)
	}
	if err := m.pg.RemoveAgentFromTool(appAuditorAgentKey, "add_task_hint"); err != nil {
		t.Fatalf("RemoveAgentFromTool: %v", err)
	}

	// Simulate server restart.
	_ = newRouteTestServer(t, m)

	after, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil || after == nil {
		t.Fatalf("GetAgentByKey after restart: agent=%v err=%v", after, err)
	}
	if after.Name != customName || after.Description != customDesc {
		t.Fatalf("meta overwritten: name=%q desc=%q", after.Name, after.Description)
	}
	if after.RunSecs != 1800 {
		t.Fatalf("run_seconds overwritten: got %d, want 1800", after.RunSecs)
	}
	if !after.InteractiveShell {
		t.Fatal("interactive_shell overwritten: got false, want true")
	}
	prompt, err := m.pg.CurrentPrompt(after.ID)
	if err != nil {
		t.Fatalf("CurrentPrompt: %v", err)
	}
	if prompt != customPrompt {
		t.Fatalf("prompt overwritten: got %q, want %q", prompt, customPrompt)
	}
	skills, err := m.pg.AgentSkillNames(after.ID)
	if err != nil {
		t.Fatalf("AgentSkillNames: %v", err)
	}
	if len(skills) != 0 {
		t.Fatalf("skill visibility re-enabled after restart: %v", skills)
	}
	bound, _ := appAuditorBoundTools(t, m.pg)
	wantBound := []string{"insert_assets", "list_assets", "list_companies"}
	if !slices.Equal(bound, wantBound) {
		t.Fatalf("tool bindings overwritten after restart: got %v, want %v", bound, wantBound)
	}
}

func TestAppAuditorSeedDoesNotResurrectAfterDeletion(t *testing.T) {
	m := openRouteTestManager(t)
	preserveTestAgentHooks(t)
	_ = newRouteTestServer(t, m)

	if err := m.pg.DeleteAgent(appAuditorAgentKey); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
	if err := m.pg.RemoveAgentFromToolBindings(appAuditorAgentKey); err != nil {
		t.Fatalf("RemoveAgentFromToolBindings: %v", err)
	}

	if a, err := m.pg.GetAgentByKey(appAuditorAgentKey); err != nil || a != nil {
		t.Fatalf("agent should be deleted before restart: agent=%+v err=%v", a, err)
	}

	// Simulate restart.
	s2 := newRouteTestServer(t, m)
	if err := s2.seedAppAuditor(); err != nil {
		t.Fatalf("repeat seedAppAuditor after deletion: %v", err)
	}

	if a, err := m.pg.GetAgentByKey(appAuditorAgentKey); err != nil || a != nil {
		t.Fatalf("deleted app_auditor resurrected after restart: agent=%+v err=%v", a, err)
	}
	bound, _ := appAuditorBoundTools(t, m.pg)
	if len(bound) != 0 {
		t.Fatalf("deleted app_auditor re-bound tools after restart: %v", bound)
	}
	flagVal, ok, err := m.pg.GetSetting(appAuditorSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag after deletion = (%q, %v, %v), want (true, true, nil)", flagVal, ok, err)
	}
}

func TestAppAuditorSeedProtectsPreexistingAgent(t *testing.T) {
	m := openRouteTestManager(t)

	// Confirm the one-shot flag does not exist before first Server initialization.
	if v, ok, err := m.pg.GetSetting(appAuditorSeedFlag); err != nil || ok || v != "" {
		t.Fatalf("unexpected pre-existing seed flag: (%q, %v, %v)", v, ok, err)
	}

	const (
		preName   = "预存自定义APP审计"
		preDesc   = "升级前由用户手工创建"
		prePrompt = "pre-existing user custom prompt"
	)
	pre, err := m.pg.CreateAgent(appAuditorAgentKey, preName, preDesc)
	if err != nil {
		t.Fatalf("CreateAgent pre-existing: %v", err)
	}
	if err := m.pg.SetAgentRunSeconds(appAuditorAgentKey, 900); err != nil {
		t.Fatalf("SetAgentRunSeconds: %v", err)
	}
	if err := m.pg.SetAgentInteractiveShell(appAuditorAgentKey, true); err != nil {
		t.Fatalf("SetAgentInteractiveShell: %v", err)
	}
	if _, err := m.pg.SavePrompt(pre.ID, prePrompt, "legacy", "user"); err != nil {
		t.Fatalf("SavePrompt pre-existing: %v", err)
	}

	// Start server for the first time with pre-existing app_auditor row.
	preserveTestAgentHooks(t)
	_ = newRouteTestServer(t, m)

	after, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil || after == nil {
		t.Fatalf("GetAgentByKey: agent=%v err=%v", after, err)
	}
	if after.ID != pre.ID {
		t.Fatalf("agent id changed: got %d, want %d", after.ID, pre.ID)
	}
	if after.Name != preName || after.Description != preDesc {
		t.Fatalf("pre-existing meta overwritten: name=%q desc=%q", after.Name, after.Description)
	}
	if after.RunSecs != 900 {
		t.Fatalf("pre-existing run_seconds overwritten: got %d, want 900", after.RunSecs)
	}
	if !after.InteractiveShell {
		t.Fatal("pre-existing interactive_shell overwritten: got false, want true")
	}
	prompt, err := m.pg.CurrentPrompt(after.ID)
	if err != nil {
		t.Fatalf("CurrentPrompt: %v", err)
	}
	if prompt != prePrompt {
		t.Fatalf("pre-existing prompt overwritten: got %q, want %q", prompt, prePrompt)
	}
	skills, err := m.pg.AgentSkillNames(after.ID)
	if err != nil {
		t.Fatalf("AgentSkillNames: %v", err)
	}
	if len(skills) != 0 {
		t.Fatalf("pre-existing agent skill visibility mutated: %v", skills)
	}
	bound, _ := appAuditorBoundTools(t, m.pg)
	if len(bound) != 0 {
		t.Fatalf("pre-existing agent tool bindings mutated: %v", bound)
	}
	flagVal, ok, err := m.pg.GetSetting(appAuditorSeedFlag)
	if err != nil || !ok || flagVal != "true" {
		t.Fatalf("seed flag not written for pre-existing agent: (%q, %v, %v)", flagVal, ok, err)
	}
}

func TestAppAuditorSeedConcurrentInitializations(t *testing.T) {
	m := openRouteTestManager(t)
	seedTools(m.pg)
	s := &Server{m: m}
	s.seedOrchestrationTools()

	const workers = 6
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- s.seedAppAuditor()
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent seedAppAuditor failed: %v", err)
		}
	}

	a, err := m.pg.GetAgentByKey(appAuditorAgentKey)
	if err != nil || a == nil {
		t.Fatalf("app_auditor missing after concurrent seed: agent=%v err=%v", a, err)
	}
	var promptCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM agent_prompts WHERE agent_id=$1`, a.ID).Scan(&promptCount); err != nil {
		t.Fatalf("count agent_prompts: %v", err)
	}
	if promptCount != 1 {
		t.Fatalf("prompt count = %d, want 1", promptCount)
	}
	wantTools := slices.Clone(appAuditorDefaultTools)
	sort.Strings(wantTools)
	bound, counts := appAuditorBoundTools(t, m.pg)
	if !slices.Equal(bound, wantTools) {
		t.Fatalf("bound tools = %v, want %v", bound, wantTools)
	}
	for _, k := range wantTools {
		if counts[k] != 1 {
			t.Fatalf("tool %q duplicated under concurrent seed: count=%d", k, counts[k])
		}
	}
}
