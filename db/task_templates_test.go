package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTaskTemplateCRUDAndNormalizedUniqueness(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("Template %d", suffix)
	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        "  " + strings.ReplaceAll(name, " ", "   ") + "  ",
		Description: "  initial description  ",
		Goal:        "  initial goal  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskTemplate(created.ID); err != nil {
			t.Error(err)
		}
	})
	if created.Name != name || created.Description != "initial description" || created.Goal != "initial goal" {
		t.Fatalf("template was not normalized: %+v", created)
	}

	if _, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: strings.ToUpper(name), Description: "duplicate", Goal: "duplicate",
	}); !errors.Is(err, ErrTaskTemplateNameConflict) {
		t.Fatalf("duplicate create error = %v, want %v", err, ErrTaskTemplateNameConflict)
	}

	got, err := d.GetTaskTemplate(created.ID)
	if err != nil || got == nil || got.Name != name {
		t.Fatalf("GetTaskTemplate = %+v, %v", got, err)
	}
	listed, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, template := range listed {
		if template.ID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created template %d missing from list", created.ID)
	}

	updatedName := name + " updated"
	updated, err := d.UpdateTaskTemplate(created.ID, TaskTemplateInput{
		Name: updatedName, Description: "new description", Goal: "new goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != updatedName || updated.Description != "new description" || updated.Goal != "new goal" {
		t.Fatalf("unexpected updated template: %+v", updated)
	}

	if _, err := d.CreateTaskTemplate(TaskTemplateInput{Name: "", Description: "x", Goal: "y"}); !errors.Is(err, ErrTaskTemplateInvalid) {
		t.Fatalf("empty name error = %v, want %v", err, ErrTaskTemplateInvalid)
	}
	deleted, err := d.DeleteTaskTemplate(created.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteTaskTemplate = %v, %v", deleted, err)
	}
	deleted, err = d.DeleteTaskTemplate(created.ID)
	if err != nil || deleted {
		t.Fatalf("second DeleteTaskTemplate = %v, %v", deleted, err)
	}
}

func TestTaskTemplateDisjointPatchesCompose(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { checkDBCleanup(t, d.Close()) })

	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        fmt.Sprintf("Concurrent template %d", time.Now().UnixNano()),
		Description: "initial description",
		Goal:        "initial goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.DeleteTaskTemplate(created.ID); err != nil {
			t.Error(err)
		}
	})

	description := "description from concurrent patch"
	goal := "goal from concurrent patch"
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, patch := range []TaskTemplatePatch{{Description: &description}, {Goal: &goal}} {
		patch := patch
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := d.PatchTaskTemplate(created.ID, patch)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.GetTaskTemplate(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Description != description || got.Goal != goal {
		t.Fatalf("disjoint patches lost an update: %+v", got)
	}
}

type tplSeedRow struct {
	Name        string
	NKey        string
	Description string
	Goal        string
	StrictScope bool
}

type tplSeedStore struct {
	mu           sync.Mutex
	settings     map[string]string
	templates    map[string]tplSeedRow
	failOnInsert int
	insertCalls  int
}

type tplSeedConnector struct{ st *tplSeedStore }
type tplSeedDriver struct{}
type tplSeedConn struct {
	st          *tplSeedStore
	inTx        bool
	txSettings  map[string]string
	txTemplates map[string]tplSeedRow
}
type tplSeedTx struct{ c *tplSeedConn }

func (tplSeedDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }
func (c *tplSeedConnector) Driver() driver.Driver      { return tplSeedDriver{} }
func (c *tplSeedConnector) Connect(context.Context) (driver.Conn, error) {
	return &tplSeedConn{st: c.st}, nil
}
func (c *tplSeedConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *tplSeedConn) Close() error                        { return nil }
func (c *tplSeedConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *tplSeedConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	c.st.mu.Lock()
	c.txSettings = maps.Clone(c.st.settings)
	c.txTemplates = maps.Clone(c.st.templates)
	c.st.mu.Unlock()
	c.inTx = true
	return &tplSeedTx{c: c}, nil
}
func (c *tplSeedConn) CheckNamedValue(*driver.NamedValue) error { return nil }
func (c *tplSeedConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM settings") && len(args) >= 1 {
		key, _ := args[0].Value.(string)
		var (
			val string
			ok  bool
		)
		if c.inTx {
			val, ok = c.txSettings[key]
		} else {
			c.st.mu.Lock()
			val, ok = c.st.settings[key]
			c.st.mu.Unlock()
		}
		if !ok {
			return &tplValRows{done: true}, nil
		}
		return &tplValRows{val: val}, nil
	}
	return nil, fmt.Errorf("unexpected query: %s", query)
}
func (c *tplSeedConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case strings.Contains(query, "INSERT INTO task_templates"):
		c.st.mu.Lock()
		c.st.insertCalls++
		failAt := c.st.failOnInsert
		curCall := c.st.insertCalls
		c.st.mu.Unlock()
		if failAt > 0 && curCall == failAt {
			return nil, errors.New("simulated insert failure")
		}
		row := tplSeedRow{
			Name:        args[0].Value.(string),
			NKey:        args[1].Value.(string),
			Description: args[2].Value.(string),
			Goal:        args[3].Value.(string),
			StrictScope: args[6].Value.(bool),
		}
		target := c.txTemplates
		if !c.inTx {
			c.st.mu.Lock()
			defer c.st.mu.Unlock()
			target = c.st.templates
		}
		if _, exists := target[row.NKey]; !exists {
			target[row.NKey] = row
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil

	case strings.Contains(query, "INSERT INTO settings"):
		key := args[0].Value.(string)
		if c.inTx {
			c.txSettings[key] = "done"
		} else {
			c.st.mu.Lock()
			c.st.settings[key] = "done"
			c.st.mu.Unlock()
		}
		return driver.RowsAffected(1), nil
	default:
		return nil, fmt.Errorf("unexpected exec: %s", query)
	}
}
func (tx *tplSeedTx) Commit() error {
	tx.c.st.mu.Lock()
	tx.c.st.settings = tx.c.txSettings
	tx.c.st.templates = tx.c.txTemplates
	tx.c.st.mu.Unlock()
	tx.c.inTx = false
	return nil
}
func (tx *tplSeedTx) Rollback() error {
	tx.c.txSettings = nil
	tx.c.txTemplates = nil
	tx.c.inTx = false
	return nil
}

type tplValRows struct {
	val  string
	done bool
}

func (r *tplValRows) Columns() []string { return []string{"value"} }
func (r *tplValRows) Close() error      { return nil }
func (r *tplValRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestSeedBuiltinTaskTemplates_IdempotentAndNoResurrection(t *testing.T) {
	// 1. Validate built-in template catalog content, strict_scope=true, and required guidance.
	builtins := BuiltinTaskTemplates()
	if len(builtins) != 4 {
		t.Fatalf("BuiltinTaskTemplates len = %d, want 4", len(builtins))
	}
	requiredPerTemplate := [][]string{
		{"Web 常规授权渗透（严格范围）", "目标 URL", "测试账号", "越权", "注入", "上传", "SSRF", "敏感", "压测", "删库", "会话"},
		{"SSO 隔离业务系统渗透（A 登录跳 B）", "Cookie", "Bearer Token", "业务系统 B", "统一认证地址 A", "401", "403", "人工刷新凭证"},
		{"内网 / 等保合规低侵入检测", "低并发", "低速率", "只读", "Webshell", "配置", "deny_resolved_internal", "403", "解析 IP", "白名单"},
		{"App 静态审计 + 后端接口联动", "jadx-mcp", "接口", "加密", "白名单", "鉴权", "越权", "第三方 SDK"},
	}
	seenKeys := map[string]bool{}
	for i, tpl := range builtins {
		if !tpl.StrictScope {
			t.Errorf("builtin template #%d (%q) must have StrictScope=true", i, tpl.Name)
		}
		_, nkey, err := normalizeTaskTemplateInput(tpl)
		if err != nil {
			t.Fatalf("builtin template #%d (%q) failed validation: %v", i, tpl.Name, err)
		}
		if seenKeys[nkey] {
			t.Fatalf("duplicate normalized key %q in BuiltinTaskTemplates", nkey)
		}
		seenKeys[nkey] = true
		combined := tpl.Name + "\n" + tpl.Description + "\n" + tpl.Goal
		for _, kw := range requiredPerTemplate[i] {
			if !strings.Contains(combined, kw) {
				t.Errorf("builtin template #%d (%q) missing required guidance keyword %q", i, tpl.Name, kw)
			}
		}
	}

	// 2. First startup seeds all 4 templates and records settings flag.
	st := &tplSeedStore{
		settings:  map[string]string{},
		templates: map[string]tplSeedRow{},
	}
	raw := sql.OpenDB(&tplSeedConnector{st: st})
	defer raw.Close()
	d := &DB{DB: raw}

	if err := d.SeedBuiltinTaskTemplates(); err != nil {
		t.Fatalf("first SeedBuiltinTaskTemplates: %v", err)
	}
	if len(st.templates) != 4 {
		t.Fatalf("seeded templates count = %d, want 4", len(st.templates))
	}
	if st.settings[BuiltinTaskTemplatesSeedFlag] != "done" {
		t.Fatalf("seed flag = %q, want done", st.settings[BuiltinTaskTemplatesSeedFlag])
	}
	for _, row := range st.templates {
		if !row.StrictScope {
			t.Errorf("seeded template %q has StrictScope=false, want true", row.Name)
		}
	}

	// 3. Anti-resurrection: simulate user editing template #1 and deleting template #2 in UI,
	//    then restarting (calling SeedBuiltinTaskTemplates again).
	firstKey := taskTemplateNKey(builtins[0].Name)
	secondKey := taskTemplateNKey(builtins[1].Name)
	edited := st.templates[firstKey]
	edited.Description = "用户自定义修改后的描述"
	edited.StrictScope = false
	st.templates[firstKey] = edited
	delete(st.templates, secondKey)
	prevInserts := st.insertCalls

	if err := d.SeedBuiltinTaskTemplates(); err != nil {
		t.Fatalf("second SeedBuiltinTaskTemplates (restart): %v", err)
	}
	if st.insertCalls != prevInserts {
		t.Fatalf("second SeedBuiltinTaskTemplates executed %d inserts after flag was set, want 0", st.insertCalls-prevInserts)
	}
	if _, resurrected := st.templates[secondKey]; resurrected {
		t.Fatalf("deleted built-in template %q was resurrected on restart", builtins[1].Name)
	}
	if got := st.templates[firstKey]; got.Description != "用户自定义修改后的描述" || got.StrictScope {
		t.Fatalf("user-edited built-in template was overwritten on restart: %+v", got)
	}
	if len(st.templates) != 3 {
		t.Fatalf("template count after restart = %d, want 3", len(st.templates))
	}

	// 4. Pre-existing user template with same name is preserved via ON CONFLICT DO NOTHING.
	stConflict := &tplSeedStore{
		settings: map[string]string{},
		templates: map[string]tplSeedRow{
			firstKey: {
				Name:        builtins[0].Name,
				NKey:        firstKey,
				Description: "用户升级前自建同名模板",
				Goal:        "自建目标",
				StrictScope: false,
			},
		},
	}
	rawConflict := sql.OpenDB(&tplSeedConnector{st: stConflict})
	defer rawConflict.Close()
	if err := (&DB{DB: rawConflict}).SeedBuiltinTaskTemplates(); err != nil {
		t.Fatalf("conflict SeedBuiltinTaskTemplates: %v", err)
	}
	if len(stConflict.templates) != 4 {
		t.Fatalf("conflict templates count = %d, want 4", len(stConflict.templates))
	}
	if got := stConflict.templates[firstKey]; got.Description != "用户升级前自建同名模板" {
		t.Fatalf("pre-existing user template overwritten: %+v", got)
	}

	// 5. DB error during first seed rolls back atomically (flag not set), allowing clean retry.
	stErr := &tplSeedStore{
		settings:     map[string]string{},
		templates:    map[string]tplSeedRow{},
		failOnInsert: 2,
	}
	rawErr := sql.OpenDB(&tplSeedConnector{st: stErr})
	defer rawErr.Close()
	dErr := &DB{DB: rawErr}
	if err := dErr.SeedBuiltinTaskTemplates(); err == nil {
		t.Fatal("expected error when 2nd insert fails")
	}
	if len(stErr.templates) != 0 || stErr.settings[BuiltinTaskTemplatesSeedFlag] != "" {
		t.Fatalf("failed seed did not roll back cleanly: templates=%d flag=%q", len(stErr.templates), stErr.settings[BuiltinTaskTemplatesSeedFlag])
	}
	stErr.failOnInsert = 0
	if err := dErr.SeedBuiltinTaskTemplates(); err != nil {
		t.Fatalf("retry after rollback failed: %v", err)
	}
	if len(stErr.templates) != 4 || stErr.settings[BuiltinTaskTemplatesSeedFlag] != "done" {
		t.Fatalf("retry did not seed cleanly: templates=%d flag=%q", len(stErr.templates), stErr.settings[BuiltinTaskTemplatesSeedFlag])
	}
}
