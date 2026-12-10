package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestListAssetsTaskPage(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	newTask := func() *db.Task {
		t.Helper()
		task, err := d.CreateTask("asset page", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := d.DeleteTask(task.ID); err != nil {
				t.Error(err)
			}
		})
		return task
	}
	task, empty, other := newTask(), newTask(), newTask()
	as := d.Assets()
	domain := fmt.Sprintf("page%d.invalid", time.Now().UnixNano())
	assetID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := as.UpsertIP(db.UpsertIPReq{IP: "192.0.2.214", TaskID: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec("DELETE FROM assets WHERE id IN ($1,$2)", assetID, otherID); err != nil {
			t.Error(err)
		}
	})

	type reply struct {
		Assets         []db.Asset     `json:"assets"`
		Count          int            `json:"count"`
		Reason         string         `json:"reason"`
		AvailableTypes map[string]int `json:"available_types"`
	}
	for _, tc := range []struct {
		name      string
		task      *db.Task
		input     map[string]any
		wantID    int64
		wantCause string
		wantTypes map[string]int
	}{
		{"DSL", task, map[string]any{"dsl": "domain==" + domain}, assetID, "", nil},
		{"single ID", task, map[string]any{"id": assetID}, assetID, "", nil},
		{"mixed IDs", task, map[string]any{"ids": []int64{otherID, assetID}}, assetID, "", nil},
		{"foreign ID", task, map[string]any{"id": otherID}, 0, "no_match", map[string]int{"root_domain": 1}},
		{"type miss", task, map[string]any{"dsl": "domain==" + domain, "type": "endpoint"}, 0, "no_match", map[string]int{"root_domain": 1}},
		{"filter miss at offset", task, map[string]any{"dsl": "domain==missing.invalid", "offset": 20}, 0, "no_match", map[string]int{"root_domain": 1}},
		{"page miss", task, map[string]any{"dsl": "domain==" + domain, "offset": 1}, 0, "page_empty", nil},
		{"empty inventory", empty, map[string]any{"dsl": "domain==" + domain}, 0, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tools := NewToolSet(d.Exploration(tc.task.ExplorationID), "test")
			tools.SetTaskID(tc.task.ID)
			tools.SetAssetStore(as, as.Companies())
			raw, err := json.Marshal(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tools.listAssets().Call(t.Context(), raw, nil)
			if err != nil || res.IsError {
				t.Fatalf("query: %s (%v)", res.Flatten(), err)
			}
			var got reply
			if err := json.Unmarshal([]byte(res.Flatten()), &got); err != nil {
				t.Fatal(err)
			}
			if got.Assets == nil || got.Count != len(got.Assets) || got.Reason != tc.wantCause || !maps.Equal(got.AvailableTypes, tc.wantTypes) {
				t.Fatalf("unexpected reply: %s", res.Flatten())
			}
			if tc.wantID == 0 && got.Count != 0 {
				t.Fatalf("unexpected assets: %s", res.Flatten())
			}
			if tc.wantID > 0 && (got.Count != 1 || got.Assets[0].ID != tc.wantID) {
				t.Fatalf("wanted only asset %d: %s", tc.wantID, res.Flatten())
			}
		})
	}
}

func TestListAssetsRejectsInvalidJSON(t *testing.T) {
	tools := &ToolSet{as: &db.AssetStore{}}
	tool := tools.listAssets()
	for _, input := range []string{`{"id":123,`, `{"id":123,"limit":"all"}`, `{"ids":[7,"eight"]}`, `null`} {
		res, err := tool.Call(t.Context(), json.RawMessage(input), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "JSON") {
			t.Errorf("input %q: got %s (%v)", input, res.Flatten(), err)
		}
	}
}

func TestListAssetsReportsDatabaseError(t *testing.T) {
	d := testDB(t)
	as := d.Assets()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	tools := &ToolSet{as: as, taskID: 1}
	res, err := tools.listAssets().Call(t.Context(), json.RawMessage(`{"id":1}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "资产查询失败") {
		t.Fatalf("got %s (%v)", res.Flatten(), err)
	}
}

func TestListAssetsScopeExpansionAndExternalFieldShielding(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	newTask := func(name string) *db.Task {
		t.Helper()
		tk, err := d.CreateTask(name, "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
		return tk
	}
	task, other := newTask("scope expand"), newTask("foreign owner")
	as := d.Assets()
	marker := fmt.Sprintf("shield%d", time.Now().UnixNano())
	rootDom := marker + ".invalid"

	// Foreign task owns an asset under rootDom with a sensitive task_source_summary.
	foreignSubID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{
		Domain: "vault." + rootDom,
		TaskID: other.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := as.SetTaskAssetSource(other.ID, foreignSubID, "manual", "foreign-only-note", nil); err != nil {
		t.Fatal(err)
	}

	// Current task seeds an app asset and an unrelated HTTP service.
	appID, err := as.UpsertApp(db.UpsertAppReq{
		Name:     "App-" + marker,
		BundleID: "io." + marker,
		TaskID:   task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec("DELETE FROM assets WHERE root_domain=$1 OR id IN ($2,$3)", rootDom, foreignSubID, appID)
	})

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(as, as.Companies())

	// Expand task scope via add_task_scope(kind=root_domain) -> foreignSubID becomes visible!
	scopeRaw, _ := json.Marshal(map[string]any{
		"kind":   "root_domain",
		"value":  rootDom,
		"reason": "授权根域测绘",
	})
	scopeRes, err := tools.addTaskScope().Call(t.Context(), scopeRaw, nil)
	if err != nil || scopeRes.IsError {
		t.Fatalf("add_task_scope failed: %s (%v)", scopeRes.Flatten(), err)
	}

	// insert_assets on a new subdomain triggers AddAutoScope without dropping appID,
	// and tracks only newly associated asset IDs.
	insRaw, _ := json.Marshal(map[string]any{
		"assets": []map[string]any{
			{"type": "subdomain", "domain": "api." + rootDom},
		},
	})
	insRes, err := tools.insertAssets().Call(t.Context(), insRaw, nil)
	if err != nil || insRes.IsError {
		t.Fatalf("insert_assets failed: %s (%v)", insRes.Flatten(), err)
	}
	firstNewIDs := tools.NewAssetIDs()
	if len(firstNewIDs) == 0 {
		t.Fatal("expected NewAssetIDs() to capture newly linked subdomain/root_domain")
	}

	// Re-inserting the exact same subdomain in a fresh ToolSet for the same task must report 0 new asset IDs.
	toolsRepeat := NewToolSet(d.Exploration(task.ExplorationID), "work#2")
	toolsRepeat.SetTaskID(task.ID)
	toolsRepeat.SetAssetStore(as, as.Companies())
	repRes, err := toolsRepeat.insertAssets().Call(t.Context(), insRaw, nil)
	if err != nil || repRes.IsError {
		t.Fatalf("repeat insert_assets failed: %s (%v)", repRes.Flatten(), err)
	}
	if gotRepeat := toolsRepeat.NewAssetIDs(); len(gotRepeat) != 0 {
		t.Fatalf("repeat insert_assets reported already-linked assets as new: %v", gotRepeat)
	}

	// Query list_assets: must include foreignSubID AND appID, while shielding other.ID & foreign-only-note!
	listRaw, _ := json.Marshal(map[string]any{"dsl": marker, "limit": 50})
	listRes, err := tools.listAssets().Call(t.Context(), listRaw, nil)
	if err != nil || listRes.IsError {
		t.Fatalf("list_assets failed: %s (%v)", listRes.Flatten(), err)
	}
	if strings.Contains(listRes.Flatten(), "foreign-only-note") {
		t.Fatalf("list_assets leaked foreign task_source_summary: %s", listRes.Flatten())
	}
	var parsed struct {
		Assets []db.Asset `json:"assets"`
	}
	if err := json.Unmarshal([]byte(listRes.Flatten()), &parsed); err != nil {
		t.Fatal(err)
	}
	var sawForeign, sawApp bool
	for _, a := range parsed.Assets {
		if slices.Contains(a.TaskIDs, other.ID) {
			t.Fatalf("asset #%d leaked foreign task ID %d in TaskIDs=%v", a.ID, other.ID, a.TaskIDs)
		}
		if a.ID == foreignSubID {
			sawForeign = true
			if len(a.TaskIDs) != 0 {
				t.Fatalf("scope-only asset #%d should have empty TaskIDs, got %v", a.ID, a.TaskIDs)
			}
		}
		if a.ID == appID {
			sawApp = true
			if !slices.Equal(a.TaskIDs, []int64{task.ID}) {
				t.Fatalf("owned app asset #%d TaskIDs=%v want [%d]", a.ID, a.TaskIDs, task.ID)
			}
		}
	}
	if !sawForeign || !sawApp {
		t.Fatalf("expected both scope-expanded asset (#%d=%v) and app seed (#%d=%v) in list_assets", foreignSubID, sawForeign, appID, sawApp)
	}
}
