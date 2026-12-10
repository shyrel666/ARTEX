package agent

import (
	"encoding/json"
	"fmt"
	"maps"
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
