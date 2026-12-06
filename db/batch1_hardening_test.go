package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuildDSLWhere_TopLevelORParenthesized(t *testing.T) {
	node, err := ParseDSL(`domain=a.example.com OR domain=b.example.com`)
	if err != nil {
		t.Fatalf("ParseDSL: %v", err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatalf("buildDSLWhere: %v", err)
	}
	if len(args) != 2 {
		t.Fatalf("args len = %d, want 2", len(args))
	}
	if !strings.HasPrefix(where, "((") || !strings.HasSuffix(where, "))") {
		t.Fatalf("top-level OR must be wrapped in outer parentheses so trailing AND clauses bind outside OR; got %q", where)
	}
}

func TestParseDSL_LengthAndDepthLimits(t *testing.T) {
	// Exactly at max depth (32) must succeed.
	okExpr := strings.Repeat("(", 32) + "domain=a.com" + strings.Repeat(")", 32)
	if _, err := ParseDSL(okExpr); err != nil {
		t.Fatalf("depth 32 should succeed, got: %v", err)
	}
	// Above max depth (33) must fail.
	deepExpr := strings.Repeat("(", 33) + "domain=a.com" + strings.Repeat(")", 33)
	if _, err := ParseDSL(deepExpr); err == nil {
		t.Fatal("depth 33 should fail with nesting error, got nil")
	}
	// Above max length (4096 bytes) must fail.
	longExpr := "domain=" + strings.Repeat("a", 4096)
	if _, err := ParseDSL(longExpr); err == nil {
		t.Fatal("query longer than 4096 bytes should fail, got nil")
	}
	// Whitespace-only query longer than 4096 bytes must ALSO fail (checked before TrimSpace).
	longSpaces := strings.Repeat(" ", dslMaxLen+1)
	if _, err := ParseDSL(longSpaces); err == nil {
		t.Fatal("whitespace-only query longer than 4096 bytes should fail before TrimSpace, got nil")
	}
}

func TestGetByIDsInScope_IDsLimit(t *testing.T) {
	store := &AssetStore{}
	ids := make([]int64, MaxAssetLookupIDs+1)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	if _, err := store.GetByIDsInScope(1, ids); err == nil {
		t.Fatalf("GetByIDsInScope with %d ids should fail, got nil", len(ids))
	}
	if _, err := store.GetByIDsInScope(0, ids); err == nil {
		t.Fatalf("GetByIDsInScope(taskID=0) with %d ids should fail, got nil", len(ids))
	}
}

func TestBuildDSLWhere_ExcludeHandlesNULL(t *testing.T) {
	cases := []struct {
		dsl  string
		want string
	}{
		{"domain!=internal", "(domain IS NULL OR domain NOT ILIKE $1)"},
		{"port!=80", "port IS DISTINCT FROM $1"},
		{"company_id!=7", "company_id IS DISTINCT FROM $1"},
		{"task_id!=9", "NOT ($1 = ANY(task_ids))"},
	}
	for _, tc := range cases {
		t.Run(tc.dsl, func(t *testing.T) {
			node, err := ParseDSL(tc.dsl)
			if err != nil {
				t.Fatalf("ParseDSL(%q): %v", tc.dsl, err)
			}
			got, _, err := buildDSLWhere(node)
			if err != nil {
				t.Fatalf("buildDSLWhere(%q): %v", tc.dsl, err)
			}
			if got != tc.want {
				t.Fatalf("buildDSLWhere(%q) = %q, want %q", tc.dsl, got, tc.want)
			}
		})
	}

	for _, bad := range []string{"task_id>1", "company_id>1"} {
		node, err := ParseDSL(bad)
		if err != nil {
			t.Fatalf("ParseDSL(%q): %v", bad, err)
		}
		if _, _, err := buildDSLWhere(node); err == nil {
			t.Fatalf("buildDSLWhere(%q) succeeded, want unsupported operator error", bad)
		}
	}
}

func TestMarshalStringArray_EscapesBackslashes(t *testing.T) {
	cases := []struct {
		name  string
		items []string
		want  string
	}{
		{"trailing backslash", []string{`foo\`}, `{"foo\\"}`},
		{"backslash before quote", []string{`a\"b`}, `{"a\\\"b"}`},
		{"windows path", []string{`C:\temp\a`, `plain`}, `{"C:\\temp\\a","plain"}`},
		{"plain quotes", []string{`say "hi"`}, `{"say \"hi\""}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := marshalStringArray(tc.items); got != tc.want {
				t.Fatalf("marshalStringArray(%q) = %q, want %q", tc.items, got, tc.want)
			}
		})
	}
}

type midStreamErrDriver struct{}
type midStreamErrConn struct{}
type midStreamErrRows struct{ n int }

func (midStreamErrDriver) Open(string) (driver.Conn, error)  { return midStreamErrConn{}, nil }
func (midStreamErrConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (midStreamErrConn) Close() error                        { return nil }
func (midStreamErrConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (midStreamErrConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &midStreamErrRows{}, nil
}

func (r *midStreamErrRows) Columns() []string {
	return []string{"id", "created_at", "level", "tag", "text"}
}
func (r *midStreamErrRows) Close() error { return nil }
func (r *midStreamErrRows) Next(dest []driver.Value) error {
	if r.n == 0 {
		r.n++
		dest[0] = int64(1)
		dest[1] = time.Now()
		dest[2] = "info"
		dest[3] = "test"
		dest[4] = "first row"
		return nil
	}
	if r.n == 1 {
		r.n++
		return errors.New("simulated mid-stream connection drop")
	}
	return io.EOF
}

var registerMidStreamErrDriverOnce sync.Once

func TestLogsMethodsReturnRowsErr(t *testing.T) {
	registerMidStreamErrDriverOnce.Do(func() {
		sql.Register("artex_test_mid_stream_err", midStreamErrDriver{})
	})
	raw, err := sql.Open("artex_test_mid_stream_err", "")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	d := &DB{DB: raw}

	if _, err := d.RecentLogsContext(context.Background(), 10); err == nil {
		t.Fatal("RecentLogsContext returned nil error on mid-stream rows.Next failure")
	}
	if _, err := d.ListLogsBefore(100, 10); err == nil {
		t.Fatal("ListLogsBefore returned nil error on mid-stream rows.Next failure")
	}
}
