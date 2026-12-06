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
)

func normalizeWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func TestSchemaContainsBatch2APerformanceIndexes(t *testing.T) {
	normSchema := normalizeWS(schemaSQL)
	for _, want := range []string{
		"CREATE INDEX IF NOT EXISTS idx_ts_icp ON task_scope(value) WHERE kind = 'icp'",
		"CREATE INDEX IF NOT EXISTS idx_activity_tool_result_lookup ON activity (tool_use_id) INCLUDE (is_error) WHERE kind = 'tool_result'",
	} {
		if !strings.Contains(normSchema, want) {
			t.Fatalf("schema.sql missing expected index DDL %q", want)
		}
	}
	normUsage := normalizeWS(llmUsageSchema)
	for _, want := range []string{
		"CREATE INDEX IF NOT EXISTS idx_llm_usage_ts ON llm_usage(ts)",
		"CREATE INDEX IF NOT EXISTS idx_llm_usage_task_model_tokens ON llm_usage ((COALESCE(task_id, '')), model) INCLUDE (task_id, input_tokens, output_tokens, cache_read, cache_write)",
	} {
		if !strings.Contains(normUsage, want) {
			t.Fatalf("llmUsageSchema missing expected index DDL %q", want)
		}
	}
}

type scriptQuery struct {
	sql  string
	args []driver.NamedValue
}

type batchTestDriver struct{}
type batchTestConn struct {
	mu      *sync.Mutex
	queries *[]scriptQuery
	handler func(q string, args []driver.NamedValue) (driver.Rows, error)
}

var (
	batchDriverOnce    sync.Once
	batchDriverMu      sync.Mutex
	batchDriverHandler func(q string, args []driver.NamedValue) (driver.Rows, error)
	batchDriverQueries []scriptQuery
)

func (batchTestDriver) Open(string) (driver.Conn, error) {
	return &batchTestConn{
		mu:      &batchDriverMu,
		queries: &batchDriverQueries,
		handler: batchDriverHandler,
	}, nil
}

func (c *batchTestConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *batchTestConn) Close() error                        { return nil }
func (c *batchTestConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *batchTestConn) CheckNamedValue(*driver.NamedValue) error {
	return nil
}
func (c *batchTestConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.mu.Lock()
	copied := append([]driver.NamedValue(nil), args...)
	*c.queries = append(*c.queries, scriptQuery{sql: query, args: copied})
	h := c.handler
	c.mu.Unlock()
	return h(query, copied)
}

type sliceRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *sliceRows) Columns() []string { return r.cols }
func (r *sliceRows) Close() error      { return nil }
func (r *sliceRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func openBatchMockDB(t *testing.T, handler func(q string, args []driver.NamedValue) (driver.Rows, error)) (*DB, func() []scriptQuery) {
	t.Helper()
	batchDriverOnce.Do(func() {
		sql.Register("artex_test_batch2a", batchTestDriver{})
	})
	batchDriverMu.Lock()
	batchDriverQueries = nil
	batchDriverHandler = handler
	batchDriverMu.Unlock()

	raw, err := sql.Open("artex_test_batch2a", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return &DB{DB: raw}, func() []scriptQuery {
		batchDriverMu.Lock()
		defer batchDriverMu.Unlock()
		return append([]scriptQuery(nil), batchDriverQueries...)
	}
}

func TestBuildCoverageGraph_BatchesRootAndCompanyLookups(t *testing.T) {
	d, recorded := openBatchMockDB(t, func(q string, args []driver.NamedValue) (driver.Rows, error) {
		switch {
		case strings.Contains(q, "FROM assets a JOIN target t"):
			return &sliceRows{
				cols: []string{"id", "type", "company_id", "domain", "root_domain", "ip", "url", "port", "service_type", "app_name", "page_title", "status_code", "tested"},
				data: [][]driver.Value{
					{int64(1), "subdomain", int64(10), "x.a.example", "a.example", "", "", int64(0), "", "", "", int64(0), true},
					{int64(2), "subdomain", int64(10), "y.b.example", "b.example", "", "", int64(0), "", "", "", int64(0), false},
					{int64(3), "subdomain", int64(20), "z.c.example", "c.example", "", "", int64(0), "", "", "", int64(0), false},
				},
			}, nil
		case strings.Contains(q, "FROM assets") && strings.Contains(q, "ANY($1::text[])"):
			return &sliceRows{
				cols: []string{"domain", "id", "company_id"},
				data: [][]driver.Value{
					{"a.example", int64(101), int64(10)},
					{"b.example", int64(102), int64(30)}, // adds company 30 discovered via root
				},
			}, nil
		case strings.Contains(q, "FROM assets") && strings.Contains(q, "domain=$1"):
			return &sliceRows{
				cols: []string{"id", "company_id"},
				data: [][]driver.Value{{int64(101), int64(10)}},
			}, nil
		case strings.Contains(q, "FROM companies") && strings.Contains(q, "ANY($1::bigint[])"):
			return &sliceRows{
				cols: []string{"id", "name"},
				data: [][]driver.Value{
					{int64(10), "Acme"},
					{int64(20), "Beta"},
					{int64(30), "Gamma"},
				},
			}, nil
		case strings.Contains(q, "FROM companies") && strings.Contains(q, "id=$1"):
			return &sliceRows{
				cols: []string{"name"},
				data: [][]driver.Value{{"Acme"}},
			}, nil
		default:
			return nil, errors.New("unexpected query: " + q)
		}
	})

	store := &AssetStore{db: d}
	g, err := store.BuildCoverageGraph(7, 0)
	if err != nil {
		t.Fatalf("BuildCoverageGraph: %v", err)
	}
	qs := recorded()
	if len(qs) != 3 {
		t.Fatalf("executed %d SQL queries, want 3 (1 main + 1 batch roots + 1 batch companies)", len(qs))
	}
	if len(g.Nodes) != 9 { // 3 subdomains + 2 real roots + 1 synthetic root (c.example) + 3 companies
		t.Fatalf("nodes = %d, want 9", len(g.Nodes))
	}
	// Verify synthetic placeholder created for missing c.example
	foundSynthetic := false
	for _, n := range g.Nodes {
		if n.Key == "r:c.example" && n.Kind == "root_domain" && n.AssetID == 0 {
			foundSynthetic = true
		}
	}
	if !foundSynthetic {
		t.Fatalf("missing synthetic root node r:c.example in %+v", g.Nodes)
	}
}

func TestTaskArchiveBlocker_SingleTaskQuery(t *testing.T) {
	var nextVal driver.Value
	d, recorded := openBatchMockDB(t, func(q string, args []driver.NamedValue) (driver.Rows, error) {
		norm := normalizeWS(q)
		if !strings.Contains(norm, "WHERE (pending.id IS NULL OR pending.state NOT IN ('archive_queued','archiving')) AND relation.source_task_id=$1") {
			t.Errorf("unexpected blocker SQL (must parenthesize OR and filter by source_task_id): %s", norm)
		}
		if strings.Contains(norm, "GROUP BY") {
			t.Errorf("single-task blocker must not GROUP BY all source tasks: %s", norm)
		}
		return &sliceRows{
			cols: []string{"min"},
			data: [][]driver.Value{{nextVal}},
		}, nil
	})

	// taskID <= 0 short-circuits with zero queries.
	got, err := d.TaskArchiveBlocker(0)
	if err != nil || got != 0 {
		t.Fatalf("TaskArchiveBlocker(0) = (%d, %v), want (0, nil)", got, err)
	}
	if len(recorded()) != 0 {
		t.Fatalf("expected 0 queries for taskID=0, got %d", len(recorded()))
	}

	// NULL MIN(child.id) returns 0.
	nextVal = nil
	got, err = d.TaskArchiveBlocker(42)
	if err != nil || got != 0 {
		t.Fatalf("TaskArchiveBlocker(42) on NULL = (%d, %v), want (0, nil)", got, err)
	}

	// Non-null dependent id returns that id with arg 42.
	nextVal = int64(99)
	got, err = d.TaskArchiveBlocker(42)
	if err != nil || got != 99 {
		t.Fatalf("TaskArchiveBlocker(42) = (%d, %v), want (99, nil)", got, err)
	}
	qs := recorded()
	if len(qs) != 2 || len(qs[1].args) != 1 || qs[1].args[0].Value != int64(42) {
		t.Fatalf("unexpected queries: %+v", qs)
	}
}
