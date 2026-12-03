// Package pgtest provides isolated PostgreSQL schemas for integration tests.
package pgtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// IsolatedSchema creates an empty schema and returns a DSN that selects only
// that schema on every connection. The schema is dropped after the test.
func IsolatedSchema(t testing.TB, dsn string) (scopedDSN, schema string) {
	t.Helper()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture configuration")
	}
	t.Cleanup(func() {
		if err := admin.Close(); err != nil {
			t.Error("could not close PostgreSQL schema fixture")
		}
	})
	// Driver errors can contain the full DSN, including passwords and options.
	if err := admin.PingContext(t.Context()); err != nil {
		var invalid *pgconn.ParseConfigError
		if errors.As(err, &invalid) {
			t.Fatal("invalid PostgreSQL fixture configuration")
		}
		t.Skip("PostgreSQL fixture connection unavailable")
	}

	schema = "artex_test_" + strings.ToLower(rand.Text())
	scopedDSN = dsn + " search_path=" + schema
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal("invalid PostgreSQL fixture URL")
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		scopedDSN = u.String()
	}
	ident := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+ident); err != nil {
		t.Fatal("could not create PostgreSQL fixture schema")
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+ident+" CASCADE"); err != nil {
			t.Error("could not drop PostgreSQL fixture schema")
		}
	})
	// Verify the effective path before callers run migrations or seed any rows.
	probe, err := sql.Open("pgx", scopedDSN)
	if err != nil {
		t.Fatal("invalid PostgreSQL fixture schema configuration")
	}
	defer probe.Close()
	var isolated bool
	if err := probe.QueryRowContext(t.Context(), "SELECT current_schemas(false) = ARRAY[$1]::name[]", schema).Scan(&isolated); err != nil || !isolated {
		t.Fatal("PostgreSQL connection is outside its fixture schema")
	}
	return scopedDSN, schema
}
