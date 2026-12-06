package server

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func TestDecodeStrMapJSONNull(t *testing.T) {
	m := decodeStrMap(json.RawMessage("null"))
	if m == nil {
		t.Fatal("JSON null must decode to an empty writable map, not nil")
	}
	m["NODE_EXTRA_CA_CERTS"] = "/tmp/ca.pem"
	if m["NODE_EXTRA_CA_CERTS"] != "/tmp/ca.pem" {
		t.Fatal("decoded map must be writable")
	}

	if empty := decodeStrMap(nil); empty == nil {
		t.Fatal("nil input must decode to an empty map")
	}
	if got := decodeStrMap(json.RawMessage(`{"FOO":"bar"}`)); got["FOO"] != "bar" {
		t.Fatalf("got %#v, want FOO=bar", got)
	}
	if invalid := decodeStrMap(json.RawMessage(`["not","an","object"]`)); invalid == nil {
		t.Fatal("invalid JSON must decode to an empty map")
	}
}

func TestUniqueUploadPath_Hardening(t *testing.T) {
	t.Run("suffixes collisions", func(t *testing.T) {
		dir := t.TempDir()
		for _, n := range []string{"note.txt", "note-1.txt"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := uniqueUploadPath(dir, "note.txt")
		if err != nil {
			t.Fatalf("uniqueUploadPath: %v", err)
		}
		want := filepath.Join(dir, "note-2.txt")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("returns error on invalid filename without spinning", func(t *testing.T) {
		dir := t.TempDir()
		badNames := []string{"bad\x00name.txt"}
		if runtime.GOOS == "windows" {
			badNames = append(badNames, "bad<name>.txt")
		}
		for _, bad := range badNames {
			if got, err := uniqueUploadPath(dir, bad); err == nil {
				t.Fatalf("uniqueUploadPath(%q) = %q, nil; want error", bad, got)
			}
		}
	})

	t.Run("stops at maxTries cap", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "dup.txt"), []byte("0"), 0o600); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 3; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("dup-%d.txt", i)), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := uniqueUploadPathLimit(dir, "dup.txt", 3); err == nil {
			t.Fatalf("uniqueUploadPathLimit = %q, nil; want cap error", got)
		}
	})

	t.Run("does not treat dangling symlink as free", func(t *testing.T) {
		dir := t.TempDir()
		link := filepath.Join(dir, "link.txt")
		if err := os.Symlink(filepath.Join(dir, "missing-target.txt"), link); err != nil {
			t.Skipf("symlink unavailable in this environment: %v", err)
		}
		got, err := uniqueUploadPath(dir, "link.txt")
		if err != nil {
			t.Fatalf("uniqueUploadPath: %v", err)
		}
		want := filepath.Join(dir, "link-1.txt")
		if got != want {
			t.Fatalf("got %q, want %q (must skip dangling symlink)", got, want)
		}
	})
}

func TestConvMessageLimit(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 200},
		{"abc", 200},
		{"0", 200},
		{"-5", 200},
		{"50", 50},
		{"200", 200},
		{"9999999", 200},
	}
	for _, tc := range cases {
		if got := convMessageLimit(tc.raw, 200, 200); got != tc.want {
			t.Fatalf("convMessageLimit(%q, 200, 200) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

type authPassDriver struct{}
type authPassConn struct{ hash string }
type authPassRows struct {
	hash string
	done bool
}

var (
	registerAuthPassDriverOnce sync.Once
	authPassTestHash           string
)

func (authPassDriver) Open(string) (driver.Conn, error) {
	return authPassConn{hash: authPassTestHash}, nil
}
func (authPassConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (authPassConn) Close() error                        { return nil }
func (authPassConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c authPassConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	return &authPassRows{hash: c.hash}, nil
}

func (r *authPassRows) Columns() []string { return []string{"value"} }
func (r *authPassRows) Close() error      { return nil }
func (r *authPassRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.hash
	return nil
}

func TestAuthChangePasswordWrongOldReturns403(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("oldpassword1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authPassTestHash = string(hash)
	registerAuthPassDriverOnce.Do(func() {
		sql.Register("artex_test_auth_pass", authPassDriver{})
	})
	raw, err := sql.Open("artex_test_auth_pass", "")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		m:      &Manager{pg: &db.DB{DB: raw}},
		jwtKey: key,
	}
	body := bytes.NewBufferString(`{"old_password":"wrongpassword","new_password":"newpassword123"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/change-password", body)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.authChangePassword(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 Forbidden (body=%s)", rec.Code, rec.Body.String())
	}
}
