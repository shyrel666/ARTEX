package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkspaceFileLifecycle(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}, jwtKey: []byte("workspace test signing key")}
	jwt, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	request := func(method, path, contentType string, body io.Reader, wantCode int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/workspace"+path, body)
		r.Header.Set("Authorization", "Bearer "+jwt)
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != wantCode {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, wantCode, w.Body.String())
		}
		return w
	}

	request(http.MethodPost, "/mkdir", "application/json", strings.NewReader(`{"path":"reports"}`), http.StatusOK)
	var upload bytes.Buffer
	multipartWriter := multipart.NewWriter(&upload)
	part, err := multipartWriter.CreateFormFile("file", "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(part, "original"); err != nil {
		t.Fatal(err)
	}
	if err := multipartWriter.Close(); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, "/upload?path=reports", multipartWriter.FormDataContentType(), &upload, http.StatusOK)
	read := request(http.MethodGet, "/read?path=reports/notes.txt", "", nil, http.StatusOK)
	if !strings.Contains(read.Body.String(), `"content":"original"`) {
		t.Fatalf("unexpected uploaded file: %s", read.Body.String())
	}
	request(http.MethodPost, "/write", "application/json", strings.NewReader(`{"path":"reports/notes.txt","content":"updated"}`), http.StatusOK)
	list := request(http.MethodGet, "/list?path=reports", "", nil, http.StatusOK)
	if !strings.Contains(list.Body.String(), `"path":"reports/notes.txt"`) {
		t.Fatalf("unexpected workspace listing: %s", list.Body.String())
	}
	download := request(http.MethodGet, "/download?path=reports/notes.txt", "", nil, http.StatusOK)
	if download.Body.String() != "updated" || !strings.Contains(download.Header().Get("Content-Disposition"), `filename="notes.txt"`) {
		t.Fatalf("unexpected download: %q, %v", download.Body.String(), download.Header())
	}
	request(http.MethodDelete, "/delete?path=", "", nil, http.StatusBadRequest)
	request(http.MethodDelete, "/delete?path=reports", "", nil, http.StatusOK)
	request(http.MethodGet, "/read?path=reports/notes.txt", "", nil, http.StatusNotFound)
}

func TestWorkspaceRootRejectsOutsideLink(t *testing.T) {
	workspace := t.TempDir()
	outside := filepath.Join(t.TempDir(), "fixture.txt")
	if err := os.WriteFile(outside, []byte("outside fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "link.txt")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create workspace symlink: %v", err)
		}
		t.Fatal(err)
	}
	s := &Server{m: &Manager{dir: workspace}}
	w := httptest.NewRecorder()
	s.wsRead(w, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=link.txt", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("linked file outside the workspace returned %d, want 404", w.Code)
	}
}
