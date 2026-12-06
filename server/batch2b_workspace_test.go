package server

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceDeniesSensitiveInternalPaths(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		"traffic/_ca/mitmproxy-ca.pem",
		"traffic/_index/index.sqlite",
		"traffic/_blobs/aa/blob.bin",
		"traffic/_delete_staging/s1/journal.json",
		"traffic/example.com/ok.txt",
		"archives/1/journal.json",
		"tasks/1/note.txt",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("secret-data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{dir: dir}}

	deniedReads := []string{
		"traffic/_ca/mitmproxy-ca.pem",
		`TRAFFIC\_CA\mitmproxy-ca.pem`,
		"traffic/_ca./mitmproxy-ca.pem",
		"traffic/_ca /mitmproxy-ca.pem",
		"traffic/_index/index.sqlite",
		`traffic\_INDEX\index.sqlite`,
		"traffic/_blobs/aa/blob.bin",
		"traffic/_delete_staging/s1/journal.json",
		"archives/1/journal.json",
		`ARCHIVES\1\journal.json`,
		"archives./1/journal.json",
	}
	for _, p := range deniedReads {
		t.Run("read/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.wsRead(w, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(p), nil))
			if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
				t.Fatalf("wsRead(%q) status = %d, want 400/403 (body=%s)", p, w.Code, w.Body.String())
			}
		})
		t.Run("download/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.wsDownload(w, httptest.NewRequest(http.MethodGet, "/api/workspace/download?path="+url.QueryEscape(p), nil))
			if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
				t.Fatalf("wsDownload(%q) status = %d, want 400/403 (body=%s)", p, w.Code, w.Body.String())
			}
		})
	}

	// Write, mkdir, upload into denied prefixes must fail.
	for _, p := range []string{"traffic/_ca/x", `ARCHIVES\x`, "traffic/_index/x", "traffic/_blobs/x"} {
		w := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"path": p, "content": "evil"})
		s.wsWrite(w, httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(body)))
		if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
			t.Fatalf("wsWrite(%q) status = %d, want 400/403", p, w.Code)
		}

		w = httptest.NewRecorder()
		mbody, _ := json.Marshal(map[string]string{"path": p})
		s.wsMkdir(w, httptest.NewRequest(http.MethodPost, "/api/workspace/mkdir", bytes.NewReader(mbody)))
		if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
			t.Fatalf("wsMkdir(%q) status = %d, want 400/403", p, w.Code)
		}
	}

	// Upload attempting to target denied directory directly or by filename inside traffic/.
	makeUploadReq := func(targetDir, fileName string) *http.Request {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		part, _ := mw.CreateFormFile("file", fileName)
		_, _ = io.WriteString(part, "payload")
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/workspace/upload?path="+url.QueryEscape(targetDir), &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return req
	}
	w := httptest.NewRecorder()
	s.wsUpload(w, makeUploadReq("archives", "evil.txt"))
	if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
		t.Fatalf("wsUpload(archives) status = %d, want 400/403", w.Code)
	}

	// Deleting denied dir OR its parent "traffic" must be refused and leave files intact.
	for _, p := range []string{"traffic/_ca", "archives", "traffic", "TRAFFIC", `traffic\_index`} {
		w := httptest.NewRecorder()
		s.wsDelete(w, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(p), nil))
		if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
			t.Fatalf("wsDelete(%q) status = %d, want 400/403 (body=%s)", p, w.Code, w.Body.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "traffic", "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Fatalf("CA key disappeared after denied deletes: %v", err)
	}

	// Listing root hides "archives"; listing "traffic" hides internal dirs while keeping example.com.
	w = httptest.NewRecorder()
	s.wsList(w, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=", nil))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"archives"`) {
		t.Fatalf("root wsList should hide archives, code=%d body=%s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.wsList(w, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=traffic", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("traffic wsList code=%d body=%s", w.Code, w.Body.String())
	}
	for _, hidden := range []string{`"_ca"`, `"_index"`, `"_blobs"`, `"_delete_staging"`} {
		if strings.Contains(w.Body.String(), hidden) {
			t.Fatalf("traffic wsList exposed %s: %s", hidden, w.Body.String())
		}
	}
	if !strings.Contains(w.Body.String(), `"example.com"`) {
		t.Fatalf("traffic wsList should keep normal host dir example.com: %s", w.Body.String())
	}

	// Upload attempting to overwrite a denied entry name directly under traffic/ must also fail.
	w = httptest.NewRecorder()
	s.wsUpload(w, makeUploadReq("traffic", "_ca"))
	if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
		t.Fatalf("wsUpload(traffic/_ca) status = %d, want 400/403", w.Code)
	}

	// Regular allowed file still reads fine.
	w = httptest.NewRecorder()
	s.wsRead(w, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=tasks/1/note.txt", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("allowed read returned %d: %s", w.Code, w.Body.String())
	}
}

func TestWorkspaceRejectsWindowsTrailingDotAndSpaceSegments(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{
		"traffic/_ca/mitmproxy-ca.pem",
		"traffic/_index/index.sqlite",
		"traffic/_blobs/aa/blob.bin",
		"traffic/example.com/ok.txt",
		"reports/keep.txt",
	} {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("protected"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: &Manager{dir: dir}}

	ambiguous := []string{
		"traffic/...",
		`traffic\...`,
		"traffic/.. ",
		"traffic/. ",
		"traffic/   ",
		"traffic/.",
		"traffic.",
		"traffic ",
		"traffic/_ca.",
		"traffic/_ca ",
		"traffic/_blobs.",
		"archives.",
		"archives ",
		"reports/keep.txt.",
		"reports/keep.txt ",
		"reports/...",
		"...",
		"   ",
	}
	for _, p := range ambiguous {
		t.Run("delete/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.wsDelete(w, httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(p), nil))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("wsDelete(%q) status = %d, want 400 (body=%s)", p, w.Code, w.Body.String())
			}
		})
		t.Run("read/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.wsRead(w, httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(p), nil))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("wsRead(%q) status = %d, want 400 (body=%s)", p, w.Code, w.Body.String())
			}
		})
		t.Run("write/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			body, _ := json.Marshal(map[string]string{"path": p, "content": "x"})
			s.wsWrite(w, httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(body)))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("wsWrite(%q) status = %d, want 400 (body=%s)", p, w.Code, w.Body.String())
			}
		})
		t.Run("mkdir/"+p, func(t *testing.T) {
			w := httptest.NewRecorder()
			body, _ := json.Marshal(map[string]string{"path": p})
			s.wsMkdir(w, httptest.NewRequest(http.MethodPost, "/api/workspace/mkdir", bytes.NewReader(body)))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("wsMkdir(%q) status = %d, want 400 (body=%s)", p, w.Code, w.Body.String())
			}
		})
	}

	// Upload with trailing dot/space filename into traffic/ or reports/ must be rejected.
	for _, tc := range []struct {
		dir, file string
	}{
		{"traffic", "_ca."},
		{"traffic", "_ca "},
		{"traffic", "..."},
		{"reports", "evil."},
		{"reports", "evil "},
	} {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		part, _ := mw.CreateFormFile("file", tc.file)
		_, _ = io.WriteString(part, "payload")
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/workspace/upload?path="+url.QueryEscape(tc.dir), &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		w := httptest.NewRecorder()
		s.wsUpload(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("wsUpload(%q, %q) status = %d, want 400 (body=%s)", tc.dir, tc.file, w.Code, w.Body.String())
		}
	}

	// Verify nothing under traffic/ or reports/ was deleted.
	for _, rel := range []string{
		"traffic/_ca/mitmproxy-ca.pem",
		"traffic/_index/index.sqlite",
		"traffic/_blobs/aa/blob.bin",
		"traffic/example.com/ok.txt",
		"reports/keep.txt",
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("protected file %s vanished: %v", rel, err)
		}
	}
}

func TestWorkspaceRejectsNonRegularFileModes(t *testing.T) {
	if !isRegularWorkspaceMode(0o644) {
		t.Fatal("plain regular file mode should be accepted")
	}
	for _, m := range []fs.FileMode{
		fs.ModeNamedPipe,
		fs.ModeSocket,
		fs.ModeDevice,
		fs.ModeCharDevice,
		fs.ModeIrregular,
		fs.ModeSymlink,
		fs.ModeDir,
	} {
		if isRegularWorkspaceMode(m | 0o600) {
			t.Fatalf("non-regular mode %v should be rejected", m)
		}
	}
}
