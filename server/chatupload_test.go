package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestChatUploadLimitAlignedWithWorkspace(t *testing.T) {
	const want = int64(512 << 20)
	if maxChatUpload != want {
		t.Fatalf("maxChatUpload = %d, want %d (512 MiB)", maxChatUpload, want)
	}
	if maxChatUpload != maxWorkspaceUpload {
		t.Fatalf("maxChatUpload = %d, want aligned with maxWorkspaceUpload = %d", maxChatUpload, maxWorkspaceUpload)
	}
}

func TestChatUploadScopesAndValidation(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}}

	t.Run("staging upload and dedupe", func(t *testing.T) {
		first := postChatUpload(t, s, "/api/chat/upload?scope=staging&id=draft_alpha-1", "sample.apk", "first-payload")
		if first.Code != http.StatusOK {
			t.Fatalf("first staging upload returned %d: %s", first.Code, first.Body.String())
		}
		var resp1 struct {
			Attachments []chatAttachment `json:"attachments"`
		}
		if err := json.Unmarshal(first.Body.Bytes(), &resp1); err != nil {
			t.Fatalf("decode first response: %v", err)
		}
		if len(resp1.Attachments) != 1 {
			t.Fatalf("attachments count = %d, want 1", len(resp1.Attachments))
		}
		att := resp1.Attachments[0]
		wantAbs := filepath.Join(dataDir, "drafts", "draft_alpha-1", "uploads", "sample.apk")
		if att.Name != "sample.apk" || att.Path != "uploads/sample.apk" || att.Size != int64(len("first-payload")) || att.Abs != wantAbs {
			t.Fatalf("unexpected first attachment: %+v (want abs %q)", att, wantAbs)
		}
		gotBytes, err := os.ReadFile(wantAbs)
		if err != nil || string(gotBytes) != "first-payload" {
			t.Fatalf("uploaded file mismatch: content=%q err=%v", string(gotBytes), err)
		}

		// Re-uploading the same filename must not overwrite the previous file.
		second := postChatUpload(t, s, "/api/chat/upload?scope=staging&id=draft_alpha-1", "sample.apk", "second-payload")
		if second.Code != http.StatusOK {
			t.Fatalf("second staging upload returned %d: %s", second.Code, second.Body.String())
		}
		var resp2 struct {
			Attachments []chatAttachment `json:"attachments"`
		}
		if err := json.Unmarshal(second.Body.Bytes(), &resp2); err != nil {
			t.Fatalf("decode second response: %v", err)
		}
		if len(resp2.Attachments) != 1 || resp2.Attachments[0].Name != "sample-1.apk" {
			t.Fatalf("expected deduplicated name sample-1.apk, got %+v", resp2.Attachments)
		}
		origBytes, err := os.ReadFile(wantAbs)
		if err != nil || string(origBytes) != "first-payload" {
			t.Fatalf("original file was clobbered: content=%q err=%v", string(origBytes), err)
		}
		dedupBytes, err := os.ReadFile(resp2.Attachments[0].Abs)
		if err != nil || string(dedupBytes) != "second-payload" {
			t.Fatalf("deduplicated file mismatch: content=%q err=%v", string(dedupBytes), err)
		}
	})

	t.Run("session upload", func(t *testing.T) {
		rec := postChatUpload(t, s, "/api/chat/upload?scope=session&id=conv_42", "notes.txt", "hello-session")
		if rec.Code != http.StatusOK {
			t.Fatalf("session upload returned %d: %s", rec.Code, rec.Body.String())
		}
		wantAbs := filepath.Join(dataDir, "sessions", "conv_42", "uploads", "notes.txt")
		gotBytes, err := os.ReadFile(wantAbs)
		if err != nil || string(gotBytes) != "hello-session" {
			t.Fatalf("session file mismatch: content=%q err=%v", string(gotBytes), err)
		}
	})

	t.Run("validation rejects invalid scope id and missing file", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			url  string
		}{
			{name: "bad scope", url: "/api/chat/upload?scope=other&id=valid_1"},
			{name: "traversal id", url: "/api/chat/upload?scope=staging&id=../escape"},
			{name: "dot id", url: "/api/chat/upload?scope=staging&id=bad.name"},
			{name: "empty id", url: "/api/chat/upload?scope=staging&id="},
		} {
			rec := postChatUpload(t, s, tc.url, "a.bin", "x")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s returned %d, want 400: %s", tc.name, rec.Code, rec.Body.String())
			}
		}

		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		if err := mw.WriteField("other", "value"); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=no_file_1", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rec := httptest.NewRecorder()
		s.chatUpload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("missing file field returned %d, want 400: %s", rec.Code, rec.Body.String())
		}
	})
}

// repeatingLineReader streams synthetic line-delimited multipart preamble data
// without allocating large buffers or spilling temporary files to disk.
type repeatingLineReader struct {
	remaining int64
	readTotal int64
	line      []byte
	offset    int
}

func newRepeatingLineReader(total int64) *repeatingLineReader {
	line := bytes.Repeat([]byte("a"), 4095)
	line = append(line, '\n')
	return &repeatingLineReader{
		remaining: total,
		line:      line,
	}
}

func (r *repeatingLineReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	written := 0
	for written < len(p) {
		n := copy(p[written:], r.line[r.offset:])
		written += n
		r.offset = (r.offset + n) % len(r.line)
	}
	r.remaining -= int64(written)
	r.readTotal += int64(written)
	return written, nil
}

func TestChatUploadRejectsBodyOverLimit(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	stream := newRepeatingLineReader(maxChatUpload + 64*1024)

	req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=staging&id=oversize_1", stream)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=artex-oversize-boundary")
	rec := httptest.NewRecorder()

	s.chatUpload(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversize upload returned %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "http: request body too large") {
		t.Fatalf("expected request body too large error, got: %s", rec.Body.String())
	}
	// Must pass the legacy 128 MiB threshold and stop at the 512 MiB cap.
	if stream.readTotal <= 128<<20 {
		t.Fatalf("stream stopped at %d bytes, appears still capped at legacy 128 MiB", stream.readTotal)
	}
	if stream.readTotal < maxChatUpload || stream.readTotal > maxChatUpload+64*1024 {
		t.Fatalf("stream read %d bytes, expected cutoff at maxChatUpload (%d)", stream.readTotal, maxChatUpload)
	}
}

func postChatUpload(t *testing.T, s *Server, target, filename, content string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := io.WriteString(part, content); err != nil {
		t.Fatalf("write form file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.chatUpload(rec, req)
	return rec
}

func TestChatUploadConcurrentSameFilenameNo500(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}}

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	names := make(chan string, workers)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			payload := fmt.Sprintf("payload-%02d", idx)
			rec := postChatUpload(t, s, "/api/chat/upload?scope=staging&id=concurrent_same_1", "dup.txt", payload)
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("worker %d status=%d body=%s", idx, rec.Code, rec.Body.String())
				return
			}
			var resp struct {
				Attachments []chatAttachment `json:"attachments"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || len(resp.Attachments) != 1 {
				errs <- fmt.Errorf("worker %d bad response: %s (err=%v)", idx, rec.Body.String(), err)
				return
			}
			got, err := os.ReadFile(resp.Attachments[0].Abs)
			if err != nil || string(got) != payload {
				errs <- fmt.Errorf("worker %d content mismatch: got=%q want=%q err=%v", idx, got, payload, err)
				return
			}
			names <- resp.Attachments[0].Name
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	close(names)

	for err := range errs {
		t.Fatal(err)
	}
	seen := make(map[string]bool, workers)
	for name := range names {
		if seen[name] {
			t.Fatalf("duplicate filename returned to concurrent uploaders: %q", name)
		}
		seen[name] = true
	}
	if len(seen) != workers {
		t.Fatalf("unique filenames = %d, want %d", len(seen), workers)
	}
}
