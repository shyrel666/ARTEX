package server

import (
	"bytes"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir). All filesystem operations use a root handle to
// keep links and path changes inside the workspace. All routes require auth.

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

var workspaceDeniedPrefixes = []string{
	"traffic/_ca",
	"traffic/_index",
	"traffic/_blobs",
	"traffic/_delete_staging",
	"archives",
}

// workspaceNormalizeRel parses a workspace-relative path into a single canonical
// slash-separated relative path (preserving original segment case for OS calls,
// or "." for the workspace root). Both policy checks and filesystem operations
// MUST operate on this exact normalized path.
//
// It rejects NUL bytes, volume/UNC prefixes, traversal segments (".."), non-local
// paths, and any path segment altered by stripping trailing '.' or ' ' (which
// Windows NTFS silently strips, turning e.g. "traffic/..." into "traffic" or
// "traffic/_ca." into "traffic/_ca").
func workspaceNormalizeRel(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) {
		return "", false
	}
	s := strings.ReplaceAll(raw, "\\", "/")
	if filepath.VolumeName(raw) != "" || filepath.VolumeName(filepath.FromSlash(s)) != "" {
		return "", false
	}
	s = strings.TrimLeft(s, "/")
	if s == "" || s == "." {
		return ".", true
	}
	segs := strings.Split(s, "/")
	out := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if seg == ".." {
			return "", false
		}
		if trimmed := strings.TrimRight(seg, ". "); trimmed == "" || trimmed != seg {
			return "", false
		}
		out = append(out, seg)
	}
	if len(out) == 0 {
		return ".", true
	}
	rel := strings.Join(out, "/")
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", false
	}
	return rel, true
}

// workspaceCanonicalRel normalizes a workspace-relative path for case-insensitive
// policy checks using the exact same segment validation as workspacePath.
func workspaceCanonicalRel(rel string) (string, bool) {
	norm, ok := workspaceNormalizeRel(rel)
	if !ok {
		return "", false
	}
	return strings.ToLower(norm), true
}

// workspacePathDenied reports whether rel is invalid or lands inside a
// platform-internal subtree that the workspace file manager must never expose
// or mutate.
func workspacePathDenied(rel string) bool {
	canon, ok := workspaceCanonicalRel(rel)
	if !ok {
		return true
	}
	for _, prefix := range workspaceDeniedPrefixes {
		if canon == prefix || strings.HasPrefix(canon, prefix+"/") {
			return true
		}
	}
	return false
}

// workspaceDeleteDenied reports whether deleting rel would remove a denied
// subtree directly or indirectly (e.g. deleting "traffic" removes "traffic/_ca").
func workspaceDeleteDenied(rel string) bool {
	canon, ok := workspaceCanonicalRel(rel)
	if !ok || canon == "." {
		return true
	}
	for _, prefix := range workspaceDeniedPrefixes {
		if canon == prefix || strings.HasPrefix(canon, prefix+"/") || strings.HasPrefix(prefix, canon+"/") {
			return true
		}
	}
	return false
}

// workspaceHasSymlinkComponent returns true if any existing path segment of rel
// inside root (excluding the final segment when includeLeaf is false) is a
// symlink. Prevents in-workspace symlinks from aliasing into denied subtrees.
func workspaceHasSymlinkComponent(root *os.Root, rel string, includeLeaf bool) bool {
	if rel == "." || rel == "" {
		return false
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	limit := len(segs)
	if !includeLeaf {
		limit--
	}
	cur := ""
	for i := 0; i < limit; i++ {
		if segs[i] == "" || segs[i] == "." {
			continue
		}
		if cur == "" {
			cur = segs[i]
		} else {
			cur = filepath.Join(cur, segs[i])
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return false
			}
			return true
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

func isRegularWorkspaceMode(m fs.FileMode) bool {
	return m.IsRegular()
}

// workspacePath normalizes UI paths relative to the workspace directory and
// rejects volume prefixes, traversal escapes, Windows trailing dot/space
// aliasing segments, and denied internal subtrees. Policy checks and filesystem
// operations share this exact normalized path.
func workspacePath(raw string) (string, bool) {
	norm, ok := workspaceNormalizeRel(raw)
	if !ok || workspacePathDenied(norm) {
		return "", false
	}
	if norm == "." {
		return ".", true
	}
	return filepath.FromSlash(norm), true
}

func workspaceDisplayPath(name string) string {
	if name == "." {
		return ""
	}
	return filepath.ToSlash(name)
}

func (s *Server) openWorkspace(w http.ResponseWriter) *os.Root {
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, 500, "无法打开工作区")
	}
	return root
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	name, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, true) {
		writeErr(w, 400, "非法路径")
		return
	}
	fi, err := root.Lstat(name)
	if err != nil {
		writeErr(w, 404, "路径不存在")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "不是目录")
		return
	}
	ents, err := fs.ReadDir(root.FS(), filepath.ToSlash(name))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		childRel := filepath.Join(name, e.Name())
		if workspacePathDenied(childRel) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  workspaceDisplayPath(childRel),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// 目录在前，各自按名称排序。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": workspaceDisplayPath(name), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	name, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, false) {
		writeErr(w, 400, "非法路径")
		return
	}
	lfi, err := root.Lstat(name)
	if err != nil {
		writeErr(w, 404, "文件不存在")
		return
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, 404, "文件不存在")
		return
	}
	if lfi.IsDir() {
		writeErr(w, 400, "是目录，不能作为文件读取")
		return
	}
	if !isRegularWorkspaceMode(lfi.Mode()) {
		writeErr(w, 400, "仅支持读取普通文件")
		return
	}
	file, err := root.Open(name)
	if err != nil {
		writeErr(w, 404, "文件不存在")
		return
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "是目录，不能作为文件读取")
		return
	}
	if !isRegularWorkspaceMode(fi.Mode()) || !os.SameFile(lfi, fi) {
		writeErr(w, 400, "仅支持读取普通文件")
		return
	}
	path := workspaceDisplayPath(name)
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": path, "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(data) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": path, "size": len(data), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": path, "size": len(data), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": path, "size": len(data), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name, ok := workspacePath(req.Path)
	if !ok || name == "." {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, true) {
		writeErr(w, 400, "非法路径")
		return
	}
	if fi, err := root.Lstat(name); err == nil {
		if fi.IsDir() {
			writeErr(w, 400, "目标是目录")
			return
		}
		if !isRegularWorkspaceMode(fi.Mode()) {
			writeErr(w, 400, "目标不是普通文件")
			return
		}
	}
	if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := root.WriteFile(name, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": workspaceDisplayPath(name)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	name, ok := workspacePath(req.Path)
	if !ok || name == "." {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, true) {
		writeErr(w, 400, "非法路径")
		return
	}
	if err := root.MkdirAll(name, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": workspaceDisplayPath(name)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	name, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if name == "." {
		writeErr(w, 400, "不能删除工作区根目录")
		return
	}
	if workspaceDeleteDenied(name) {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, false) {
		writeErr(w, 400, "非法路径")
		return
	}
	if _, err := root.Lstat(name); err != nil {
		writeErr(w, 404, "路径不存在")
		return
	}
	if err := root.RemoveAll(name); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	name, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, name, false) {
		writeErr(w, 400, "非法路径")
		return
	}
	lfi, err := root.Lstat(name)
	if err != nil || lfi.IsDir() || lfi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, 404, "文件不存在")
		return
	}
	if !isRegularWorkspaceMode(lfi.Mode()) {
		writeErr(w, 400, "仅支持下载普通文件")
		return
	}
	file, err := root.Open(name)
	if err != nil {
		writeErr(w, 404, "文件不存在")
		return
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "文件不存在")
		return
	}
	if !isRegularWorkspaceMode(fi.Mode()) || !os.SameFile(lfi, fi) {
		writeErr(w, 400, "仅支持下载普通文件")
		return
	}
	name = filepath.Base(name)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), file)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root := s.openWorkspace(w)
	if root == nil {
		return
	}
	defer root.Close()
	if workspaceHasSymlinkComponent(root, dir, true) {
		writeErr(w, 400, "非法路径")
		return
	}
	if fi, err := root.Lstat(dir); err != nil || !fi.IsDir() {
		writeErr(w, 400, "目标目录不存在")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制："+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		rawName := strings.ReplaceAll(hdr.Filename, "\\", "/")
		name := filepath.Base(rawName) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		dest, ok := workspacePath(filepath.ToSlash(filepath.Join(dir, name)))
		if !ok || dest == "." || filepath.Base(dest) != name {
			writeErr(w, 400, "非法路径")
			return
		}
		if fi, err := root.Lstat(dest); err == nil && !isRegularWorkspaceMode(fi.Mode()) {
			writeErr(w, 400, "目标不是普通文件")
			return
		}
		if err := saveUpload(hdr, dest, root.Create); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string, create func(string) (*os.File, error)) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
