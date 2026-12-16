package server

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// resolved through a filesystem root handle. All routes sit
// behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// ユーザーに見えるエラー文言。パス・ペイロード・err.Error() の原文はそのままにする。
// workspace → 「ワークスペース」（用語集の正本）。
var (
	errWsIllegalPath      = locale.T("パスが正しくありません")
	errWsPathNotFound     = locale.T("パスが存在しません")
	errWsNotDir           = locale.T("ディレクトリーではありません")
	errWsFileNotFound     = locale.T("ファイルが存在しません")
	errWsIsDir            = locale.T("ディレクトリーのため、ファイルとして読み取れません")
	errWsTargetIsDir      = locale.T("対象のパスはディレクトリーです")
	errWsCannotDeleteRoot = locale.T("ワークスペースのルートディレクトリーは削除できません")
	errWsUploadDirMissing = locale.T("対象のディレクトリーが存在しません")
	errWsUploadParse      = locale.T("アップロードの処理に失敗した、またはサイズの上限を超えました: ") // 後ろに err.Error() を連結する
	errWsNoUploadFile     = locale.T("アップロードするファイルがありません(フォームフィールド file)")
	errWsNotRegularFile   = locale.T("通常のファイルではありません")
)

// workspacePath accepts the UI's relative paths, including an optional leading
// slash. Actual filesystem containment is enforced by os.Root.
func workspacePath(rel string) (string, bool) {
	rel = filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rel), "/"))
	return rel, filepath.IsLocal(rel) && !strings.ContainsRune(rel, 0)
}

func (s *Server) openWorkspace(w http.ResponseWriter) *os.Root {
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		writeErr(w, 404, errWsPathNotFound)
		return nil
	}
	return root
}

// runnerWritableDirs are the folders of the data dir that the runner container mounts read-write
// (deploy/compose/runner.yml, RFC 0004). Its processes can plant links there.
var runnerWritableDirs = agent.RunnerWritableDirs

// workspaceRoot opens the root that rel is resolved in, and returns rel's path inside it. A path
// into a runner folder is resolved inside that folder, so that a link planted there leads no
// operation to the rest of the data dir (the recorded traffic, the CA key, the archives). Before
// the folder exists, nothing can have been planted in it.
func (s *Server) workspaceRoot(w http.ResponseWriter, rel string) (*os.Root, string) {
	first, rest, _ := strings.Cut(rel, string(filepath.Separator))
	if dir, ok := s.runnerFolder(first); ok {
		if rest == "" {
			rest = "."
		}
		root, err := os.OpenRoot(filepath.Join(s.m.dir, dir))
		if err == nil {
			return root, rest
		}
		if !os.IsNotExist(err) {
			writeErr(w, 404, errWsPathNotFound)
			return nil, ""
		}
	}
	return s.openWorkspace(w), rel
}

// runnerFolder reports which runner folder the data dir's entry name is, by the folder itself
// rather than its spelling: another case on a case-insensitive filesystem, a Windows short name
// or a link in the data dir name the same folder.
func (s *Server) runnerFolder(name string) (string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, '\x00') {
		return "", false
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return "", false
	}
	defer root.Close()
	fi, err := root.Stat(name)
	if err != nil {
		return "", false
	}
	for _, dir := range runnerWritableDirs {
		if di, err := root.Stat(dir); err == nil && os.SameFile(fi, di) {
			return dir, true
		}
	}
	return "", false
}

// openWorkspaceFile opens name to read without blocking on a named pipe the runner put there.
// Callers check what was opened.
func openWorkspaceFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// createWorkspaceFile creates or truncates name to write, and refuses anything but a regular
// file: a named pipe would take the content (or, opened write-only, block the request).
func createWorkspaceFile(root *os.Root, name string, perm os.FileMode) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NONBLOCK, perm)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = errors.New(errWsNotRegularFile)
		}
		return nil, err
	}
	return f, nil
}

func workspaceDisplayPath(rel string) string {
	if rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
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
	rel, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	defer root.Close()
	f, err := openWorkspaceFile(root, inner)
	if err != nil {
		writeErr(w, 404, errWsPathNotFound)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 404, errWsPathNotFound)
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, errWsNotDir)
		return
	}
	ents, err := f.ReadDir(-1)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := root.Lstat(filepath.Join(inner, e.Name()))
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  workspaceDisplayPath(filepath.Join(rel, e.Name())),
			Dir:   info.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// ディレクトリーを先に置き、それぞれ名前順に並べる。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": workspaceDisplayPath(rel), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	rel, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	defer root.Close()
	f, err := openWorkspaceFile(root, inner)
	if err != nil {
		writeErr(w, 404, errWsFileNotFound)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 404, errWsFileNotFound)
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, errWsIsDir)
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, 404, errWsFileNotFound)
		return
	}
	path := workspaceDisplayPath(rel)
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": path, "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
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
		writeDecodeErr(w, err)
		return
	}
	rel, ok := workspacePath(req.Path)
	if !ok || rel == "." {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	defer root.Close()
	if fi, err := root.Stat(inner); err == nil && fi.IsDir() {
		writeErr(w, 400, errWsTargetIsDir)
		return
	}
	if err := root.MkdirAll(filepath.Dir(inner), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	f, err := createWorkspaceFile(root, inner, 0o644)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, err = io.WriteString(f, req.Content)
	if err := errors.Join(err, f.Close()); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": workspaceDisplayPath(rel)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	rel, ok := workspacePath(req.Path)
	if !ok || rel == "." {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	defer root.Close()
	if err := root.MkdirAll(inner, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": workspaceDisplayPath(rel)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	rel, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	if rel == "." {
		writeErr(w, 400, errWsCannotDeleteRoot)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	if inner == "." {
		// A runner folder itself: removed from the data dir, where the runner plants nothing.
		root.Close()
		if root, inner = s.openWorkspace(w), rel; root == nil {
			return
		}
	}
	defer root.Close()
	if _, err := root.Lstat(inner); err != nil {
		writeErr(w, 404, errWsPathNotFound)
		return
	}
	if err := root.RemoveAll(inner); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	rel, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, inner := s.workspaceRoot(w, rel)
	if root == nil {
		return
	}
	defer root.Close()
	f, err := openWorkspaceFile(root, inner)
	if err != nil {
		writeErr(w, 404, errWsFileNotFound)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		writeErr(w, 404, errWsFileNotFound)
		return
	}
	name := filepath.Base(rel)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dir, ok := workspacePath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, errWsIllegalPath)
		return
	}
	root, dir := s.workspaceRoot(w, dir)
	if root == nil {
		return
	}
	defer root.Close()
	if fi, err := root.Stat(dir); err != nil || !fi.IsDir() {
		writeErr(w, 400, errWsUploadDirMissing)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, errWsUploadParse+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, errWsNoUploadFile)
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		if !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
			continue
		}
		create := func(dest string) (*os.File, error) { return createWorkspaceFile(root, dest, 0o666) }
		if err := saveUpload(hdr, filepath.Join(dir, name), create); err != nil {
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
