package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// maxChatUpload caps a single chat-attachment upload request (memory + spill).
const maxChatUpload = 128 << 20 // 128 MiB

// chatUpload の、利用者に見えるエラー応答（日本語）。writeErr でそのまま UI に出る。用語:
// 附件→添付ファイル。scope/id/file はリクエストのフィールド名なので原文を保つ。scope の検証は intercept.go の
// 「値は … のいずれかでなければなりません」パターン、作业 の削除文言は goals_api.go と同じ文型、「正しくない id」
// は workspace.go の errWsIllegalPath（「正しくないパスです」）と同じ形である。...失败 の三種類は
// task_archives.go:229 の先例のように、接頭定数 + err.Error() でつなぐ。
var (
	errChatUploadScopeInvalid = locale.T("scope の値は task, session, staging のいずれかにしてください")
	errChatUploadBadID        = locale.T("id が正しくありません")
	errChatUploadTaskDeleting = locale.T("タスクを削除中のため、添付ファイルをアップロードできません")
	errChatUploadMkdir        = locale.T("ディレクトリーを作成できませんでした: ")
	errChatUploadParse        = locale.T("アップロードを解釈できなかった、またはサイズの上限を超えました: ")
	errChatUploadNoFile       = locale.T("アップロードするファイルがありません(フォームフィールド file)")
	errChatUploadSaveFailed   = locale.T("保存できませんでした: ")
)

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs 是落盘的绝对路径(m.dir 已是绝对)。建任务前暂存(scope=staging)时前端要用它把
	// 提示词写进描述;task/session 走 composeAgentMessage 在后端拼路径,不依赖此字段。
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout:
//
//	scope=task    → <workDir>/tasks/<id>/uploads/
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (建任务前暂存:任务尚无 ID,
//	                文件先落这里,前端按返回的 abs 绝对路径写进任务描述)
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		writeErr(w, 400, errChatUploadScopeInvalid)
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, errChatUploadBadID)
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, errChatUploadTaskDeleting)
			return
		}
		defer s.engine.decInflight(id)
	}
	// In the runner setup the runner can write in tasks/ and sessions/ (RFC 0004): a link it
	// planted must not lead these writes out of them.
	base := filepath.Join(s.m.dir, sub)
	if err := os.MkdirAll(base, 0o755); err != nil {
		writeErr(w, 500, errChatUploadMkdir+err.Error())
		return
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		writeErr(w, 500, errChatUploadMkdir+err.Error())
		return
	}
	defer root.Close()
	dir := filepath.Join(id, "uploads")
	if err := root.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, errChatUploadMkdir+err.Error())
		return
	}
	createNew := func(name string) (*os.File, error) {
		return root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, errChatUploadParse+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, errChatUploadNoFile)
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		dest := uniqueUploadPath(root, dir, name)
		if err := saveUpload(hdr, dest, createNew); err != nil {
			writeErr(w, 500, errChatUploadSaveFailed+err.Error())
			return
		}
		saved := filepath.Base(dest)
		out = append(out, chatAttachment{Name: saved, Path: "uploads/" + saved, Size: hdr.Size, Abs: filepath.Join(base, dest)})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// uniqueUploadPath returns dir/name, or dir/name-1, dir/name-2… when it already exists,
// so re-uploading the same filename never clobbers a prior attachment. A link counts as
// existing, wherever it points. Any other error ends the search: creating the file then
// fails with it, instead of the search spinning on a folder swapped for a link.
func uniqueUploadPath(root *os.Root, dir, name string) string {
	dest := filepath.Join(dir, name)
	if _, err := root.Lstat(dest); err != nil {
		return dest
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if _, err := root.Lstat(cand); err != nil {
			return cand
		}
	}
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	// [F10 境界判定 · 頭脳入力の保持] この添付マニフェストのヘッダー（`【用户上传的附件】…Read/Bash…`）は
	// 翻訳しない。composeAgentMessage の戻り値は runConversation/ma.Chat でエージェントへ
	// 送られるメッセージなので、この文言は「アップロードされたファイルを Read/Bash で開け」とモデルに指示するエージェント
	// 入力（頭脳）である（BRIEF 境界 #1）。トランスクリプトは userActivityWithAttachments が添付 JSON で別に
	// 描くので、このヘッダー文字列自体は表示経路に出ない（F16 と同型の頭脳専用）。
	b.WriteString("\n\n【用户上传的附件】(绝对路径，需要时用 Read/Bash 查看)：")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s（%s）", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
