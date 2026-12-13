package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/Elysia20220909/kurogaki/internal/ai/agent"
	"github.com/Elysia20220909/kurogaki/internal/core/db"
	"github.com/Elysia20220909/kurogaki/internal/core/locale"
)

// reAgentKey mirrors the agents.key DB check: lowercase letter start, then
// lowercase letters / digits / underscores.
var reAgentKey = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// F3b: ユーザー（管理コンソール UI）に writeErr/writeJSON で出る応答文言だけを日本語にまとめる。
// 頭脳の 段[A]・エージェントのツール説明・ログ（log.Printf）・コードコメントは BRIEF の方針どおり原文を保持し、
// 識別子・フィールド名（key・llm_profile_id・file・SKILL.md・name）・enum・%s/%d・err.Error() も原文のままにする。
var (
	// すべての管理ハンドラーが通る共有 DB ゲート（pg）。
	errMgmtPGUnavailable = locale.T("管理コンソールのデータソース(PostgreSQL)に接続されていません")

	// タスクの削除
	errMgmtTaskIDInvalid = locale.T("タスク id が正しくありません")
	errMgmtTaskDeleting  = locale.T("タスクを削除中です")
	errMgmtTaskHasAgents = locale.T("実行中のエージェントが残っているため、タスクの削除を取り消しました")

	// エージェント CRUD
	errMgmtAgentKeyFormat     = locale.T("key は小文字で始め、小文字・数字・アンダースコアのみ使えます")
	errMgmtNameEmpty          = locale.T("名前は空にできません")
	errMgmtAgentKeyExists     = locale.T("すでに存在する key です")
	errMgmtBuiltinNoEditMeta  = locale.T("組み込みエージェントは名前/説明を変更できません")
	errMgmtBuiltinNoDelete    = locale.T("組み込みエージェントは削除できません")
	errMgmtLLMProfileIDFormat = locale.T("llm_profile_id の形式が正しくありません")
	errMgmtLLMProfileInvalid  = locale.T("指定した LLM 設定が存在しないか、無効です")
	errMgmtNoBuiltinPrompt    = locale.T("このエージェントには組み込みの既定プロンプトがないため、復元できません")

	// ツール（後ろに key を連結する）
	errMgmtToolNotFound   = locale.T("ツールが見つかりません: ")
	errMgmtNotBuiltinTool = locale.T("組み込みツールではないか、存在しません: ")

	// MCP
	errMgmtMCPNotFound      = locale.T("MCP が見つかりません")
	errMgmtToolDiscoverFail = locale.T("ツールの検出に失敗しました: ") // 後ろに err.Error()

	// スキルのアップロード
	errMgmtSkillNameInvalid = locale.T("スキル名が正しくありません")
	errMgmtSkillNoFile      = locale.T("アップロードファイルがない(フォームフィールド file)か、サイズの上限を超えています")
	errMgmtSkillNoMDInZip   = locale.T("圧縮ファイルの中に SKILL.md が見つかりませんでした")
	errMgmtSkillReadMDFail  = locale.T("SKILL.md を読み取れませんでした: ") // 後ろに err.Error()
	errMgmtSkillNamePre     = locale.T("スキル名が正しくありません(SKILL.md の name フィールドから取得): ")
	errMgmtSkillNamePost    = locale.T(" (64文字以下、文字で始め、小文字・数字・ハイフンまたは日本語などの非 ASCII 文字のみ使え、空白・ピリオド・パス区切り文字は使えません)")
	// 「すでに存在」は web system/skills/page.tsx が includes("すでに存在") で上書きフローを
	// 開くクロススタックのセンチネルである。この接頭辞を変えるなら、フロントのミラーも一緒に直す。
	errMgmtSkillExistsPre    = locale.T("すでに存在するスキルです: ")
	errMgmtSkillExistsPost   = locale.T(" (上書きするには、確認してからもう一度お試しください)")
	errMgmtSkillZipBadPath   = locale.T("圧縮ファイルに正しくないパスが含まれています ") // 後ろに項目名 + ": " + 理由
	errMgmtSkillZipTooMany   = locale.T("圧縮ファイルにファイルが多すぎます")
	errMgmtSkillFileTooLarge = locale.T("ファイルが大きすぎます: ") // 後ろにパス
	errMgmtSkillZipTooLarge  = locale.T("展開後のサイズが大きすぎます")
	errMgmtSkillNoMDAfter    = locale.T("展開後に SKILL.md がありません")
	errMgmtSkillInstallFail  = locale.T("インストールに失敗しました: ") // 後ろに err.Error()

	// LLM 設定の削除
	errMgmtLLMActiveDelete = locale.T("現在有効な LLM 設定は削除できません。先に別の設定を有効にしてください")
	errMgmtLLMRefChanged   = locale.T("LLM 設定は、タスクや対話で変更されている最中です。もう一度お試しください")
	errMgmtLLMRefTimeout   = locale.T("LLM 設定の参照が解放されるのを待っていましたが、タイムアウトしました。もう一度お試しください")

	// LLM 接続テスト・モデル一覧の取得 (pgListModels)
	errMgmtNoAPIKey      = locale.T("API Key が指定されていません")
	errMgmtBuildReqFail  = locale.T("リクエストを作成できませんでした: ")  // 後ろに err.Error()
	errMgmtReqFail       = locale.T("リクエストに失敗しました: ")      // 後ろに err.Error()
	errMgmtAPIReturned   = locale.T("API が %d を返しました: %s") // fmt.Sprintf
	errMgmtParseRespFail = locale.T("レスポンスを解釈できませんでした: ")  // 後ろに err.Error()
	errMgmtNoModelList   = locale.T("モデルの一覧を取得できませんでした")

	// プロンプトテンプレート編集器 (validateTemplate)
	errMgmtTmplSyntax  = locale.T("テンプレートの構文エラー: ") // 後ろに err.Error()
	errMgmtTmplVarPre  = locale.T("変数 {{.")
	errMgmtTmplVarPost = locale.T("}} はこのエージェントの許可リストにありません")
)

// pgReady returns the PG handle, or writes 503 and returns nil if unavailable.
func (s *Server) pg(w http.ResponseWriter) *db.DB {
	if s.m.pg == nil {
		writeErr(w, 503, errMgmtPGUnavailable)
		return nil
	}
	return s.m.pg
}

func pathInt(r *http.Request, name string) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return n, err == nil
}

// 要求の本文の上限。JSON の本文を読む入口は、ここの値を使う（Issue #185）。
// 入口が自分でもっと小さい上限を付けているときは、小さい方が先に効く。
const (
	// maxAuthRequestBytes は、認証の入口（/api/auth/login、init、change-password）の上限である。
	// 認証の前に届くので小さくする。パスワードは 72 バイト以下で、JSON にしても数百バイトに収まる。
	maxAuthRequestBytes = 4 << 10
	// maxJSONRequestBytes は、decode を使うほかの入口（認証済み）の既定の上限である。
	// いちばん大きい既存の利用は、ワークスペースの編集（maxWorkspaceRead = 2 MiB までのファイルを
	// JSON の文字列にして書き戻す）なので、エスケープで膨らむ分を見て、その 4 倍にする。
	maxJSONRequestBytes = 8 << 20
)

var errRequestTooLarge = locale.T("リクエスト本文が大きすぎます")

// decode は、要求の本文を JSON として読む。maxJSONRequestBytes を超える本文は、読み切らずに
// *http.MaxBytesError を返す。
func decode(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxJSONRequestBytes)).Decode(v)
}

// rejectTooLarge は、err が本文の上限を超えたことを表すとき、413 を書いて true を返す。
func rejectTooLarge(w http.ResponseWriter, err error) bool {
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) {
		return false
	}
	writeErr(w, http.StatusRequestEntityTooLarge, errRequestTooLarge)
	return true
}

// writeDecodeErr は、decode の失敗を応答にする。上限を超えた本文は 413、それ以外は 400 である。
func writeDecodeErr(w http.ResponseWriter, err error) {
	if !rejectTooLarge(w, err) {
		writeErr(w, 400, err.Error())
	}
}

// ---------- tasks (delete) ----------

const taskDeleteDrainTimeout = 10 * time.Second

func canonicalTaskID(raw string) (string, bool) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

// beginTaskDelete serializes the delete barrier with pause, resume, admission,
// and FIFO reconciliation. Every lifecycle path rechecks deleting after taking
// concMu, so none can commit a contradictory state once this returns.
func (s *Server) beginTaskDelete(taskID string) bool {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if s.engine.IsDeleting(taskID) {
		return false
	}
	return s.engine.BeginDelete(taskID)
}

// abortTaskDelete restores the execution barrier from the committed task row,
// not from the in-memory state observed before deletion began. Keeping the task
// paused on an unreadable row is conservative: a later explicit resume can
// safely recover it without allowing work to escape an uncertain delete.
func (s *Server) abortTaskDelete(taskID string) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	keepPaused := true
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && s.m != nil && s.m.pg != nil {
		if persisted, getErr := s.m.pg.GetTask(id); getErr == nil && persisted != nil {
			keepPaused = persisted.Paused || persisted.Queued
		} else if task, ok := s.m.Task(taskID); ok {
			state := task.lifecycleSnapshot()
			keepPaused = state.Paused || state.Queued
			if getErr != nil {
				log.Printf("[task-delete] task %s 读取持久状态失败，使用内存状态恢复屏障: %v", taskID, getErr)
			}
		} else if getErr == nil {
			// The request targeted a task that does not exist. Do not retain a
			// synthetic pause entry after releasing its temporary delete barrier.
			keepPaused = false
		}
	}
	if s.m != nil {
		if task, ok := s.m.Task(taskID); ok && task.quarantined.Load() != nil {
			keepPaused = true
		}
	}
	s.engine.AbortDelete(taskID, keepPaused)
}

func (s *Server) pgDeleteTask(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, errMgmtTaskIDInvalid)
		return
	}
	var opts DeleteTaskOptions
	if err := decode(r, &opts); err != nil && err != io.EOF {
		if !rejectTooLarge(w, err) {
			writeErr(w, 400, "invalid JSON: "+err.Error())
		}
		return
	}
	if !s.beginTaskDelete(id) {
		writeErr(w, http.StatusConflict, errMgmtTaskDeleting)
		return
	}
	deleted := false
	defer func() {
		if !deleted {
			s.abortTaskDelete(id)
		}
	}()

	// Main-agent runs use a separate context from planner/workers. Cancel it, then
	// wait until both execution domains have returned before removing transcripts.
	s.cancelTaskChat(id, agent.AbortTaskDeleted)
	drainCtx, cancelDrain := context.WithTimeout(r.Context(), taskDeleteDrainTimeout)
	defer cancelDrain()
	if err := s.waitTaskQuiescent(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, errMgmtTaskHasAgents)
		return
	}

	if err := s.drainTaskSideQuestions(drainCtx, id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	result, err := s.m.DeleteTask(id, opts)
	if err != nil {
		var committed *taskDeleteCommittedError
		if errors.As(err, &committed) {
			// PostgreSQL is already gone. Complete runtime teardown and return the
			// auditable counts together with the post-commit cleanup warning.
			s.engine.StopTask(id)
			s.stopTaskRunner(id)
			s.taskAgentMu.Lock()
			delete(s.taskAgents, id)
			s.taskAgentMu.Unlock()
			deleted = true
			writeCommittedTaskDelete(w, result, err)
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	// Manager has removed the task from the registry, so no new API operation can
	// resolve it. Now stop and join every task-owned Engine goroutine and clear its
	// lifecycle maps before releasing the delete barrier.
	s.engine.StopTask(id)
	s.stopTaskRunner(id)
	s.taskAgentMu.Lock()
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
	deleted = true
	writeJSON(w, 200, result)
}

func writeCommittedTaskDelete(w http.ResponseWriter, result DeleteTaskResult, err error) {
	result.CleanupWarning = err.Error()
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) waitTaskQuiescent(ctx context.Context, taskID string) error {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.chatMu.Lock()
		chatBusy := s.chatBusy[taskID]
		s.chatMu.Unlock()
		if s.engine.inflightCount(taskID) == 0 && !chatBusy {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
