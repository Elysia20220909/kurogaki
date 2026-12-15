package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/defense/securitysource"
)

// The wire allowance accounts for JSON escaping. ParseUpload independently
// bounds the actual UTF-8 file bytes and rows; no path or URL is ever opened.
const maxPurpleUploadRequestBytes = 24 << 20

func (s *Server) uploadDefenseExecution(w http.ResponseWriter, r *http.Request) {
	findingID, ok := purpleFindingID(w, r)
	if !ok {
		return
	}
	executionID, ok := defenseExecutionID(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	execution, err := pg.GetDefenseExecutionForCollection(r.Context(), findingID, executionID)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	if execution.SourceKind != "file" {
		writeErr(w, http.StatusConflict, locale.T("Splunk 接続の実行にはファイルをアップロードできません。ファイル接続で新しい実行を開始してください"))
		return
	}
	query, windowComplete, err := defenseExecutionWindow(execution, time.Now().UTC())
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	var snapshot struct {
		Config securitysource.FileConfig `json:"config"`
	}
	if json.Unmarshal(execution.SourceSnapshot, &snapshot) != nil {
		writeErr(w, http.StatusConflict, locale.T("実行時点のファイル接続設定を読み取れませんでした"))
		return
	}
	select {
	case defenseCollectSlots <- struct{}{}:
		defer func() { <-defenseCollectSlots }()
	default:
		writeErr(w, http.StatusTooManyRequests, locale.T("別の証跡収集が進行中です。しばらくしてから、もう一度お試しください"))
		return
	}
	var input securitysource.FileUpload
	if !decodePurpleRequestLimit(w, r, &input, maxPurpleUploadRequestBytes) {
		return
	}
	evidence, err := securitysource.ParseUpload(snapshot.Config, input, query)
	if err != nil {
		if errors.Is(err, securitysource.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
		} else {
			writeErr(w, http.StatusBadRequest, locale.T("ログファイルを分析できませんでした。対応形式とフィールド設定を確認してください"))
		}
		return
	}
	if !windowComplete {
		evidence.Complete = false
		evidence.Warnings = append(evidence.Warnings, locale.T("診断の終了後、60秒の観測期間がまだ終わっていません。終了後に、全期間のログをもう一度アップロードしてください"))
	}
	assessment, err := pg.SaveDefenseAssessment(r.Context(), findingID, executionID, evidence)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, assessment)
}
