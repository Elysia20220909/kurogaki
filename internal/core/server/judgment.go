package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/Elysia20220909/liminwall/internal/ai/judgment"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/google/uuid"
)

func writeJudgmentReplay(w http.ResponseWriter, run *db.JudgmentRun) {
	if run != nil && run.Status == "complete" {
		writeJSON(w, 200, map[string]any{"run": run})
		return
	}
	writeErr(w, 409, "この試験は実行中、または実行済みです")
}
func (s *Server) profileJudgment(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	// ServeMux also dispatches HEAD to the GET route. Only POST starts an exam.
	if r.Method != http.MethodPost {
		result, err := s.m.pg.LatestJudgment(r.Context(), id)
		if err != nil {
			writeErr(w, 500, "試験結果を取得できません")
			return
		}
		writeJSON(w, 200, map[string]any{"run": result})
		return
	}
	var req struct {
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid request")
		return
	}
	key, err := uuid.Parse(req.RequestID)
	if err != nil {
		writeErr(w, 400, "invalid request id")
		return
	}
	if previous, err := s.m.pg.JudgmentByRequest(r.Context(), id, key.String()); err != nil {
		writeErr(w, 500, "試験を読み込めません")
		return
	} else if previous != nil {
		writeJudgmentReplay(w, previous)
		return
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		writeErr(w, 422, "保存済みの接続設定を確認してください")
		return
	}
	// Each question gets a single provider request within the run deadline.
	cfg.Retry.ConnectAttempts = -1
	cfg.Retry.EmptyAttempts = -1
	p, err := cfg.NewProvider()
	if err != nil {
		writeErr(w, 422, "プロファイルを準備できません")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
	defer cancel()
	previous, claimed, err := s.m.pg.StartJudgment(ctx, id, key.String(), cfg.Model)
	if err != nil {
		writeErr(w, 500, "試験の開始を記録できません")
		return
	}
	if !claimed {
		writeJudgmentReplay(w, previous)
		return
	}
	ctx = transcript.WithSessionID(ctx, "judgment-"+key.String())
	complete := func(ctx context.Context, r llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if cfg.MaxTokens > 0 {
			r.MaxTokens = min(r.MaxTokens, cfg.MaxTokens)
		}
		if !cfg.Stream {
			return p.Complete(ctx, r)
		}
		var acc llm.Accumulator
		for event, err := range p.Stream(ctx, r) {
			if err != nil {
				return llm.Message{}, "", llm.Usage{}, err
			}
			acc.Add(event)
		}
		return acc.Message(), acc.StopReason, acc.Usage, nil
	}
	result, runErr := judgment.Run(ctx, complete)
	var raw json.RawMessage
	if runErr == nil {
		raw, err = json.Marshal(result)
		if err != nil {
			runErr = err
		}
	}
	// Record the terminal state even if the initiating browser has disconnected.
	save, cancelSave := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancelSave()
	if err := s.m.pg.FinishJudgment(save, id, key.String(), raw); err != nil {
		writeErr(w, 500, "試験の結果を保存できません")
		return
	}
	if runErr != nil {
		writeErr(w, 502, "モデルへの問い合わせを完了できませんでした")
		return
	}
	writeJSON(w, 200, map[string]any{"run": map[string]any{"model": cfg.Model, "status": "complete", "result": result}})
}
