package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Elysia20220909/kurogaki/internal/core/db"
	"github.com/Elysia20220909/kurogaki/internal/defense/game"
)

const maxGameReqBytes = 8192

type gameStore interface {
	GetGameProgress(ctx context.Context) (game.Progress, error)
	CreateGameRun(ctx context.Context, st *game.RunState) (*game.RunState, error)
	GetGameRun(ctx context.Context, id int64) (*game.RunState, error)
	MutateGameRun(ctx context.Context, id int64, mutate func(st *game.RunState) error) (*game.RunState, game.Progress, error)
	ListGameHistory(ctx context.Context, limit int) ([]db.GameHistoryItem, error)
}

// memGameStore provides an isolated, thread-safe in-memory store when no PG DB
// is attached (unit tests). Production server runs always use *db.DB.
type memGameStore struct {
	mu       sync.Mutex
	nextID   int64
	progress game.Progress
	runs     map[int64]*game.RunState
	started  map[int64]time.Time
	finished map[int64]*time.Time
}

func newMemGameStore() *memGameStore {
	return &memGameStore{
		progress: game.DefaultProgress(),
		runs:     make(map[int64]*game.RunState),
		started:  make(map[int64]time.Time),
		finished: make(map[int64]*time.Time),
	}
}

func (m *memGameStore) GetGameProgress(context.Context) (game.Progress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneProgress(m.progress), nil
}

func (m *memGameStore) CreateGameRun(_ context.Context, st *game.RunState) (*game.RunState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	active := 0
	for _, r := range m.runs {
		if r.Status == game.StatusActive {
			active++
		}
	}
	if active >= db.MaxActiveGameRuns {
		return nil, db.ErrTooManyActiveGameRuns
	}
	m.nextID++
	cp := cloneRunState(st)
	cp.RunID = m.nextID
	m.runs[cp.RunID] = cp
	m.started[cp.RunID] = time.Now().UTC()
	return cloneRunState(cp), nil
}

func (m *memGameStore) GetGameRun(_ context.Context, id int64) (*game.RunState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.runs[id]
	if !ok {
		return nil, db.ErrGameRunNotFound
	}
	return cloneRunState(st), nil
}

func (m *memGameStore) MutateGameRun(_ context.Context, id int64, mutate func(st *game.RunState) error) (*game.RunState, game.Progress, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.runs[id]
	if !ok {
		return nil, game.Progress{}, db.ErrGameRunNotFound
	}
	cp := cloneRunState(cur)
	wasActive := cp.Status == game.StatusActive
	if err := mutate(cp); err != nil {
		return nil, game.Progress{}, err
	}
	m.runs[id] = cp
	if wasActive && cp.Status != game.StatusActive {
		now := time.Now().UTC()
		m.finished[id] = &now
		m.progress = game.UpdateProgress(m.progress, cp)
	}
	return cloneRunState(cp), cloneProgress(m.progress), nil
}

func (m *memGameStore) ListGameHistory(_ context.Context, limit int) ([]db.GameHistoryItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	out := make([]db.GameHistoryItem, 0, min(limit, len(m.runs)))
	for id := m.nextID; id >= 1 && len(out) < limit; id-- {
		st, ok := m.runs[id]
		if !ok {
			continue
		}
		out = append(out, db.GameHistoryItem{
			ID:           id,
			Mode:         st.Mode,
			StageID:      st.StageID,
			Status:       string(st.Status),
			Outcome:      string(st.Outcome),
			Rank:         st.Rank,
			Score:        st.Score,
			Turns:        st.Turn,
			UsedAbsolute: st.UsedAbsoluteICE,
			StartedAt:    m.started[id],
			FinishedAt:   m.finished[id],
		})
	}
	return out, nil
}

func cloneRunState(st *game.RunState) *game.RunState {
	raw, _ := json.Marshal(st)
	var cp game.RunState
	_ = json.Unmarshal(raw, &cp)
	game.NormalizeRunState(&cp)
	return &cp
}

func cloneProgress(p game.Progress) game.Progress {
	raw, _ := json.Marshal(p)
	var cp game.Progress
	_ = json.Unmarshal(raw, &cp)
	return game.NormalizeProgress(cp)
}

func (s *Server) gameRepo() gameStore {
	if s.m != nil && s.m.pg != nil {
		return s.m.pg
	}
	s.gameMemMu.Lock()
	defer s.gameMemMu.Unlock()
	if s.gameMem == nil {
		s.gameMem = newMemGameStore()
	}
	return s.gameMem
}

func decodeStrictGameJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxGameReqBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func parseGameRunID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, errors.New("invalid run id")
	}
	return id, nil
}

func writeGameErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrGameRunNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrTooManyActiveGameRuns):
		writeErr(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, game.ErrStageLocked):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, game.ErrUnknownStage), errors.Is(err, game.ErrInvalidAction):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, game.ErrWrongPhase), errors.Is(err, game.ErrInsufficientAP), errors.Is(err, game.ErrRunFinished):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "作戦状態の処理に失敗しました")
	}
}

// GET /api/game/catalog
func (s *Server) gameCatalog(w http.ResponseWriter, r *http.Request) {
	prog, err := s.gameRepo().GetGameProgress(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "作戦カタログを読み込めません")
		return
	}
	writeJSON(w, http.StatusOK, game.Catalog(prog))
}

// POST /api/game/runs
func (s *Server) gameCreateRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StageID string `json:"stage_id"`
	}
	if err := decodeStrictGameJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "リクエスト形式が不正です")
		return
	}
	repo := s.gameRepo()
	prog, err := repo.GetGameProgress(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "進行状況を読み込めません")
		return
	}
	st, err := game.NewRun(req.StageID, prog)
	if err != nil {
		writeGameErr(w, err)
		return
	}
	saved, err := repo.CreateGameRun(r.Context(), st)
	if err != nil {
		if errors.Is(err, db.ErrTooManyActiveGameRuns) {
			writeGameErr(w, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "作戦を保存できません")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"run":      game.PublicView(saved),
		"progress": prog,
	})
}

// GET /api/game/runs/{id}
func (s *Server) gameGetRun(w http.ResponseWriter, r *http.Request) {
	id, err := parseGameRunID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	st, err := s.gameRepo().GetGameRun(r.Context(), id)
	if err != nil {
		writeGameErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run": game.PublicView(st),
	})
}

// POST /api/game/runs/{id}/action
func (s *Server) gameApplyAction(w http.ResponseWriter, r *http.Request) {
	id, err := parseGameRunID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	var req game.ActionRequest
	if err := decodeStrictGameJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "コマンド入力が不正です")
		return
	}
	st, prog, err := s.gameRepo().MutateGameRun(r.Context(), id, func(st *game.RunState) error {
		return game.ApplyAction(st, req)
	})
	if err != nil {
		writeGameErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":      game.PublicView(st),
		"progress": prog,
	})
}

// POST /api/game/runs/{id}/interrupt
func (s *Server) gameAnswerInterrupt(w http.ResponseWriter, r *http.Request) {
	id, err := parseGameRunID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	var req struct {
		Choice    string `json:"choice"`
		ElapsedMs int    `json:"elapsed_ms"`
	}
	if err := decodeStrictGameJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "割り込み回答の形式が不正です")
		return
	}
	var res *game.InterruptResult
	st, prog, err := s.gameRepo().MutateGameRun(r.Context(), id, func(st *game.RunState) error {
		var aErr error
		res, aErr = game.AnswerInterrupt(st, req.Choice, req.ElapsedMs)
		return aErr
	})
	if err != nil {
		writeGameErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":      game.PublicView(st),
		"result":   res,
		"progress": prog,
	})
}

// POST /api/game/runs/{id}/resolve
func (s *Server) gameResolveTurn(w http.ResponseWriter, r *http.Request) {
	id, err := parseGameRunID(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid run id")
		return
	}
	st, prog, err := s.gameRepo().MutateGameRun(r.Context(), id, func(st *game.RunState) error {
		return game.ResolveTurn(st)
	})
	if err != nil {
		writeGameErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":      game.PublicView(st),
		"progress": prog,
	})
}

// GET /api/game/history
func (s *Server) gameHistory(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	items, err := s.gameRepo().ListGameHistory(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "作戦履歴を読み込めません")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
	})
}
