package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Elysia20220909/liminwall/internal/defense/game"
)

var (
	ErrGameRunNotFound       = errors.New("作戦記録が見つかりません")
	ErrTooManyActiveGameRuns = errors.New("進行中の作戦数が上限に達しました（既存の作戦を完了してから開始してください）")
)

const (
	defaultGameProfileKey = "default"
	// MaxActiveGameRuns caps concurrent active simulation runs (RFC 0011 §2).
	MaxActiveGameRuns = 32
)

// GameHistoryItem is a lightweight summary row returned by GET /api/game/history.
type GameHistoryItem struct {
	ID           int64      `json:"id"`
	Mode         string     `json:"mode"`
	StageID      string     `json:"stage_id"`
	Seed         int64      `json:"seed,omitempty"`
	WaveReached  int        `json:"wave_reached,omitempty"`
	LLMEnabled   bool       `json:"llm_enabled,omitempty"`
	Status       string     `json:"status"`
	Outcome      string     `json:"outcome"`
	Rank         string     `json:"rank"`
	Score        int        `json:"score"`
	Turns        int        `json:"turns"`
	UsedAbsolute bool       `json:"used_absolute"`
	StartedAt    time.Time  `json:"started_at"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

func (d *DB) GetGameProgress(ctx context.Context) (game.Progress, error) {
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT progress_json FROM game_progress WHERE profile_key=$1`, defaultGameProfileKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return game.DefaultProgress(), nil
	}
	if err != nil {
		return game.DefaultProgress(), err
	}
	var p game.Progress
	if err := json.Unmarshal(raw, &p); err != nil {
		return game.DefaultProgress(), err
	}
	return game.NormalizeProgress(p), nil
}

func (d *DB) CreateGameRun(ctx context.Context, st *game.RunState) (*game.RunState, error) {
	if st == nil {
		return nil, errors.New("game state is required")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Serialize active-run cap checks against concurrent CreateGameRun calls using the
	// default game_progress row lock (consistent with MutateGameRun's run -> progress order).
	if _, err := loadGameProgressTx(ctx, tx); err != nil {
		return nil, err
	}
	var activeCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM game_runs WHERE status=$1`, string(game.StatusActive)).Scan(&activeCount); err != nil {
		return nil, err
	}
	if activeCount >= MaxActiveGameRuns {
		return nil, ErrTooManyActiveGameRuns
	}

	raw, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	waveReached := st.WaveReached
	if waveReached < 1 {
		waveReached = 1
	}
	var id int64
	err = tx.QueryRowContext(ctx,
		`INSERT INTO game_runs(mode,stage_id,seed,llm_enabled,status,outcome,rank,score,turns,wave_reached,used_absolute,state_json)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
		 RETURNING id`,
		st.Mode, st.StageID, st.Seed, st.LLMEnabled, string(st.Status), string(st.Outcome), st.Rank, st.Score, st.Turn, waveReached, st.UsedAbsoluteICE, raw,
	).Scan(&id)
	if err != nil {
		return nil, err
	}
	st.RunID = id
	updated, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE game_runs SET state_json=$2::jsonb WHERE id=$1`, id, updated); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return st, nil
}

func (d *DB) GetGameRun(ctx context.Context, id int64) (*game.RunState, error) {
	var raw []byte
	err := d.QueryRowContext(ctx, `SELECT state_json FROM game_runs WHERE id=$1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGameRunNotFound
	}
	if err != nil {
		return nil, err
	}
	var st game.RunState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	st.RunID = id
	game.NormalizeRunState(&st)
	return &st, nil
}

// MutateGameRun atomically locks a game_runs row FOR UPDATE, applies mutate,
// persists the updated snapshot, and atomically updates game_progress if the
// run transitioned from active to finished.
func (d *DB) MutateGameRun(ctx context.Context, id int64, mutate func(st *game.RunState) error) (*game.RunState, game.Progress, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, game.Progress{}, err
	}
	defer tx.Rollback()

	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT state_json FROM game_runs WHERE id=$1 FOR UPDATE`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, game.Progress{}, ErrGameRunNotFound
	}
	if err != nil {
		return nil, game.Progress{}, err
	}
	var st game.RunState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, game.Progress{}, err
	}
	st.RunID = id
	game.NormalizeRunState(&st)
	wasActive := st.Status == game.StatusActive

	if err := mutate(&st); err != nil {
		return nil, game.Progress{}, err
	}

	nextRaw, err := json.Marshal(&st)
	if err != nil {
		return nil, game.Progress{}, err
	}
	var finishedAt any
	if wasActive && st.Status != game.StatusActive {
		finishedAt = time.Now().UTC()
	}
	waveReached := st.WaveReached
	if waveReached < 1 {
		waveReached = 1
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE game_runs
		 SET status=$2, outcome=$3, rank=$4, score=$5, turns=$6, wave_reached=$7, used_absolute=$8, state_json=$9::jsonb,
		     finished_at=COALESCE(finished_at, $10)
		 WHERE id=$1`,
		id, string(st.Status), string(st.Outcome), st.Rank, st.Score, st.Turn, waveReached, st.UsedAbsoluteICE, nextRaw, finishedAt,
	); err != nil {
		return nil, game.Progress{}, err
	}

	prog, err := loadGameProgressTx(ctx, tx)
	if err != nil {
		return nil, game.Progress{}, err
	}
	if wasActive && st.Status != game.StatusActive {
		prog = game.UpdateProgress(prog, &st)
		progRaw, err := json.Marshal(prog)
		if err != nil {
			return nil, game.Progress{}, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO game_progress(profile_key, progress_json, updated_at)
			 VALUES ($1, $2::jsonb, clock_timestamp())
			 ON CONFLICT (profile_key) DO UPDATE SET progress_json=EXCLUDED.progress_json, updated_at=clock_timestamp()`,
			defaultGameProfileKey, progRaw,
		); err != nil {
			return nil, game.Progress{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, game.Progress{}, err
	}
	return &st, prog, nil
}

func loadGameProgressTx(ctx context.Context, tx *sql.Tx) (game.Progress, error) {
	defRaw, err := json.Marshal(game.DefaultProgress())
	if err != nil {
		return game.DefaultProgress(), err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO game_progress(profile_key, progress_json, updated_at)
		 VALUES ($1, $2::jsonb, clock_timestamp())
		 ON CONFLICT (profile_key) DO NOTHING`,
		defaultGameProfileKey, defRaw,
	); err != nil {
		return game.DefaultProgress(), err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT progress_json FROM game_progress WHERE profile_key=$1 FOR UPDATE`, defaultGameProfileKey).Scan(&raw)
	if err != nil {
		return game.DefaultProgress(), err
	}
	var p game.Progress
	if err := json.Unmarshal(raw, &p); err != nil {
		return game.DefaultProgress(), err
	}
	return game.NormalizeProgress(p), nil
}

func (d *DB) ListGameHistory(ctx context.Context, limit int) ([]GameHistoryItem, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx,
		`SELECT id, mode, stage_id, seed, wave_reached, llm_enabled, status, outcome, rank, score, turns, used_absolute, started_at, finished_at
		 FROM game_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GameHistoryItem, 0, limit)
	for rows.Next() {
		var item GameHistoryItem
		var finished sql.NullTime
		if err := rows.Scan(&item.ID, &item.Mode, &item.StageID, &item.Seed, &item.WaveReached, &item.LLMEnabled, &item.Status, &item.Outcome, &item.Rank, &item.Score, &item.Turns, &item.UsedAbsolute, &item.StartedAt, &finished); err != nil {
			return nil, err
		}
		if finished.Valid {
			t := finished.Time
			item.FinishedAt = &t
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
