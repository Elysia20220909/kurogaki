package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type JudgmentRun struct {
	Model   string          `json:"model"`
	Status  string          `json:"status"`
	Started time.Time       `json:"started_at"`
	Result  json.RawMessage `json:"result"`
}

func scanJudgment(row *sql.Row) (*JudgmentRun, error) {
	var r JudgmentRun
	var raw []byte
	err := row.Scan(&r.Model, &r.Status, &r.Started, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Result = raw
	return &r, nil
}
func (d *DB) JudgmentByRequest(ctx context.Context, id int64, key string) (*JudgmentRun, error) {
	return scanJudgment(d.QueryRowContext(ctx, `SELECT model,status,started_at,result FROM llm_judgment_runs WHERE profile_id=$1 AND request_id=$2`, id, key))
}
func (d *DB) LatestJudgment(ctx context.Context, id int64) (*JudgmentRun, error) {
	return scanJudgment(d.QueryRowContext(ctx, `SELECT model,status,started_at,result FROM llm_judgment_runs WHERE profile_id=$1 AND status='complete' ORDER BY started_at DESC LIMIT 1`, id))
}

// The reservation survives disconnects. One profile can have just one in-flight exam.
func (d *DB) StartJudgment(ctx context.Context, id int64, key, model string) (existing *JudgmentRun, claimed bool, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE llm_judgment_runs SET status='failed' WHERE profile_id=$1 AND status='running' AND started_at < now()-interval '3 minutes'`, id); err != nil {
		return nil, false, err
	}
	inserted, err := tx.ExecContext(ctx, `INSERT INTO llm_judgment_runs(profile_id,request_id,model) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, id, key, model)
	if err != nil {
		return nil, false, err
	}
	count, err := inserted.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	if count == 0 {
		existing, err = scanJudgment(tx.QueryRowContext(ctx, `SELECT model,status,started_at,result FROM llm_judgment_runs WHERE profile_id=$1 AND request_id=$2`, id, key))
		if err != nil {
			return nil, false, err
		}
	}
	return existing, count == 1, tx.Commit()
}
func (d *DB) FinishJudgment(ctx context.Context, id int64, key string, result json.RawMessage) error {
	status := "failed"
	var payload any
	if result != nil {
		status = "complete"
		payload = string(result)
	}
	row, err := d.ExecContext(ctx, `UPDATE llm_judgment_runs SET status=$3,result=$4::jsonb WHERE profile_id=$1 AND request_id=$2 AND status='running'`, id, key, status, payload)
	if err != nil {
		return err
	}
	n, err := row.RowsAffected()
	if err == nil && n != 1 {
		return errors.New("judgment reservation expired")
	}
	return err
}
