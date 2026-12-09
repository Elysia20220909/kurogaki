package db

// SetTaskQuarantine stores that a task is quarantined (RFC 0005). The first reason is kept.
func (d *DB) SetTaskQuarantine(taskID int64, tool, reason string) error {
	_, err := d.Exec(`INSERT INTO task_quarantines(task_id, tool, reason) VALUES ($1,$2,$3)
ON CONFLICT (task_id) DO NOTHING`, taskID, tool, reason)
	return err
}

// ClearTaskQuarantine removes a task's quarantine. Call it for a person's release only.
func (d *DB) ClearTaskQuarantine(taskID int64) error {
	_, err := d.Exec(`DELETE FROM task_quarantines WHERE task_id=$1`, taskID)
	return err
}

// TaskQuarantine is one stored quarantine.
type TaskQuarantine struct {
	Tool   string // the refused tool, or "containment" for the stage 5b count of refusals
	Reason string
}

// TaskQuarantines returns every stored quarantine, by task id.
func (d *DB) TaskQuarantines() (map[int64]TaskQuarantine, error) {
	rows, err := d.Query(`SELECT task_id, tool, reason FROM task_quarantines`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskQuarantine{}
	for rows.Next() {
		var id int64
		var q TaskQuarantine
		if err := rows.Scan(&id, &q.Tool, &q.Reason); err != nil {
			return nil, err
		}
		out[id] = q
	}
	return out, rows.Err()
}
