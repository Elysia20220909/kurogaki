package db

import (
	"context"
	"time"
)

// ScopeDenial distinguishes an evaluated rule from a failed database query.
type ScopeDenial struct{ Reason string }

func (e *ScopeDenial) Error() string { return e.Reason }

type ContainmentEvent struct {
	ID     int64     `json:"id"`
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Target string    `json:"target"`
	Reason string    `json:"reason"`
	Stage  string    `json:"stage"`
}

func (d *DB) RecordContainment(id int64, kind, target, reason, stage string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := d.ExecContext(ctx, `INSERT INTO task_containment_events(task_id,kind,target,reason,stage) VALUES ($1,$2,left($3,255),left($4,256),$5)`, id, kind, target, reason, stage)
	return err
}
func (d *DB) ContainmentEvents(ctx context.Context, id int64) ([]ContainmentEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,created_at,kind,target,reason,stage FROM task_containment_events WHERE task_id=$1 ORDER BY id DESC LIMIT 50`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := []ContainmentEvent{}
	for rows.Next() {
		var e ContainmentEvent
		if err := rows.Scan(&e.ID, &e.Time, &e.Kind, &e.Target, &e.Reason, &e.Stage); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// ContainmentEvent returns one of a task's recorded denials; sql.ErrNoRows when the task has no
// event with that id, so another task's record is never read through this task.
func (d *DB) ContainmentEvent(ctx context.Context, taskID, eventID int64) (ContainmentEvent, error) {
	var e ContainmentEvent
	err := d.QueryRowContext(ctx, `SELECT id,created_at,kind,target,reason,stage FROM task_containment_events WHERE task_id=$1 AND id=$2`, taskID, eventID).
		Scan(&e.ID, &e.Time, &e.Kind, &e.Target, &e.Reason, &e.Stage)
	return e, err
}
