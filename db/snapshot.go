package db

// SnapshotToken returns PostgreSQL's current snapshot (xmin:xmax:in-progress
// ids) as text. Two equal tokens mean no transaction committed or aborted in
// between, in this process or any other, so every read-committed query run
// between them saw the same data. Polled responses use it as their validator.
func (d *DB) SnapshotToken() (string, error) {
	var token string
	err := d.QueryRow(`SELECT pg_current_snapshot()::text`).Scan(&token)
	return token, err
}
