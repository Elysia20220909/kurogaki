package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// mcp_servers.env at rest (RFC 0006, third stage). The env of a stdio server is
// its environment; for http and sse it doubles as the request headers. The whole
// object is sealed, names included: a name such as OPENAI_API_KEY tells which
// service the value opens. The API shows the names (server/mcp_secrets.go).
//
// The column stays JSONB and holds the envelope notification channels use,
//
//	{"_sealed": "enc:v1:..."}
//
// bound to the row. A row written before this holds the plaintext env. Reads
// accept both; writes seal; EncryptLegacyMCPEnvs converts what is left.

// MCPEnvPurpose is the secretbox purpose of mcp_servers.env.
const MCPEnvPurpose = "mcp-server-env"

var (
	// ErrNoMCPEnvBox is returned when the legacy envs are to be encrypted but no box is set.
	ErrNoMCPEnvBox = errors.New("no encryption key is set for MCP server env")
	// ErrMCPEnvSealed rejects an env that carries the envelope's key: stored as
	// given it would be read back as an env that does not open.
	ErrMCPEnvSealed = errors.New(locale.T("MCP サーバーの環境変数・ヘッダーに「") + sealedConfigKey + locale.T("」という名前は使えません"))
	// ErrMCPEnvNotObject rejects an env that is not a JSON object of names and values.
	// Sealed, it would never open as an env; in plaintext every reader takes it for none.
	ErrMCPEnvNotObject = errors.New(locale.T("MCP サーバーの環境変数・ヘッダーは、名前と値の組（JSON のオブジェクト）で指定してください"))
)

// SetMCPEnvBox sets the box that seals mcp_servers.env. The server sets it once at
// startup, before it serves. Without a box, sealed envs are unreadable (never
// handed to a process or a request) and writes keep the plaintext form of older versions.
func (d *DB) SetMCPEnvBox(b *secretbox.Box) { d.mcpEnvs = b }

// HasMCPEnvBox reports whether SetMCPEnvBox was called. Before that, every sealed
// env reads as unreadable, which says nothing about the key.
func (d *DB) HasMCPEnvBox() bool { return d.mcpEnvs != nil }

// mcpEnvContext binds a sealed env to its column and row, so a value copied into
// another row does not open there.
func mcpEnvContext(id int64) []byte {
	return []byte("mcp_servers.env/" + strconv.FormatInt(id, 10))
}

// mcpEnvText is the JSON object to store for env: absent or null is the empty object.
func mcpEnvText(env json.RawMessage) string {
	if s := string(bytes.TrimSpace(env)); s != "" && s != "null" {
		return s
	}
	return "{}"
}

// isMCPEnvObject reports whether raw is a JSON object (null is not one).
func isMCPEnvObject(raw []byte) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil && fields != nil
}

// checkMCPEnv is what SaveMCP accepts for env: absent, null or a JSON object that is
// not an envelope. It runs before any query.
func checkMCPEnv(env json.RawMessage) error {
	if _, isEnvelope := sealedJSONEnvelope(env); isEnvelope {
		return ErrMCPEnvSealed
	}
	if !isMCPEnvObject([]byte(mcpEnvText(env))) {
		return ErrMCPEnvNotObject
	}
	return nil
}

// sealMCPEnv returns the JSON text to store for the env of row id.
func (d *DB) sealMCPEnv(id int64, env json.RawMessage) (string, error) {
	raw := mcpEnvText(env)
	if d.mcpEnvs == nil {
		return raw, nil
	}
	sealed, err := d.mcpEnvs.Seal([]byte(raw), mcpEnvContext(id))
	if err != nil {
		return "", err
	}
	envelope, err := json.Marshal(map[string]string{sealedConfigKey: sealed})
	return string(envelope), err
}

// openMCPEnv replaces the stored value a scan left in m.Env with the env itself.
// An envelope that does not open (another master key, another row, a damaged
// value, no box) leaves an empty env and sets EnvUnreadable: the envelope never
// reaches a process, a request header, the API or a log as if it were the env.
func (d *DB) openMCPEnv(m *MCPServer) {
	m.EnvUnreadable = false
	sealed, isEnvelope := sealedJSONEnvelope(m.Env)
	if !isEnvelope {
		return // written before RFC 0006, or by a process without a box
	}
	plain, err := d.mcpEnvs.Open(sealed, mcpEnvContext(m.ID))
	if err != nil || !isMCPEnvObject(plain) {
		m.Env, m.EnvUnreadable = json.RawMessage(`{}`), true
		return
	}
	m.Env = json.RawMessage(plain)
}

// keepsStoredMCPEnv reports a save that must leave the stored env alone: the
// server's env does not open for this process, and the caller brings no env to
// replace it (the empty object a read of such a server returns counts as none).
// A caller that brings an env replaces the stored one, sealed anew. Whether the
// destination may change meanwhile is the caller's rule (server/mcp_secrets.go).
func keepsStoredMCPEnv(m *MCPServer) bool {
	if !m.EnvUnreadable {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(mcpEnvText(m.Env)), &fields) != nil {
		return true
	}
	return len(fields) == 0
}

// insertSealedMCP inserts a server and seals its env under the id the insert
// returned. One transaction: no reader sees the row without its env, and a
// failure leaves no row.
func (d *DB) insertSealedMCP(m *MCPServer, args string) (int64, error) {
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var id int64
	if err := tx.QueryRow(`INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure) VALUES ($1,$2,NULLIF($3,''),$4,'{}',NULLIF($5,''),$6,$7) RETURNING id`,
		m.Name, m.Transport, m.Command, args, m.URL, m.Enabled, m.Insecure).Scan(&id); err != nil {
		return 0, err
	}
	stored, err := d.sealMCPEnv(id, m.Env)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE mcp_servers SET env=$2 WHERE id=$1`, id, stored); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// MCPEnvMigration reports one EncryptLegacyMCPEnvs run. It names servers, never their env.
type MCPEnvMigration struct {
	Encrypted  int      // plaintext envs sealed by this run
	Unreadable []string // names of servers whose sealed env does not open with the current key
	Skipped    []string // names of servers whose plaintext env is not a JSON object, left as it is
}

// EncryptLegacyMCPEnvs seals every plaintext mcp_servers.env. It can run any
// number of times and can be interrupted anywhere: each row is changed by one
// UPDATE that only applies while the row still holds the env it read, so a row is
// always either the old plaintext or a sealed env that was checked to open before
// it was written. A plaintext env that is not a JSON object (older versions let an
// agent store null, a string or an array) is left as it is and named in Skipped: it
// would not open as an env once sealed, and every reader already takes it for none.
func (d *DB) EncryptLegacyMCPEnvs(ctx context.Context) (MCPEnvMigration, error) {
	return d.encryptLegacyMCPEnvs(ctx, nil, mcpEnvMigrationHooks{})
}

// mcpEnvMigrationHooks exist for the tests: beforeWrite stands in for an operator
// saving the server while the run works on it, afterWrite for an interruption.
type mcpEnvMigrationHooks struct {
	beforeWrite func(id int64)
	afterWrite  func(id int64) error
}

// encryptLegacyMCPEnvs does the work. onlyIDs (nil = every row) exists for the
// tests: a shared test database must not have other rows sealed under a throwaway key.
func (d *DB) encryptLegacyMCPEnvs(ctx context.Context, onlyIDs []int64, hooks mcpEnvMigrationHooks) (MCPEnvMigration, error) {
	var out MCPEnvMigration
	if d.mcpEnvs == nil {
		return out, ErrNoMCPEnvBox
	}
	type row struct {
		id           int64
		name, stored string
	}
	rows, err := d.QueryContext(ctx, `SELECT id, name, env::text FROM mcp_servers ORDER BY id`)
	if err != nil {
		return out, err
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.stored); err != nil {
			rows.Close()
			return out, err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	wanted := map[int64]bool{}
	for _, id := range onlyIDs {
		wanted[id] = true
	}
	for _, r := range todo {
		if onlyIDs != nil && !wanted[r.id] {
			continue
		}
		if sealed, isEnvelope := sealedJSONEnvelope(json.RawMessage(r.stored)); isEnvelope {
			if _, err := d.mcpEnvs.Open(sealed, mcpEnvContext(r.id)); err != nil {
				out.Unreadable = append(out.Unreadable, r.name)
			}
			continue
		}
		if !isMCPEnvObject([]byte(r.stored)) {
			out.Skipped = append(out.Skipped, r.name)
			continue
		}
		stored, err := d.sealMCPEnv(r.id, json.RawMessage(r.stored))
		if err != nil {
			return out, err
		}
		check := MCPServer{ID: r.id, Env: json.RawMessage(stored)}
		d.openMCPEnv(&check)
		if check.EnvUnreadable || !bytes.Equal(check.Env, []byte(r.stored)) {
			return out, errors.New("a sealed MCP server env did not open again; the row was left unchanged")
		}
		if hooks.beforeWrite != nil {
			hooks.beforeWrite(r.id)
		}
		// Compare-and-swap on the env it read: an env the operator saved in between wins.
		res, err := d.ExecContext(ctx, `UPDATE mcp_servers SET env=$1 WHERE id=$2 AND env=$3::jsonb`, stored, r.id, r.stored)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out.Encrypted++
		}
		if hooks.afterWrite != nil {
			if err := hooks.afterWrite(r.id); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}
