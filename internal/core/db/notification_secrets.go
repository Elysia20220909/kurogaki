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

// notification_channels.config at rest (RFC 0006). The whole config is sealed, not
// only its credential fields: for most channels the destination (a webhook URL
// with its token in the path) is itself the credential, and the database layer
// does not know the fields of each kind.
//
// The column stays JSONB. A sealed config is stored as a one-key envelope
//
//	{"_sealed": "enc:v1:..."}
//
// and a row written before this holds the plaintext config. Reads accept both;
// writes seal; EncryptLegacyChannelConfigs converts what is left.

// ChannelConfigPurpose is the secretbox purpose of notification_channels.config.
const ChannelConfigPurpose = "notification-channel-config"

// sealedConfigKey is the envelope's only key. No channel kind has a field of this name.
const sealedConfigKey = "_sealed"

var (
	// ErrNoChannelConfigBox is returned when the legacy configs are to be encrypted but no box is set.
	ErrNoChannelConfigBox = errors.New("no encryption key is set for notification channel configs")
	// ErrChannelConfigSealed rejects a config that carries the envelope's key:
	// stored as given it would be read back as a config that does not open.
	ErrChannelConfigSealed = errors.New(locale.T("通知チャネルの設定に「") + sealedConfigKey + locale.T("」という項目は使えません"))
)

// SetChannelConfigBox sets the box that seals notification_channels.config. The
// server sets it once at startup, before it serves. Without a box, sealed configs
// are unreadable (never handed on as a config) and writes keep the plaintext form
// of older versions.
func (d *DB) SetChannelConfigBox(b *secretbox.Box) { d.channelConfigs = b }

// channelConfigContext binds a sealed config to its column and row, so a value
// copied into another row does not open there.
func channelConfigContext(id int64) []byte {
	return []byte("notification_channels.config/" + strconv.FormatInt(id, 10))
}

// sealedJSONEnvelope reports whether raw is an envelope and returns what it
// wraps. Any object with the envelope's key counts, also a malformed one: it is
// then unreadable rather than taken for a plaintext config. sealed is empty when
// the envelope is not exactly one key holding a string. mcp_servers.env uses the
// same envelope (mcp_secrets.go).
func sealedJSONEnvelope(raw json.RawMessage) (sealed string, isEnvelope bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return "", false
	}
	inner, ok := fields[sealedConfigKey]
	if !ok {
		return "", false
	}
	if len(fields) != 1 || json.Unmarshal(inner, &sealed) != nil {
		return "", true
	}
	return sealed, true
}

// sealChannelConfig returns the JSON text to store for the config of row id.
func (d *DB) sealChannelConfig(id int64, raw json.RawMessage) (string, error) {
	if d.channelConfigs == nil {
		return string(raw), nil
	}
	sealed, err := d.channelConfigs.Seal(raw, channelConfigContext(id))
	if err != nil {
		return "", err
	}
	envelope, err := json.Marshal(map[string]string{sealedConfigKey: sealed})
	return string(envelope), err
}

// openChannelConfig replaces the stored value a scan left in c.Config with the
// config itself. An envelope that does not open (another master key, another row,
// a damaged value, no box) leaves an empty config and sets ConfigUnreadable: the
// envelope never reaches a channel, the API or a log as if it were the config.
func (d *DB) openChannelConfig(c *NotificationChannel) {
	if c == nil {
		return
	}
	c.ConfigUnreadable = false
	sealed, isEnvelope := sealedJSONEnvelope(c.Config)
	if !isEnvelope {
		return // written before RFC 0006, or by a process without a box
	}
	plain, err := d.channelConfigs.Open(sealed, channelConfigContext(c.ID))
	var object map[string]json.RawMessage
	if err != nil || json.Unmarshal(plain, &object) != nil || object == nil {
		c.Config, c.ConfigUnreadable = json.RawMessage(`{}`), true
		return
	}
	c.Config = json.RawMessage(plain)
}

// openDeliveryChannelConfigs opens the channel config each delivery row joined in.
func (d *DB) openDeliveryChannelConfigs(deliveries []*NotificationDelivery) {
	for _, dl := range deliveries {
		d.openChannelConfig(dl.Channel)
	}
}

// insertSealedNotificationChannel inserts a channel and seals its config under
// the id the insert returned. One transaction: no reader sees the row without its
// config, and a failure leaves no row.
func (d *DB) insertSealedNotificationChannel(ctx context.Context, c *NotificationChannel, enabled bool) (int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,'{}',$4,$5,$6) RETURNING id`,
		c.Name, c.Kind, enabled, c.Mode, string(c.Filter), c.RatePerMin).Scan(&id); err != nil {
		return 0, err
	}
	stored, err := d.sealChannelConfig(id, c.Config)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_channels SET config=$2 WHERE id=$1`, id, stored); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// keepsStoredChannelConfig reports a save that must leave the stored config alone:
// the channel's config does not open for this process, and the caller brings no
// config to replace it (the empty object a read of such a channel returns counts
// as none). A caller that brings a config replaces the stored one, sealed anew.
func keepsStoredChannelConfig(c *NotificationChannel) bool {
	if !c.ConfigUnreadable {
		return false
	}
	var fields map[string]json.RawMessage
	if len(c.Config) == 0 || json.Unmarshal(c.Config, &fields) != nil {
		return true
	}
	return len(fields) == 0
}

// updateNotificationChannelKeepingConfig saves every column of c except config. It
// is the update of a channel whose stored config this process cannot open: the
// sealed value stays as it is, so the master key it was sealed under still opens it.
func (d *DB) updateNotificationChannelKeepingConfig(ctx context.Context, c *NotificationChannel, enabled bool) (int64, error) {
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, mode=$5, filter=$6, rate_per_min=$7
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// ChannelConfigMigration reports one EncryptLegacyChannelConfigs run. It names channels, never their config.
type ChannelConfigMigration struct {
	Encrypted  int      // plaintext configs sealed by this run
	Unreadable []string // names of channels whose sealed config does not open with the current key
}

// EncryptLegacyChannelConfigs seals every plaintext notification_channels.config.
// It can run any number of times and can be interrupted anywhere: each row is
// changed by one UPDATE that only applies while the row still holds the config it
// read, so a row is always either the old plaintext or a sealed config that was
// checked to open before it was written.
func (d *DB) EncryptLegacyChannelConfigs(ctx context.Context) (ChannelConfigMigration, error) {
	return d.encryptLegacyChannelConfigs(ctx, nil, channelMigrationHooks{})
}

// channelMigrationHooks exist for the tests: beforeWrite stands in for an operator
// saving the channel while the run works on it, afterWrite for an interruption.
type channelMigrationHooks struct {
	beforeWrite func(id int64)
	afterWrite  func(id int64) error
}

// encryptLegacyChannelConfigs does the work. onlyIDs (nil = every row) exists for
// the tests: a shared test database must not have other rows sealed under a
// throwaway key.
func (d *DB) encryptLegacyChannelConfigs(ctx context.Context, onlyIDs []int64, hooks channelMigrationHooks) (ChannelConfigMigration, error) {
	var out ChannelConfigMigration
	if d.channelConfigs == nil {
		return out, ErrNoChannelConfigBox
	}
	type row struct {
		id           int64
		name, stored string
	}
	rows, err := d.QueryContext(ctx, `SELECT id, name, config::text FROM notification_channels ORDER BY id`)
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
		aad := channelConfigContext(r.id)
		if sealed, isEnvelope := sealedJSONEnvelope(json.RawMessage(r.stored)); isEnvelope {
			if _, err := d.channelConfigs.Open(sealed, aad); err != nil {
				out.Unreadable = append(out.Unreadable, r.name)
			}
			continue
		}
		stored, err := d.sealChannelConfig(r.id, json.RawMessage(r.stored))
		if err != nil {
			return out, err
		}
		check := NotificationChannel{ID: r.id, Config: json.RawMessage(stored)}
		d.openChannelConfig(&check)
		if check.ConfigUnreadable || !bytes.Equal(check.Config, []byte(r.stored)) {
			return out, errors.New("a sealed notification channel config did not open again; the row was left unchanged")
		}
		if hooks.beforeWrite != nil {
			hooks.beforeWrite(r.id)
		}
		// Compare-and-swap on the config it read: a config the operator saved in between wins.
		res, err := d.ExecContext(ctx, `UPDATE notification_channels SET config=$1 WHERE id=$2 AND config=$3::jsonb`, stored, r.id, r.stored)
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
