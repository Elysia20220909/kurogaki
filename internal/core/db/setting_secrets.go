package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// Secrets kept in the settings table, at rest (RFC 0006). The value column holds
// either a sealed value (secretbox.Prefix) or, on a database written before this,
// the plaintext. Reads accept both; writes seal; EncryptLegacySecretSettings
// converts what is left. Only the callers know which settings are secrets: the
// ordinary GetSetting / SetSetting never seal or open anything.

// SettingSecretPurpose is the secretbox purpose of secrets kept in settings.
const SettingSecretPurpose = "setting-secret"

var (
	// ErrNoSettingSecretBox is returned when the legacy values are to be encrypted but no box is set.
	ErrNoSettingSecretBox = errors.New("no encryption key is set for secrets kept in settings")
	// ErrSettingSecretSealed rejects a value that already looks like a sealed one:
	// stored as given it would be read back as a value that does not open.
	ErrSettingSecretSealed = errors.New(locale.T("「") + secretbox.Prefix + locale.T("」で始まる値は保存できません"))
)

// SetSettingSecretBox sets the box that seals secrets kept in settings. The server
// sets it once at startup, before it serves. Without a box, sealed values are
// unreadable (never returned as the value) and writes keep the plaintext form of
// older versions.
func (d *DB) SetSettingSecretBox(b *secretbox.Box) { d.settingSecrets = b }

// settingSecretContext binds a sealed value to its settings key, so a value copied
// to another key does not open there.
func settingSecretContext(key string) []byte { return []byte("settings.value/" + key) }

// sealSettingSecret returns what to store for value under key. An empty value
// stays empty: "not set" has nothing to hide and must stay recognizable.
func (d *DB) sealSettingSecret(key, value string) (string, error) {
	if value == "" || d.settingSecrets == nil {
		return value, nil
	}
	return d.settingSecrets.Seal([]byte(value), settingSecretContext(key))
}

// openSettingSecret turns a stored value into the secret itself. A sealed value
// that does not open (another master key, another settings key, a damaged value,
// no box) yields an empty value and unreadable=true: callers treat an empty value
// as "not set", so ciphertext is never used as the secret.
func (d *DB) openSettingSecret(key, stored string) (value string, unreadable bool) {
	if stored == "" {
		return "", false
	}
	if !secretbox.IsSealed(stored) {
		return stored, false // written before RFC 0006, or by a process without a box
	}
	plain, err := d.settingSecrets.Open(stored, settingSecretContext(key))
	if err != nil || len(plain) == 0 {
		return "", true
	}
	return string(plain), false
}

// SetSecretSetting stores a secret setting, sealed. An empty value clears it.
func (d *DB) SetSecretSetting(key, value string) error {
	if secretbox.IsSealed(value) {
		return ErrSettingSecretSealed
	}
	stored, err := d.sealSettingSecret(key, value)
	if err != nil {
		return err
	}
	return d.SetSetting(key, stored)
}

// GetSecretSetting returns a secret setting. unreadable reports a stored value
// that does not open; value is then empty.
func (d *DB) GetSecretSetting(key string) (value string, unreadable bool, err error) {
	stored, _, err := d.GetSetting(key)
	if err != nil {
		return "", false, err
	}
	value, unreadable = d.openSettingSecret(key, stored)
	return value, unreadable, nil
}

// SettingSecretMigration reports one EncryptLegacySecretSettings run. It names settings keys, never values.
type SettingSecretMigration struct {
	Encrypted  int      // plaintext values sealed by this run
	Unreadable []string // settings keys whose sealed value does not open with the current key
}

// EncryptLegacySecretSettings seals the plaintext values of the given settings
// keys. It can run any number of times and can be interrupted anywhere: each row
// is changed by one UPDATE that only applies while the row still holds the
// plaintext it read, so a row is always either the old plaintext or a sealed
// value that was checked to open before it was written.
func (d *DB) EncryptLegacySecretSettings(ctx context.Context, keys []string) (SettingSecretMigration, error) {
	return d.encryptLegacySecretSettings(ctx, keys, settingMigrationHooks{})
}

// settingMigrationHooks exist for the tests: beforeWrite stands in for an operator
// saving the setting while the run works on it, afterWrite for an interruption.
type settingMigrationHooks struct {
	beforeWrite func(key string)
	afterWrite  func(key string) error
}

func (d *DB) encryptLegacySecretSettings(ctx context.Context, keys []string, hooks settingMigrationHooks) (SettingSecretMigration, error) {
	var out SettingSecretMigration
	if d.settingSecrets == nil {
		return out, ErrNoSettingSecretBox
	}
	for _, key := range keys {
		var stored string
		err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && stored == "") {
			continue
		}
		if err != nil {
			return out, err
		}
		aad := settingSecretContext(key)
		if secretbox.IsSealed(stored) {
			if _, err := d.settingSecrets.Open(stored, aad); err != nil {
				out.Unreadable = append(out.Unreadable, key)
			}
			continue
		}
		sealed, err := d.settingSecrets.Seal([]byte(stored), aad)
		if err != nil {
			return out, err
		}
		if back, err := d.settingSecrets.Open(sealed, aad); err != nil || string(back) != stored {
			return out, errors.New("a sealed setting did not open again; the row was left unchanged")
		}
		if hooks.beforeWrite != nil {
			hooks.beforeWrite(key)
		}
		// Compare-and-swap on the plaintext: a value the operator saved in between wins.
		res, err := d.ExecContext(ctx, `UPDATE settings SET value=$1, updated_at=now() WHERE key=$2 AND value=$3`, sealed, key, stored)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out.Encrypted++
		}
		if hooks.afterWrite != nil {
			if err := hooks.afterWrite(key); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}
