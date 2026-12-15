package db

import (
	"context"
	"errors"
	"strconv"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// llm_profiles.api_key at rest (RFC 0006). The column holds either a sealed value
// (secretbox.Prefix) or, on a database written before this, the plaintext key.
// Reads accept both; writes seal; EncryptLegacyProfileKeys converts what is left.

// ProfileKeyPurpose is the secretbox purpose of llm_profiles.api_key.
const ProfileKeyPurpose = "llm-profile-api-key"

// ProfileProxyPurpose is the secretbox purpose of llm_profiles.proxy (RFC 0006, item 5).
const ProfileProxyPurpose = "llm-profile-proxy"

var (
	// ErrNoProfileKeyBox is returned when the legacy keys are to be encrypted but no box is set.
	ErrNoProfileKeyBox = errors.New("no encryption key is set for LLM profile API keys")
	// ErrProfileKeySealed rejects an API key that already looks like a sealed value:
	// stored as given it would be read back as a value that does not open.
	ErrProfileKeySealed = errors.New("the API key must not start with " + secretbox.Prefix)
	// ErrNoProfileProxyBox is returned when legacy profile proxies are migrated without a box.
	ErrNoProfileProxyBox = errors.New("no encryption key is set for LLM profile proxies")
	// ErrProfileProxySealed rejects a proxy URL that already looks like a sealed value.
	ErrProfileProxySealed = errors.New("the proxy URL must not start with a sealed prefix")
)

// SetProfileKeyBox sets the box that seals llm_profiles.api_key. The server sets it
// once at startup, before it serves. Without a box, sealed keys are unreadable
// (never returned as a key) and writes keep the plaintext form of older versions.
func (d *DB) SetProfileKeyBox(b *secretbox.Box) { d.profileKeys = b }

// SetProfileProxyBox sets the box that seals llm_profiles.proxy (RFC 0006).
func (d *DB) SetProfileProxyBox(b *secretbox.Box) { d.profileProxies = b }

func profileProxyContext(id int64) []byte {
	return []byte("llm_profiles.proxy/" + strconv.FormatInt(id, 10))
}

func (d *DB) sealProfileProxy(id int64, proxy string) (string, error) {
	if proxy == "" || d.profileProxies == nil {
		return proxy, nil
	}
	return d.profileProxies.Seal([]byte(proxy), profileProxyContext(id))
}

// openProfileProxy replaces a sealed llm_profiles.proxy with the plaintext URL.
// Fail-closed: if a sealed proxy cannot open (wrong key, wrong row, damaged value, no box),
// Proxy is cleared and ProxyUnreadable is set so callers refuse to bypass to direct egress.
func (d *DB) openProfileProxy(p *LLMProfile) {
	stored := p.Proxy
	p.Proxy, p.ProxyUnreadable = "", false
	if stored == "" {
		return
	}
	if !secretbox.IsSealed(stored) {
		p.Proxy = stored
		return
	}
	plain, err := d.profileProxies.Open(stored, profileProxyContext(p.ID))
	if err != nil || len(plain) == 0 {
		p.ProxyUnreadable = true
		return
	}
	p.Proxy = string(plain)
}

// profileKeyContext binds a sealed key to its column and row, so a value copied
// into another row or another column does not open there.
func profileKeyContext(id int64) []byte {
	return []byte("llm_profiles.api_key/" + strconv.FormatInt(id, 10))
}

// sealProfileKey returns what to store for key in row id.
func (d *DB) sealProfileKey(id int64, key string) (string, error) {
	if key == "" || d.profileKeys == nil {
		return key, nil
	}
	return d.profileKeys.Seal([]byte(key), profileKeyContext(id))
}

// openProfileKey replaces the stored value a scan left in p.APIKey with the key
// itself. A sealed value that does not open (another master key, another row, a
// damaged value, no box) leaves the key empty and sets APIKeyUnreadable: callers
// already treat an empty key as "not configured", so ciphertext is never sent to
// a provider as a key.
func (d *DB) openProfileKey(p *LLMProfile) {
	stored := p.APIKey
	p.APIKey, p.APIKeyUnreadable = "", false
	if stored == "" {
		return
	}
	if !secretbox.IsSealed(stored) {
		p.APIKey = stored // written before RFC 0006, or by a process without a box
		return
	}
	plain, err := d.profileKeys.Open(stored, profileKeyContext(p.ID))
	if err != nil || len(plain) == 0 {
		p.APIKeyUnreadable = true
		return
	}
	p.APIKey = string(plain)
}

// markUnreadableProfileKeys sets APIKeyUnreadable on the listed profiles whose
// sealed key does not open. The list itself never carries a key.
func (d *DB) markUnreadableProfileKeys(ps []*LLMProfile) error {
	if len(ps) == 0 {
		return nil
	}
	rows, err := d.Query(`SELECT id, api_key FROM llm_profiles WHERE api_key LIKE $1 OR api_key LIKE $2`, secretbox.PrefixV2+"%", secretbox.Prefix+"%")
	if err != nil {
		return err
	}
	defer rows.Close()
	unreadable := map[int64]bool{}
	for rows.Next() {
		probe := LLMProfile{}
		if err := rows.Scan(&probe.ID, &probe.APIKey); err != nil {
			return err
		}
		d.openProfileKey(&probe)
		unreadable[probe.ID] = probe.APIKeyUnreadable
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range ps {
		p.APIKeyUnreadable = unreadable[p.ID]
	}
	return nil
}

// ProfileKeyMigration reports one EncryptLegacyProfileKeys run. It names profiles, never keys.
type ProfileKeyMigration struct {
	Encrypted  int      // plaintext keys sealed by this run
	Unreadable []string // names of profiles whose sealed key does not open with the current key
}

// EncryptLegacyProfileKeys seals every plaintext llm_profiles.api_key. It can run
// any number of times and can be interrupted anywhere: each row is changed by one
// UPDATE that only applies while the row still holds the plaintext it read, so a
// row is always either the old plaintext or a sealed value that was checked to
// open before it was written.
func (d *DB) EncryptLegacyProfileKeys(ctx context.Context) (ProfileKeyMigration, error) {
	return d.encryptLegacyProfileKeys(ctx, nil, legacyKeyHooks{})
}

// legacyKeyHooks let the tests stop or interleave a run. beforeWrite runs after a
// row was read and before it is rewritten; afterRow runs after the rewrite.
type legacyKeyHooks struct {
	beforeWrite func(id int64)
	afterRow    func(id int64) error
}

// encryptLegacyProfileKeys does the work. onlyIDs (nil = every row) and the hooks
// exist for the tests: a shared test database must not have other rows sealed
// under a throwaway key, and the hooks simulate an interruption or a concurrent save.
func (d *DB) encryptLegacyProfileKeys(ctx context.Context, onlyIDs []int64, hooks legacyKeyHooks) (ProfileKeyMigration, error) {
	var out ProfileKeyMigration
	if d.profileKeys == nil {
		return out, ErrNoProfileKeyBox
	}
	type row struct {
		id           int64
		name, stored string
	}
	rows, err := d.QueryContext(ctx, `SELECT id, name, api_key FROM llm_profiles WHERE COALESCE(api_key,'') <> '' ORDER BY id`)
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
		if secretbox.IsSealed(r.stored) {
			if _, err := d.profileKeys.Open(r.stored, profileKeyContext(r.id)); err != nil {
				out.Unreadable = append(out.Unreadable, r.name)
			}
			continue
		}
		sealed, err := d.profileKeys.Seal([]byte(r.stored), profileKeyContext(r.id))
		if err != nil {
			return out, err
		}
		if back, err := d.profileKeys.Open(sealed, profileKeyContext(r.id)); err != nil || string(back) != r.stored {
			return out, errors.New("a sealed LLM profile API key did not open again; the row was left unchanged")
		}
		if hooks.beforeWrite != nil {
			hooks.beforeWrite(r.id)
		}
		// Compare-and-swap on the plaintext: a key the operator saved in between wins.
		res, err := d.ExecContext(ctx, `UPDATE llm_profiles SET api_key=$1 WHERE id=$2 AND api_key=$3`, sealed, r.id, r.stored)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out.Encrypted++
		}
		if hooks.afterRow != nil {
			if err := hooks.afterRow(r.id); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// ProfileProxyMigration reports one EncryptLegacyProfileProxies run. It names profiles, never proxy URLs.
type ProfileProxyMigration struct {
	Encrypted  int
	Unreadable []string
}

// EncryptLegacyProfileProxies seals every plaintext llm_profiles.proxy (RFC 0006, item 5).
func (d *DB) EncryptLegacyProfileProxies(ctx context.Context) (ProfileProxyMigration, error) {
	var out ProfileProxyMigration
	if d.profileProxies == nil {
		return out, ErrNoProfileProxyBox
	}
	type row struct {
		id           int64
		name, stored string
	}
	rows, err := d.QueryContext(ctx, `SELECT id, name, proxy FROM llm_profiles WHERE COALESCE(proxy,'') <> '' ORDER BY id`)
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
	for _, r := range todo {
		if secretbox.IsSealed(r.stored) {
			if _, err := d.profileProxies.Open(r.stored, profileProxyContext(r.id)); err != nil {
				out.Unreadable = append(out.Unreadable, r.name)
			}
			continue
		}
		sealed, err := d.profileProxies.Seal([]byte(r.stored), profileProxyContext(r.id))
		if err != nil {
			return out, err
		}
		if back, err := d.profileProxies.Open(sealed, profileProxyContext(r.id)); err != nil || string(back) != r.stored {
			return out, errors.New("a sealed LLM profile proxy did not open again; the row was left unchanged")
		}
		res, err := d.ExecContext(ctx, `UPDATE llm_profiles SET proxy=$1 WHERE id=$2 AND proxy=$3`, sealed, r.id, r.stored)
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out.Encrypted++
		}
	}
	return out, nil
}
