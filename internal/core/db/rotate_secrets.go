package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// MasterKeyRotation reports counts of re-encrypted rows per table during a master
// key rotation (RFC 0006). No secret values are ever recorded.
type MasterKeyRotation struct {
	ProfileKeys          int
	ProfileProxies       int
	Settings             int
	NotificationChannels int
	MCPServers           int
	CustomTools          int
	SecuritySources      int
}

const (
	securitySourceRotatePurpose = "security-source-credentials"
	securitySourceRotateContext = "security_sources.secret_cipher"
)

// RotateMasterKey re-encrypts every secretbox-sealed secret in the database from
// oldMaster to newMaster inside a single transaction (RFC 0006, item 7).
//
// Fail-closed: if any sealed row cannot be opened with oldMaster (or fails round-trip
// verification under newMaster), the transaction is rolled back and zero rows change.
func (d *DB) RotateMasterKey(ctx context.Context, oldMaster, newMaster []byte) (MasterKeyRotation, error) {
	var out MasterKeyRotation
	if len(oldMaster) < secretbox.MinMasterLen || len(newMaster) < secretbox.MinMasterLen {
		return out, secretbox.ErrNoKey
	}

	type boxPair struct {
		oldBox, newBox *secretbox.Box
	}
	makePair := func(purpose string) (boxPair, error) {
		ob, err := secretbox.New(oldMaster, purpose)
		if err != nil {
			return boxPair{}, err
		}
		nb, err := secretbox.New(newMaster, purpose)
		if err != nil {
			return boxPair{}, err
		}
		return boxPair{oldBox: ob, newBox: nb}, nil
	}

	profKeyBoxes, err := makePair(ProfileKeyPurpose)
	if err != nil {
		return out, err
	}
	profProxyBoxes, err := makePair(ProfileProxyPurpose)
	if err != nil {
		return out, err
	}
	settingBoxes, err := makePair(SettingSecretPurpose)
	if err != nil {
		return out, err
	}
	channelBoxes, err := makePair(ChannelConfigPurpose)
	if err != nil {
		return out, err
	}
	mcpBoxes, err := makePair(MCPEnvPurpose)
	if err != nil {
		return out, err
	}
	toolBoxes, err := makePair(CustomToolSecretPurpose)
	if err != nil {
		return out, err
	}
	sourceBoxes, err := makePair(securitySourceRotatePurpose)
	if err != nil {
		return out, err
	}

	reencrypt := func(p boxPair, stored string, aad []byte) (string, error) {
		plain, err := p.oldBox.Open(stored, aad)
		if err != nil {
			return "", err
		}
		sealed, err := p.newBox.Seal(plain, aad)
		if err != nil {
			return "", err
		}
		if back, err := p.newBox.Open(sealed, aad); err != nil || string(back) != string(plain) {
			return "", errors.New("re-encrypted value failed verification")
		}
		return sealed, nil
	}

	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	// 1 & 2. llm_profiles.api_key and llm_profiles.proxy
	{
		type row struct {
			id            int64
			apiKey, proxy string
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(api_key,''), COALESCE(proxy,'') FROM llm_profiles ORDER BY id FOR UPDATE`)
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.apiKey, &r.proxy); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			if secretbox.IsSealed(r.apiKey) {
				sealed, err := reencrypt(profKeyBoxes, r.apiKey, profileKeyContext(r.id))
				if err != nil {
					return out, fmt.Errorf("rotate llm_profiles.api_key id=%d: %w", r.id, err)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, sealed, r.id); err != nil {
					return out, err
				}
				out.ProfileKeys++
			}
			if secretbox.IsSealed(r.proxy) {
				sealed, err := reencrypt(profProxyBoxes, r.proxy, profileProxyContext(r.id))
				if err != nil {
					return out, fmt.Errorf("rotate llm_profiles.proxy id=%d: %w", r.id, err)
				}
				if _, err := tx.ExecContext(ctx, `UPDATE llm_profiles SET proxy=$1 WHERE id=$2`, sealed, r.id); err != nil {
					return out, err
				}
				out.ProfileProxies++
			}
		}
	}

	// 3. settings (all sealed rows)
	{
		type row struct{ key, val string }
		rows, err := tx.QueryContext(ctx, `SELECT key, value FROM settings WHERE value LIKE $1 OR value LIKE $2 ORDER BY key FOR UPDATE`, secretbox.PrefixV2+"%", secretbox.Prefix+"%")
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.key, &r.val); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			sealed, err := reencrypt(settingBoxes, r.val, settingSecretContext(r.key))
			if err != nil {
				return out, fmt.Errorf("rotate settings key=%s: %w", r.key, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE settings SET value=$1 WHERE key=$2`, sealed, r.key); err != nil {
				return out, err
			}
			out.Settings++
		}
	}

	// 4. notification_channels.config
	{
		type row struct {
			id  int64
			cfg []byte
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, config FROM notification_channels ORDER BY id FOR UPDATE`)
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.cfg); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			sealedStr, ok := sealedJSONEnvelope(r.cfg)
			if !ok {
				continue
			}
			newSealed, err := reencrypt(channelBoxes, sealedStr, channelConfigContext(r.id))
			if err != nil {
				return out, fmt.Errorf("rotate notification_channels id=%d: %w", r.id, err)
			}
			envJSON, err := json.Marshal(map[string]string{sealedConfigKey: newSealed})
			if err != nil {
				return out, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE notification_channels SET config=$1 WHERE id=$2`, string(envJSON), r.id); err != nil {
				return out, err
			}
			out.NotificationChannels++
		}
	}

	// 5. mcp_servers.env
	{
		type row struct {
			id  int64
			env []byte
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, env FROM mcp_servers ORDER BY id FOR UPDATE`)
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.env); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			sealedStr, ok := sealedJSONEnvelope(r.env)
			if !ok {
				continue
			}
			newSealed, err := reencrypt(mcpBoxes, sealedStr, mcpEnvContext(r.id))
			if err != nil {
				return out, fmt.Errorf("rotate mcp_servers id=%d: %w", r.id, err)
			}
			envJSON, err := json.Marshal(map[string]string{sealedConfigKey: newSealed})
			if err != nil {
				return out, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE mcp_servers SET env=$1 WHERE id=$2`, string(envJSON), r.id); err != nil {
				return out, err
			}
			out.MCPServers++
		}
	}

	// 6. tools.exec (_sealed_headers / _sealed_proxy)
	{
		type row struct {
			key  string
			exec []byte
		}
		rows, err := tx.QueryContext(ctx, `SELECT key, exec FROM tools WHERE system=false AND kind='http' ORDER BY key FOR UPDATE`)
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.key, &r.exec); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			var obj map[string]json.RawMessage
			if json.Unmarshal(r.exec, &obj) != nil || obj == nil {
				continue
			}
			changed := false
			ctxBytes := toolSecretContext(r.key)
			for _, field := range []string{sealedToolHeadersKey, sealedToolProxyKey} {
				rawVal, ok := obj[field]
				if !ok {
					continue
				}
				var sealedStr string
				if json.Unmarshal(rawVal, &sealedStr) != nil || !secretbox.IsSealed(sealedStr) {
					continue
				}
				newSealed, err := reencrypt(toolBoxes, sealedStr, ctxBytes)
				if err != nil {
					return out, fmt.Errorf("rotate tools.exec key=%s field=%s: %w", r.key, field, err)
				}
				obj[field], _ = json.Marshal(newSealed)
				changed = true
			}
			if changed {
				updated, err := json.Marshal(obj)
				if err != nil {
					return out, err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE tools SET exec=$1 WHERE key=$2 AND system=false`, string(updated), r.key); err != nil {
					return out, err
				}
				out.CustomTools++
			}
		}
	}

	// 7. security_sources.secret_cipher (if any sealed values exist)
	{
		type row struct {
			id     string
			cipher []byte
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, secret_cipher FROM security_sources WHERE octet_length(secret_cipher) > 0 ORDER BY id FOR UPDATE`)
		if err != nil {
			return out, err
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.cipher); err != nil {
				rows.Close()
				return out, err
			}
			list = append(list, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return out, err
		}
		for _, r := range list {
			s := string(r.cipher)
			if !secretbox.IsSealed(s) {
				continue
			}
			newSealed, err := reencrypt(sourceBoxes, s, []byte(securitySourceRotateContext))
			if err != nil {
				return out, fmt.Errorf("rotate security_sources id=%s: %w", strconv.Quote(r.id), err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_sources SET secret_cipher=$1 WHERE id=$2`, []byte(newSealed), r.id); err != nil {
				return out, err
			}
			out.SecuritySources++
		}
	}

	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}
