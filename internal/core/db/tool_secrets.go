package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// Custom HTTP tool secrets at rest (RFC 0006, third stage, item 4).
//
// Inside tools.exec JSONB for kind="http", non-secret fields (url, method, body,
// timeout_ms, use_recording_proxy) remain plaintext JSON so the editor and SQL
// remain simple, while "headers" and "proxy" are sealed into "_sealed_headers"
// and "_sealed_proxy" bound to "tools.exec/<key>".

const (
	// CustomToolSecretPurpose is the secretbox purpose of custom HTTP tools.exec secrets.
	CustomToolSecretPurpose = "custom-tool-secret"
	sealedToolHeadersKey    = "_sealed_headers"
	sealedToolProxyKey      = "_sealed_proxy"
)

var (
	// ErrNoToolSecretBox is returned when EncryptLegacyToolSecrets runs without a box.
	ErrNoToolSecretBox = errors.New("no encryption key is set for custom HTTP tool secrets")
	// ErrToolExecSealed rejects user-supplied exec JSON containing reserved sealed keys.
	ErrToolExecSealed = errors.New(locale.T("カスタムツールの exec に予約キー（_sealed_headers / _sealed_proxy）は指定できません"))
)

// SetToolSecretBox sets the box that seals custom HTTP tool headers and proxy URLs.
func (d *DB) SetToolSecretBox(b *secretbox.Box) { d.toolSecrets = b }

func toolSecretContext(key string) []byte {
	return []byte("tools.exec/" + key)
}

func checkToolExec(kind string, exec json.RawMessage) error {
	if kind != "http" {
		return nil
	}
	trimmed := bytes.TrimSpace(exec)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil
	}
	if _, has := obj[sealedToolHeadersKey]; has {
		return ErrToolExecSealed
	}
	if _, has := obj[sealedToolProxyKey]; has {
		return ErrToolExecSealed
	}
	return nil
}

// sealToolExec seals non-empty headers and proxy inside an HTTP tool's exec JSON.
// Non-HTTP tools and DBs without a box are left untouched.
func (d *DB) sealToolExec(key, kind string, exec json.RawMessage) (json.RawMessage, error) {
	if kind != "http" || d.toolSecrets == nil {
		return exec, nil
	}
	trimmed := bytes.TrimSpace(exec)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return exec, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return exec, nil
	}
	if err := checkToolExec(kind, trimmed); err != nil {
		return nil, err
	}

	ctxBytes := toolSecretContext(key)
	changed := false

	if rawHdrs, has := obj["headers"]; has {
		var hdrs map[string]string
		if err := json.Unmarshal(rawHdrs, &hdrs); err == nil && len(hdrs) > 0 {
			plainHdrs, err := json.Marshal(hdrs)
			if err != nil {
				return nil, err
			}
			sealed, err := d.toolSecrets.Seal(plainHdrs, ctxBytes)
			if err != nil {
				return nil, err
			}
			sealedJSON, err := json.Marshal(sealed)
			if err != nil {
				return nil, err
			}
			delete(obj, "headers")
			obj[sealedToolHeadersKey] = sealedJSON
			changed = true
		}
	}

	if rawProxy, has := obj["proxy"]; has {
		var proxyStr string
		if err := json.Unmarshal(rawProxy, &proxyStr); err == nil && strings.TrimSpace(proxyStr) != "" {
			sealed, err := d.toolSecrets.Seal([]byte(strings.TrimSpace(proxyStr)), ctxBytes)
			if err != nil {
				return nil, err
			}
			sealedJSON, err := json.Marshal(sealed)
			if err != nil {
				return nil, err
			}
			delete(obj, "proxy")
			obj[sealedToolProxyKey] = sealedJSON
			changed = true
		}
	}

	if !changed {
		return exec, nil
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(out), nil
}

// openToolExec opens any sealed headers / proxy envelopes inside an HTTP tool's exec JSON.
// Fail-closed: unreadable envelopes are stripped, replaced with empty values, and flagged
// via HeadersUnreadable / ProxyUnreadable so runtime execution refuses to proceed.
func (d *DB) openToolExec(t *Tool) {
	if t == nil || t.Kind != "http" {
		return
	}
	t.HeadersUnreadable, t.ProxyUnreadable = false, false
	trimmed := bytes.TrimSpace(t.Exec)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return
	}
	ctxBytes := toolSecretContext(t.Key)
	changed := false

	if rawSealed, has := obj[sealedToolHeadersKey]; has {
		delete(obj, sealedToolHeadersKey)
		changed = true
		var sealed string
		if err := json.Unmarshal(rawSealed, &sealed); err == nil && secretbox.IsSealed(sealed) {
			plain, err := d.toolSecrets.Open(sealed, ctxBytes)
			var hdrs map[string]string
			if err == nil && json.Unmarshal(plain, &hdrs) == nil && hdrs != nil {
				obj["headers"] = json.RawMessage(plain)
			} else {
				t.HeadersUnreadable = true
				obj["headers"] = json.RawMessage(`{}`)
			}
		} else {
			t.HeadersUnreadable = true
			obj["headers"] = json.RawMessage(`{}`)
		}
	}

	if rawSealed, has := obj[sealedToolProxyKey]; has {
		delete(obj, sealedToolProxyKey)
		changed = true
		var sealed string
		if err := json.Unmarshal(rawSealed, &sealed); err == nil && secretbox.IsSealed(sealed) {
			plain, err := d.toolSecrets.Open(sealed, ctxBytes)
			if err == nil && len(plain) > 0 {
				proxyJSON, _ := json.Marshal(string(plain))
				obj["proxy"] = proxyJSON
			} else {
				t.ProxyUnreadable = true
				obj["proxy"] = json.RawMessage(`""`)
			}
		} else {
			t.ProxyUnreadable = true
			obj["proxy"] = json.RawMessage(`""`)
		}
	}

	if changed {
		if out, err := json.Marshal(obj); err == nil {
			t.Exec = json.RawMessage(out)
		}
	}
}

// preserveToolExecSealed copies existing sealed envelopes from existingRaw into newRaw
// when an update preserves unreadable secrets without replacing them.
func preserveToolExecSealed(existingRaw, newRaw json.RawMessage, keepHeaders, keepProxy bool) json.RawMessage {
	var oldObj, newObj map[string]json.RawMessage
	if json.Unmarshal(existingRaw, &oldObj) != nil || json.Unmarshal(newRaw, &newObj) != nil || oldObj == nil || newObj == nil {
		return newRaw
	}
	if keepHeaders {
		if v, ok := oldObj[sealedToolHeadersKey]; ok {
			delete(newObj, "headers")
			newObj[sealedToolHeadersKey] = v
		}
	}
	if keepProxy {
		if v, ok := oldObj[sealedToolProxyKey]; ok {
			delete(newObj, "proxy")
			newObj[sealedToolProxyKey] = v
		}
	}
	out, err := json.Marshal(newObj)
	if err != nil {
		return newRaw
	}
	return json.RawMessage(out)
}

// ToolSecretMigration reports one EncryptLegacyToolSecrets run. It names tool keys, never secrets.
type ToolSecretMigration struct {
	Encrypted  int
	Unreadable []string
}

// EncryptLegacyToolSecrets seals plaintext headers and proxy fields in existing HTTP custom tools.
func (d *DB) EncryptLegacyToolSecrets(ctx context.Context) (ToolSecretMigration, error) {
	var out ToolSecretMigration
	if d.toolSecrets == nil {
		return out, ErrNoToolSecretBox
	}
	type row struct {
		key  string
		exec []byte
	}
	rows, err := d.QueryContext(ctx, `SELECT key, exec FROM tools WHERE system=false AND kind='http' ORDER BY key`)
	if err != nil {
		return out, err
	}
	var todo []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.key, &r.exec); err != nil {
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
		var obj map[string]json.RawMessage
		if json.Unmarshal(r.exec, &obj) != nil || obj == nil {
			continue
		}
		// Check readability of any already-sealed fields first.
		probe := &Tool{Key: r.key, Kind: "http", Exec: json.RawMessage(r.exec)}
		d.openToolExec(probe)
		if probe.HeadersUnreadable || probe.ProxyUnreadable {
			out.Unreadable = append(out.Unreadable, r.key)
		}

		// Determine if plaintext headers or proxy still exist alongside or without sealed fields.
		hasPlainHeaders := false
		if rawH, ok := obj["headers"]; ok {
			var h map[string]string
			if json.Unmarshal(rawH, &h) == nil && len(h) > 0 {
				hasPlainHeaders = true
			}
		}
		hasPlainProxy := false
		if rawP, ok := obj["proxy"]; ok {
			var p string
			if json.Unmarshal(rawP, &p) == nil && strings.TrimSpace(p) != "" {
				hasPlainProxy = true
			}
		}
		if !hasPlainHeaders && !hasPlainProxy {
			continue
		}
		// If the row already carries sealed envelopes (e.g. mixed legacy/sealed), only seal missing ones.
		ctxBytes := toolSecretContext(r.key)
		if hasPlainHeaders {
			var h map[string]string
			_ = json.Unmarshal(obj["headers"], &h)
			plainH, _ := json.Marshal(h)
			sealed, err := d.toolSecrets.Seal(plainH, ctxBytes)
			if err != nil {
				return out, err
			}
			if back, err := d.toolSecrets.Open(sealed, ctxBytes); err != nil || !bytes.Equal(back, plainH) {
				return out, errors.New("sealed custom tool headers did not verify; row left unchanged")
			}
			delete(obj, "headers")
			obj[sealedToolHeadersKey], _ = json.Marshal(sealed)
		}
		if hasPlainProxy {
			var p string
			_ = json.Unmarshal(obj["proxy"], &p)
			p = strings.TrimSpace(p)
			sealed, err := d.toolSecrets.Seal([]byte(p), ctxBytes)
			if err != nil {
				return out, err
			}
			if back, err := d.toolSecrets.Open(sealed, ctxBytes); err != nil || string(back) != p {
				return out, errors.New("sealed custom tool proxy did not verify; row left unchanged")
			}
			delete(obj, "proxy")
			obj[sealedToolProxyKey], _ = json.Marshal(sealed)
		}
		updated, err := json.Marshal(obj)
		if err != nil {
			return out, err
		}
		res, err := d.ExecContext(ctx, `UPDATE tools SET exec=$1 WHERE key=$2 AND system=false AND exec=$3::jsonb`, string(updated), r.key, string(r.exec))
		if err != nil {
			return out, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			out.Encrypted++
		}
	}
	return out, nil
}
