package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/defense/securitysource"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

func (s *Server) registerSecuritySources(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/purple/sources", s.listSecuritySources)
	mux.HandleFunc("POST /api/purple/sources", s.saveSecuritySource)
	mux.HandleFunc("PUT /api/purple/sources/{sourceID}", s.saveSecuritySource)
	mux.HandleFunc("POST /api/purple/sources/{sourceID}/test", s.testSecuritySource)
}

// 接続の認証情報は、マスターキーから用途ごとに導いた鍵で暗号化する（RFC 0006）。
// 保存する値は secretbox の形式（"enc:v1:" で始まる文字列）のバイト列である。
// 結び付ける文脈は列までで、行までは結び付けていない（行の ID が決まる前に暗号化するため）。
const securitySourcePurpose = "security-source-credentials"

var securitySourceContext = []byte("security_sources.secret_cipher")

func (s *Server) sourceBox() (*secretbox.Box, error) {
	box, e := secretbox.New(s.jwtKey, securitySourcePurpose)
	if e != nil {
		return nil, errors.New(locale.T("接続の認証情報を暗号化するキーがありません"))
	}
	return box, nil
}

// legacySourceCipher は、RFC 0006 より前の形式（マスターキーの SHA-256 を鍵にした AES-256-GCM、
// 先頭に nonce、接頭辞なし）を読むためだけに残す。この形式では書かない。
func (s *Server) legacySourceCipher() (cipher.AEAD, error) {
	if len(s.jwtKey) == 0 {
		return nil, errors.New(locale.T("接続の認証情報を暗号化するキーがありません"))
	}
	key := sha256.Sum256(append([]byte("liminwall-security-sources/v1\x00"), s.jwtKey...))
	block, e := aes.NewCipher(key[:])
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func (s *Server) encryptSourceCredentials(c securitysource.Credentials) ([]byte, error) {
	box, e := s.sourceBox()
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return nil, e
	}
	sealed, e := box.Seal(raw, securitySourceContext)
	if e != nil {
		return nil, e
	}
	return []byte(sealed), nil
}

// openSourceCredentials は、保存された値を復号する。新しい形式と、RFC 0006 より前の形式の両方を読む。
func (s *Server) openSourceCredentials(stored []byte) ([]byte, error) {
	if secretbox.IsSealed(string(stored)) {
		box, e := s.sourceBox()
		if e != nil {
			return nil, e
		}
		raw, e := box.Open(string(stored), securitySourceContext)
		if e != nil {
			return nil, errors.New(locale.T("保存された認証情報を復号できませんでした。もう一度入力してください"))
		}
		return raw, nil
	}
	a, e := s.legacySourceCipher()
	if e != nil {
		return nil, e
	}
	if len(stored) < a.NonceSize() {
		return nil, errors.New(locale.T("保存された認証情報を読み取れませんでした。もう一度入力してください"))
	}
	raw, e := a.Open(nil, stored[:a.NonceSize()], stored[a.NonceSize():], []byte("security-source-credentials/v1"))
	if e != nil {
		return nil, errors.New(locale.T("保存された認証情報を復号できませんでした。もう一度入力してください"))
	}
	return raw, nil
}
func (s *Server) securitySourceCredentials(source *db.SecuritySource) (securitysource.Credentials, error) {
	c := securitysource.Credentials{}
	raw, e := s.openSourceCredentials(source.SecretCipher)
	if e != nil {
		return c, e
	}
	if json.Unmarshal(raw, &c) != nil {
		return c, errors.New(locale.T("接続の認証情報の形式が正しくありません"))
	}
	return c, securitysource.ValidateCredentials(c)
}
func sourceError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, securitysource.ErrInvalid), errors.Is(e, db.ErrDefenseInvalid):
		writeErr(w, 400, e.Error())
	case errors.Is(e, db.ErrDefenseConflict):
		writeErr(w, 409, locale.T("接続設定が変更されました。再読み込みしてから、もう一度保存してください"))
	case errors.Is(e, db.ErrSecuritySourceNotFound):
		writeErr(w, 404, e.Error())
	default:
		writeErr(w, 500, locale.T("セキュリティログの接続を処理できませんでした"))
	}
}
func (s *Server) listSecuritySources(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rows, e := pg.ListSecuritySources(r.Context())
	if e != nil {
		sourceError(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"sources": rows})
}
func (s *Server) saveSecuritySource(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name             string                `json:"name"`
		Config           securitysource.Config `json:"config"`
		Enabled          bool                  `json:"enabled"`
		ExpectedRevision int64                 `json:"expected_revision"`
		Username         string                `json:"username"`
		Password         string                `json:"password"`
		Token            string                `json:"token"`
	}
	if !decodePurpleRequestLimit(w, r, &in, 64<<10) {
		return
	}
	var id int64
	if r.Method == http.MethodPut {
		var ok bool
		id, ok = pathInt(r, "sourceID")
		if !ok || id <= 0 {
			writeErr(w, 400, locale.T("接続 ID を確認してください"))
			return
		}
	}
	cfg, e := securitysource.Validate(in.Config)
	if e != nil {
		sourceError(w, e)
		return
	}
	var encrypted []byte
	if in.Username != "" || in.Password != "" || in.Token != "" {
		c := securitysource.Credentials{Username: in.Username, Password: in.Password, Token: in.Token}
		if e = securitysource.ValidateCredentials(c); e != nil {
			sourceError(w, e)
			return
		}
		encrypted, e = s.encryptSourceCredentials(c)
		if e != nil {
			sourceError(w, e)
			return
		}
	}
	if id == 0 && len(encrypted) == 0 {
		writeErr(w, 400, locale.T("接続の認証情報を入力してください"))
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// Credentials are never silently forwarded to a changed endpoint.
	if id > 0 && len(encrypted) == 0 {
		old, e := pg.GetSecuritySource(r.Context(), id)
		if e != nil {
			sourceError(w, e)
			return
		}
		if old.Config.BaseURL != cfg.BaseURL {
			writeErr(w, 400, locale.T("接続アドレスを変更するときは、認証情報を入力し直してください"))
			return
		}
	}
	out, e := pg.SaveSecuritySource(r.Context(), id, in.ExpectedRevision, in.Name, cfg, in.Enabled, encrypted)
	if e != nil {
		sourceError(w, e)
		return
	}
	code := 200
	if id == 0 {
		code = 201
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, out)
}
func (s *Server) testSecuritySource(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "sourceID")
	if !ok || id <= 0 {
		writeErr(w, 400, locale.T("接続 ID を確認してください"))
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	source, e := pg.GetSecuritySource(r.Context(), id)
	if e != nil {
		sourceError(w, e)
		return
	}
	auth, e := s.securitySourceCredentials(source)
	if e != nil {
		writeErr(w, 400, e.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if e = securitysource.Test(ctx, source.Config, auth); e != nil {
		writeErr(w, 502, e.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "detail": locale.T("Splunk 管理 API の接続と認証を確認しました。実際のログ・アラートの検索は、診断の実行ごとに検証します")})
}
