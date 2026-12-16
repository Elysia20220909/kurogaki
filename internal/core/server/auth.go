package server

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io/fs"
	"log"
	"math"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// passwordMinChars matches the check on the web setup page.
	passwordMinChars = 8
	// passwordMaxBytes is the most bcrypt reads. Argon2id has no such limit, but
	// the web setup page, reset-password.sh and dev_autosetup.py share this rule.
	passwordMaxBytes = 72
)

// 認証エンドポイントが HTTP 応答で返す、利用者に見える文言である。日本語 UI でログインや
// パスワード設定が失敗すると、この文言がそのままトーストに出るので日本語のままにする。資格情報の
// エラー文言はログイン画面（web messages の auth.login.errorCredential）と表記を合わせた。
// token は技術用語なので原文のままにする（ログとコメントは BRIEF 方針上、優先度が最も低く、手を入れない）。
var (
	authErrUnauthorized         = locale.T("認証が必要です")
	authErrTokenInvalid         = locale.T("token が無効か期限切れです")
	authErrPasswordAlreadySet   = locale.T("パスワードはすでに設定されています")
	authErrPasswordEmpty        = locale.T("パスワードを入力してください")
	authErrNewPasswordEmpty     = locale.T("新しいパスワードを入力してください")
	authErrPasswordHash         = locale.T("パスワードの暗号化に失敗しました")
	authErrSaveFailedPrefix     = locale.T("保存に失敗しました: ")
	authErrTokenGen             = locale.T("token の生成に失敗しました")
	authErrBadRequest           = locale.T("リクエストの形式が正しくありません")
	authErrPasswordNotInit      = locale.T("パスワードが初期化されていません。先にパスワードを設定してください")
	authErrCurrentPasswordWrong = locale.T("現在のパスワードが正しくありません")
	authErrBadCredential        = locale.T("ユーザー名またはパスワードが正しくありません")
	authErrPasswordStore        = locale.T("パスワードの設定状態を処理できませんでした")
	authErrPasswordTooShort     = locale.T("パスワードは8文字以上にしてください")
	authErrPasswordTooLong      = locale.T("パスワードは72バイト以下にしてください")
	authErrTooManyAttempts      = locale.T("試行回数が多すぎます。しばらくしてから、もう一度お試しください")
	authErrPasswordBusy         = locale.T("サーバーが混み合っていて、パスワードを確認できませんでした。少し待ってから、もう一度お試しください")
)

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted; created reports that. A file that exists but is
// unreadable, empty or too short stops the start and is left as it is.
func loadOrCreateJWTKey(keyDir, dataDir string) (key []byte, created bool, err error) {
	return loadOrCreateJWTKeyWith(os.ReadFile, keyDir, dataDir)
}

// loadOrCreateJWTKeyWith is loadOrCreateJWTKey with the read of the key files (the
// current and the legacy one) passed in, so that a test can make a file that is
// there and writable fail to read (permissions, an I/O error). Windows and root
// cannot set that up on disk.
func loadOrCreateJWTKeyWith(readKey func(string) ([]byte, error), keyDir, dataDir string) (key []byte, created bool, err error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			// 旧い鍵があるのに読めない・写せないときは、新しい鍵を作らずに止まる。作ると、保存した秘密が
			// 開けなくなり、次の起動からは旧いファイルを見なくなる。旧いファイルは、そのまま残す。
			data, rerr := readKey(legacy)
			switch {
			case rerr == nil:
				if werr := writeMigratedJWTKey(path, data); werr != nil {
					return nil, false, fmt.Errorf(locale.T("%s を %s へ写せません。新しいキーは作りません。%s の書き込みの権限を確認してください: %w"), legacy, path, keyDir, werr)
				}
				_ = os.Remove(legacy)
				log.Printf(locale.T("[auth] JWT キーを %s から %s へ移動(参照できるワークスペースの外へ)"), legacy, path)
			case !errors.Is(rerr, fs.ErrNotExist):
				return nil, false, fmt.Errorf(locale.T("以前の場所の %s を読めません。新しいキーは作りません。ファイルの権限と、マウントの設定を確認してください: %w"), legacy, rerr)
			}
		}
	}
	// このキーは、保存した秘密の暗号化にも使う（RFC 0006）。作り直すと、保存した秘密は開けなくなる。
	// 作るのは、ファイルがないときだけ。読めない・短い・空のときは、上書きせずに起動を止める。
	data, err := readKey(path)
	switch {
	case err == nil:
		k := strings.TrimSpace(string(data))
		if len(k) < 32 {
			return nil, false, fmt.Errorf(locale.T("%s が空か、32 文字より短いです。上書きはしません。元のファイルを戻してください。戻せないときは、このファイルを消してから起動します（保存した API キーなどは入力し直しになります。RFC 0006）"), path)
		}
		return []byte(k), false, nil
	case !errors.Is(err, fs.ErrNotExist):
		return nil, false, fmt.Errorf(locale.T("%s を読めません。上書きはしません。ファイルの権限と、マウントの設定を確認してください: %w"), path, err)
	}
	// Generate 64 alphanumeric chars (~381 bits of entropy, >190 bits even after
	// Grover's algorithm; RFC 0008). Existing 32+ char keys remain accepted above.
	buf := make([]byte, 64)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, false, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	// O_EXCL：あいだに置かれたファイルを上書きしない。
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("write jwt key: %w", err)
	}
	if _, err := f.Write(buf); err != nil {
		f.Close()
		return nil, false, fmt.Errorf("write jwt key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, false, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf(locale.T("[auth] 新しい JWT キーを %s に記録"), path)
	return buf, true, nil
}

// writeMigratedJWTKey writes the key moved from the legacy place to path, which must
// not exist yet (O_EXCL: a file put there meanwhile is not overwritten). A write that
// fails midway removes the file it created, so no partial key is read at the next start.
func writeMigratedJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
	}
	return werr
}

// sessionClaims binds a token to the password it was issued under.
type sessionClaims struct {
	PasswordFingerprint string `json:"pwf,omitempty"`
	jwt.RegisteredClaims
}

// sessionSigningKey derives a dedicated 64-byte HMAC-SHA512 session signing key
// from the master jwt.key using HKDF-SHA3-512 (RFC 0006 item 6 + RFC 0008),
// separating JWT authentication from the master key used to derive secretbox keys.
func sessionSigningKey(master []byte) []byte {
	if len(master) == 0 {
		return nil
	}
	sub, err := hkdf.Key(func() hash.Hash { return sha3.New512() }, master, nil, "liminwall/session-jwt/v2", 64)
	if err != nil {
		return nil
	}
	return sub
}

// passwordFingerprint derives the token's password binding using HMAC-SHA512
// keyed with the separated session signing key (RFC 0006/0008). It is keyed
// because JWT payloads are readable by the browser and must not expose the stored hash.
func passwordFingerprint(key []byte, passwordHash string) string {
	if passwordHash == "" {
		return ""
	}
	mac := hmac.New(sha512.New, sessionSigningKey(key))
	mac.Write([]byte("liminwall-session-v2\x00" + passwordHash))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// passwordFingerprintRawV2 computes the pre-key-separation HS512 fingerprint keyed
// directly with the raw master key, used only to verify legacy HS512 tokens during upgrade.
func passwordFingerprintRawV2(key []byte, passwordHash string) string {
	if passwordHash == "" {
		return ""
	}
	mac := hmac.New(sha512.New, key)
	mac.Write([]byte("liminwall-session-v2\x00" + passwordHash))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// passwordFingerprintLegacy computes the pre-RFC 0008 HMAC-SHA256 fingerprint
// used only when verifying still-unexpired legacy HS256 session tokens.
func passwordFingerprintLegacy(key []byte, passwordHash string) string {
	if passwordHash == "" {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("liminwall-session-v1\x00" + passwordHash))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type sessionCtxKey int

const (
	sessionJTICtxKey sessionCtxKey = iota + 1
	sessionExpCtxKey
)

func sessionJTIFromContext(ctx context.Context) string {
	v, _ := ctx.Value(sessionJTICtxKey).(string)
	return v
}

func sessionExpFromContext(ctx context.Context) time.Time {
	v, _ := ctx.Value(sessionExpCtxKey).(time.Time)
	return v
}

func newSessionJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// signSessionJWT issues a 7-day HS512 token for user Liminwall carrying a unique
// 128-bit jti (for RFC 0009 RED ICE revocation) and password binding (RFC 0006/0008),
// signed with the HKDF-separated session key derived from key.
func signSessionJWT(key []byte, passwordHash string) (string, error) {
	jti, err := newSessionJTI()
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS512, sessionClaims{
		PasswordFingerprint: passwordFingerprint(key, passwordHash),
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   "Liminwall",
			ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(sessionSigningKey(key))
}

// parseSessionJWT returns the claims of a validly signed, non-expired HS512 or
// legacy HS256 token.
func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	claims, _, _, ok := parseSessionJWTWithMode(tokenStr, key)
	return claims, ok
}

// parseSessionJWTWithAlg returns the validated claims and JWT signing algorithm
// ("HS512" for current tokens or "HS256" for legacy pre-RFC 0008 tokens).
func parseSessionJWTWithAlg(tokenStr string, key []byte) (*sessionClaims, string, bool) {
	claims, alg, _, ok := parseSessionJWTWithMode(tokenStr, key)
	return claims, alg, ok
}

// parseSessionJWTWithMode verifies tokenStr first against the HKDF-separated
// session key (HS512 only) and falls back to the legacy raw master key (HS512/HS256)
// so unexpired tokens issued before key separation keep working across an upgrade.
func parseSessionJWTWithMode(tokenStr string, key []byte) (claims *sessionClaims, alg string, legacyRaw bool, ok bool) {
	if sub := sessionSigningKey(key); len(sub) > 0 {
		c := &sessionClaims{}
		if t, err := jwt.ParseWithClaims(tokenStr, c, func(*jwt.Token) (any, error) {
			return sub, nil
		}, jwt.WithValidMethods([]string{
			jwt.SigningMethodHS512.Alg(),
		}), jwt.WithExpirationRequired()); err == nil && t.Valid {
			return c, t.Method.Alg(), false, true
		}
	}
	c := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, c, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{
		jwt.SigningMethodHS512.Alg(),
		jwt.SigningMethodHS256.Alg(),
	}), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return nil, "", false, false
	}
	return c, t.Method.Alg(), true, true
}

// authenticate validates the request's token and writes the error response when
// it fails. Reading the hash on every request means a password changed outside
// this process (reset-password.sh) also ends existing sessions immediately. A
// server without a database has no password to bind to, so only the signature counts.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.authenticateSession(w, r)
	return ok
}

func (s *Server) authenticateSession(w http.ResponseWriter, r *http.Request) (*sessionClaims, bool) {
	claims, errCode, errMsg := s.verifySessionRequest(r)
	if errCode != 0 {
		writeErr(w, errCode, errMsg)
		return nil, false
	}
	return claims, true
}

func (s *Server) verifySessionRequest(r *http.Request) (*sessionClaims, int, string) {
	tok := extractToken(r)
	if tok == "" {
		return nil, http.StatusUnauthorized, authErrUnauthorized
	}
	claims, alg, legacyRaw, ok := parseSessionJWTWithMode(tok, s.jwtKey)
	if !ok {
		return nil, http.StatusUnauthorized, authErrTokenInvalid
	}
	// RFC 0009 RED ICE (Credential Kill / Anti-Reentry): refuse revoked session JTIs immediately.
	if s.ice != nil && claims.ID != "" && s.ice.IsSessionRevoked(claims.ID) {
		return nil, http.StatusUnauthorized, authErrTokenInvalid
	}
	if s.m == nil || s.m.pg == nil {
		return claims, 0, ""
	}
	hash, _, err := s.m.pg.GetSetting(authPassKey)
	if err != nil {
		return nil, http.StatusInternalServerError, authErrPasswordStore
	}
	current := passwordFingerprint(s.jwtKey, hash)
	if legacyRaw {
		if alg == jwt.SigningMethodHS256.Alg() {
			current = passwordFingerprintLegacy(s.jwtKey, hash)
		} else {
			current = passwordFingerprintRawV2(s.jwtKey, hash)
		}
	}
	if hmac.Equal([]byte(claims.PasswordFingerprint), []byte(current)) {
		return claims, 0, ""
	}
	carryover, _, err := s.m.pg.GetSetting(authCarryoverKey)
	if err != nil {
		return nil, http.StatusInternalServerError, authErrPasswordStore
	}
	if !sessionCarriedOver(carryover, claims.PasswordFingerprint, current) {
		return nil, http.StatusUnauthorized, authErrTokenInvalid
	}
	return claims, 0, ""
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if peer, ok := parseAddr(remoteHost(r.RemoteAddr)); ok && inRanges(peer, TrustedProxies) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "liminwall_token",
		Value:    tok,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     "liminwall_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

// passwordPolicyError returns the user-facing reason a new password is rejected,
// or "" when it is acceptable.
func passwordPolicyError(password string) string {
	if utf8.RuneCountInString(password) < passwordMinChars {
		return authErrPasswordTooShort
	}
	if len(password) > passwordMaxBytes {
		return authErrPasswordTooLong
	}
	return ""
}

// acquireLoginAttempt counts a password check against the client's limit and
// writes the 429 response when the client is locked out.
func (s *Server) acquireLoginAttempt(w http.ResponseWriter, r *http.Request) (key string, ok bool) {
	key = loginClientKey(r)
	retryAfter, ok := s.loginLimiter.acquire(key, time.Now())
	if !ok {
		writeLoginLockedOut(w, retryAfter)
	}
	return key, ok
}

// rejectLockedOutLogin writes the 429 response and returns true when the client is
// already locked out. It runs before the request body is read, so a locked-out
// client cannot make the server read one. It counts nothing: acquireLoginAttempt
// still counts the attempt once the password is about to be checked.
func (s *Server) rejectLockedOutLogin(w http.ResponseWriter, r *http.Request) bool {
	retryAfter, locked := s.loginLimiter.lockedFor(loginClientKey(r), time.Now())
	if locked {
		writeLoginLockedOut(w, retryAfter)
	}
	return locked
}

func writeLoginLockedOut(w http.ResponseWriter, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
	writeErr(w, http.StatusTooManyRequests, authErrTooManyAttempts)
}

// decodeAuthRequest reads the JSON body of an authentication route, which may
// arrive before any authentication. A body over maxAuthRequestBytes gets 413.
func decodeAuthRequest(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthRequestBytes)
	if err := decode(r, v); err != nil {
		if !rejectTooLarge(w, err) {
			writeErr(w, 400, authErrBadRequest)
		}
		return false
	}
	return true
}

// extractToken reads the JWT from the Authorization header or liminwall_token cookie.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("liminwall_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return ""
}

// requireAuth wraps h with JWT validation and RFC 0009 RED ICE stream tracking.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		claims, ok := s.authenticateSession(w, r)
		if !ok {
			return
		}
		if claims != nil && claims.ID != "" {
			ctx := context.WithValue(r.Context(), sessionJTICtxKey, claims.ID)
			if claims.ExpiresAt != nil {
				ctx = context.WithValue(ctx, sessionExpCtxKey, claims.ExpiresAt.Time)
			}
			// Attach live request/SSE context to RED ICE unless this is an ICE control call itself.
			if s.ice != nil && p != "/api/ice/lockdown" && p != "/api/ice/recover" {
				cctx, cancel := context.WithCancelCause(ctx)
				detach, allowed := s.ice.AttachSessionStream(claims.ID, cancel)
				if !allowed {
					cancel(nil)
					writeErr(w, 401, authErrTokenInvalid)
					return
				}
				defer detach()
				defer cancel(nil)
				ctx = cctx
			}
			r = r.WithContext(ctx)
		}
		h.ServeHTTP(w, r)
	})
}

// GET /api/auth/session — reports whether the caller has a valid session cookie/token.
func (s *Server) authSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	claims, errCode, errMsg := s.verifySessionRequest(r)
	if errCode == http.StatusInternalServerError {
		writeErr(w, errCode, errMsg)
		return
	}
	if errCode != 0 || claims == nil {
		writeJSON(w, 200, map[string]any{"authenticated": false})
		return
	}
	user := claims.Subject
	if user == "" {
		user = "Liminwall"
	}
	writeJSON(w, 200, map[string]any{"authenticated": true, "user": user})
}

// POST /api/auth/logout — clears the HttpOnly session cookie.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.clearSessionCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/auth/status — reports whether the admin password has been initialised.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrPasswordStore)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time with the setup token; rejected if
// already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// Reject requests against initialized installations before doing hashing
	// work. InitializeSetting makes the final decision for concurrent callers.
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrPasswordStore)
		return
	}
	if existing != "" {
		writeErr(w, 403, authErrPasswordAlreadySet)
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if !decodeAuthRequest(w, r, &req) {
		return
	}
	if !setupTokenMatches(s.setupToken, req.SetupToken) {
		writeErr(w, 403, authErrSetupToken)
		return
	}
	if req.Password == "" {
		writeErr(w, 400, authErrPasswordEmpty)
		return
	}
	if msg := passwordPolicyError(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := hashPassword(r.Context(), req.Password)
	if err != nil {
		writeHashError(w, err)
		return
	}
	tok, err := signSessionJWT(s.jwtKey, hash)
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	initialized, err := pg.InitializeSetting(authPassKey, hash)
	if err != nil {
		writeErr(w, 500, authErrPasswordStore)
		return
	}
	if !initialized {
		writeErr(w, 403, authErrPasswordAlreadySet)
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password. Every earlier token stops working,
// so the response carries a replacement that keeps this session signed in.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.authenticate(w, r) {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if !decodeAuthRequest(w, r, &req) {
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, authErrNewPasswordEmpty)
		return
	}
	if msg := passwordPolicyError(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrPasswordStore)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	clientKey, allowed := s.acquireLoginAttempt(w, r)
	if !allowed {
		return
	}
	ok, _, busy := verifyStoredPassword(r, hash, req.OldPassword)
	if busy {
		writePasswordBusy(w)
		return
	}
	if !ok {
		// 403, not 401: the session is still valid, and the web client signs out on 401.
		writeErr(w, 403, authErrCurrentPasswordWrong)
		return
	}
	s.loginLimiter.reset(clientKey)
	newHash, err := hashPassword(r.Context(), req.NewPassword)
	if err != nil {
		writeHashError(w, err)
		return
	}
	tok, err := signSessionJWT(s.jwtKey, newHash)
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	if err := pg.SetSetting(authPassKey, newHash); err != nil {
		writeErr(w, 500, authErrSaveFailedPrefix+err.Error())
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if s.rejectLockedOutLogin(w, r) {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeAuthRequest(w, r, &req) {
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 500, authErrPasswordStore)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, authErrPasswordNotInit)
		return
	}
	clientKey, allowed := s.acquireLoginAttempt(w, r)
	if !allowed {
		return
	}
	if req.Username != "Liminwall" {
		writeErr(w, 401, authErrBadCredential)
		return
	}
	ok, needsRehash, busy := verifyStoredPassword(r, hash, req.Password)
	if busy {
		writePasswordBusy(w)
		return
	}
	if !ok {
		writeErr(w, 401, authErrBadCredential)
		return
	}
	s.loginLimiter.reset(clientKey)
	if needsRehash {
		hash = s.upgradePasswordHash(r, pg, hash, req.Password)
	}
	tok, err := signSessionJWT(s.jwtKey, hash)
	if err != nil {
		writeErr(w, 500, authErrTokenGen)
		return
	}
	s.setSessionCookie(w, r, tok)
	writeJSON(w, 200, map[string]any{"token": tok})
}
