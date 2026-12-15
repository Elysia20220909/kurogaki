package server

import (
	"crypto/hmac"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/passwordhash"
)

// authCarryoverKey stores "<fingerprint before>.<fingerprint after>" of the last
// hash upgrade (RFC 0007). It holds fingerprints only, never a hash.
const authCarryoverKey = "auth.session_carryover"

// Tests replace these to stand in for a hasher with no free slot.
var (
	hashPassword   = passwordhash.Hash
	verifyPassword = passwordhash.Verify
)

// verifyStoredPassword checks password against the stored hash. A stored value
// that cannot be used refuses every password; the log line names neither.
// busy means the password was not checked at all.
func verifyStoredPassword(r *http.Request, stored, password string) (ok, needsRehash, busy bool) {
	ok, needsRehash, err := verifyPassword(r.Context(), stored, password)
	if errors.Is(err, passwordhash.ErrUnusableHash) {
		log.Print(locale.T("[auth] 保存されているパスワードのハッシュを読めないため、ログインを断りました。reset-password.sh で再設定してください"))
	}
	return ok, needsRehash, errors.Is(err, passwordhash.ErrBusy)
}

// writePasswordBusy answers a request whose password could not be checked or
// hashed because no hashing slot came free: 503, so the client may try again.
func writePasswordBusy(w http.ResponseWriter) {
	writeErr(w, http.StatusServiceUnavailable, authErrPasswordBusy)
}

// writeHashError answers a failed passwordhash.Hash.
func writeHashError(w http.ResponseWriter, err error) {
	if errors.Is(err, passwordhash.ErrBusy) {
		writePasswordBusy(w)
		return
	}
	writeErr(w, 500, authErrPasswordHash)
}

// upgradePasswordHash replaces a hash that just verified password with one under
// the current parameters, and returns the hash the new session must be bound to.
//
// The swap is conditional on the stored hash still being old, and it records the
// carry-over in the same transaction, so sessions issued under old keep working.
// On any failure the old hash stays and is returned: the login still succeeds,
// and the next one tries again.
func (s *Server) upgradePasswordHash(r *http.Request, pg *db.DB, old, password string) string {
	// bcrypt read only the first 72 bytes. Argon2id would bind the whole input,
	// so an input that was only accepted through that truncation is left alone.
	if len(password) > passwordMaxBytes {
		return old
	}
	upgraded, err := hashPassword(r.Context(), password)
	if err != nil {
		return old
	}
	carryover := passwordFingerprint(s.jwtKey, old) + "." + passwordFingerprint(s.jwtKey, upgraded)
	swapped, err := pg.ReplaceSettingIfUnchanged(authPassKey, old, upgraded, authCarryoverKey, carryover)
	if err != nil {
		log.Print(locale.T("[auth] パスワードのハッシュを作り直しましたが、保存できませんでした。これまでのハッシュのまま続けます"))
		return old
	}
	if !swapped {
		return old
	}
	return upgraded
}

// sessionCarriedOver reports whether a token bound to an earlier hash stays
// valid: only while the current hash is the one that upgrade wrote. A password
// change or an external reset gives the hash another fingerprint, which ends it.
func sessionCarriedOver(carryover, tokenFingerprint, currentFingerprint string) bool {
	before, after, found := strings.Cut(carryover, ".")
	if !found || before == "" || after == "" || tokenFingerprint == "" {
		return false
	}
	return hmac.Equal([]byte(after), []byte(currentFingerprint)) && hmac.Equal([]byte(before), []byte(tokenFingerprint))
}
