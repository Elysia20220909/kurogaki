package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// RFC 0002 stage 4: an allow rule opens a public target only once someone has shown they own it,
// by a DNS TXT record (a domain and its subdomains) or a file on the web server (that host only).
// Private addresses and names that cannot be public need no proof.

// OwnershipValidity is how long a verification counts. A domain can change hands, so it expires.
const OwnershipValidity = 90 * 24 * time.Hour

// TargetOwnership is one ownership challenge and, once checked, its outcome.
type TargetOwnership struct {
	ID            int64      `json:"id"`
	Kind          string     `json:"kind"`   // "domain" | "ip"
	Value         string     `json:"value"`  // normalized: lower case, no trailing dot
	Method        string     `json:"method"` // "dns" | "http"
	Token         string     `json:"token"`
	VerifiedAt    *time.Time `json:"verified_at"`
	LastCheckedAt *time.Time `json:"last_checked_at"`
	LastError     string     `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
}

// OwnedTargets is the set of verified ownerships the gate judges with.
type OwnedTargets []TargetOwnership

// Covers reports whether a live verification covers host (a name or an IP, with or without a port).
func (o OwnedTargets) Covers(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, t := range o {
		if t.VerifiedAt == nil || time.Since(*t.VerifiedAt) > OwnershipValidity {
			continue
		}
		v := normalizeHost(t.Value) // rows stored before addresses were normalized
		if h == v || (t.Method == "dns" && strings.HasSuffix(h, "."+v)) {
			return true
		}
	}
	return false
}

// reservedSuffixes are names that cannot be public on the Internet (RFC 2606, 6761, 8375, and
// ICANN's .internal), so a target there needs no ownership proof.
var reservedSuffixes = []string{".localhost", ".test", ".example", ".invalid", ".internal", ".home.arpa"}

// HostNeedsOwnership reports whether host is public, so an allow rule opens it only once its
// ownership is verified. Names are judged by the name alone: whoever owns a domain can point it
// at a private address, so DNS answers never exempt a name. Anything unreadable needs proof.
func HostNeedsOwnership(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
	}
	if integerIPv4Spelling(h) {
		return true // an address the resolver accepts; not judged private from this spelling
	}
	if h == "localhost" || !strings.Contains(h, ".") {
		return false
	}
	for _, s := range reservedSuffixes {
		if strings.HasSuffix(h, s) {
			return false
		}
	}
	return true
}

// integerIPv4Spelling reports whether h is a single label the C resolver reads as an IPv4
// address (inet_aton): decimal or octal digits, or 0x and hex digits. h is lower case.
func integerIPv4Spelling(h string) bool {
	digits, isDigit := h, func(c rune) bool { return c >= '0' && c <= '9' }
	if rest, ok := strings.CutPrefix(h, "0x"); ok {
		digits = rest
		isDigit = func(c rune) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
	}
	if h == "" {
		return false
	}
	for _, c := range digits { // a bare "0x" reads as 0.0.0.0, so it counts too
		if !isDigit(c) {
			return false
		}
	}
	return true
}

// normalizeHost drops a port and IPv6 brackets from host and returns its canonicalHost spelling.
// The gates judge and the ownership checks compare hosts in this one spelling (#232).
func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if hp, _, err := net.SplitHostPort(h); err == nil {
		h = hp
	}
	return canonicalHost(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
}

// canonicalHost spells a bare host (no port or brackets) the one way the gates compare it, so
// two spellings of one destination get one answer: an IP in its standard form (an IPv4-mapped
// IPv6 address as IPv4), a name in lower-case ASCII as resolvers look it up (IDNA) without the
// trailing dot of a fully qualified name. It is "" for what no resolver reads as one host, which
// the gates refuse: a name IDNA rejects, a second trailing dot, or a colon or bracket in a name.
func canonicalHost(host string) string {
	h := strings.TrimSpace(host)
	if !isASCII(h) {
		a, err := idna.Lookup.ToASCII(h)
		if err != nil {
			return ""
		}
		h = a
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if strings.HasSuffix(h, ".") || strings.ContainsAny(h, ":[]") {
		return ""
	}
	return h
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// candidateHost is the host a gate candidate (a domain, an IP or a URL) points at.
func candidateHost(candidate string) string {
	if strings.Contains(candidate, "://") {
		if u, err := url.Parse(strings.TrimSpace(candidate)); err == nil {
			return u.Hostname()
		}
		return ""
	}
	return candidate
}

// ownershipPermits reports whether the gate may open candidate as far as ownership goes.
func (o OwnedTargets) permits(candidate string) bool {
	h := candidateHost(candidate)
	return !HostNeedsOwnership(h) || o.Covers(h)
}

// coversPublic reports whether every public target an asset points at is owned, so one owned
// or private candidate cannot carry an unowned one. Public addresses are excused when the asset
// has an owned public name (a CDN or shared host answers for it). A name that is a parent of an
// owned name on the same asset is excused too: it is the derived root domain, not a target.
func (o OwnedTargets) coversPublic(domains, ips, urls []string) bool {
	var names, addrs []string
	for _, group := range [][]string{domains, ips, urls} {
		for _, c := range group {
			h := normalizeHost(candidateHost(c))
			if net.ParseIP(h) != nil {
				addrs = append(addrs, h)
			} else {
				names = append(names, h)
			}
		}
	}
	var ownedNames []string
	for _, n := range names {
		if HostNeedsOwnership(n) && o.Covers(n) {
			ownedNames = append(ownedNames, n)
		}
	}
	for _, n := range names {
		if !HostNeedsOwnership(n) || o.Covers(n) {
			continue
		}
		if !slices.ContainsFunc(ownedNames, func(owned string) bool { return strings.HasSuffix(owned, "."+n) }) {
			return false
		}
	}
	if len(ownedNames) > 0 {
		return true
	}
	for _, a := range addrs {
		if HostNeedsOwnership(a) && !o.Covers(a) {
			return false
		}
	}
	return true
}

// ---------- store ----------

const targetOwnershipCols = `id, kind, value, method, token, verified_at, last_checked_at, last_error, created_at`

func scanTargetOwnership(row interface{ Scan(...any) error }) (TargetOwnership, error) {
	var t TargetOwnership
	var verified, checked sql.NullTime
	if err := row.Scan(&t.ID, &t.Kind, &t.Value, &t.Method, &t.Token, &verified, &checked, &t.LastError, &t.CreatedAt); err != nil {
		return t, err
	}
	if verified.Valid {
		t.VerifiedAt = &verified.Time
	}
	if checked.Valid {
		t.LastCheckedAt = &checked.Time
	}
	return t, nil
}

// validateOwnershipTarget normalizes value and refuses a target that cannot or need not be proven.
func validateOwnershipTarget(kind, value, method string) (string, error) {
	v := normalizeHost(value)
	switch kind {
	case "domain":
		// Only ASCII names, as before IDNA joined normalizeHost: the gates read other spellings,
		// but what is registered is spelled as it is looked up.
		if !isASCII(value) || net.ParseIP(v) != nil || !validDomainName(v) {
			return "", fmt.Errorf("ドメイン名として読めません: %q", value)
		}
		if integerIPv4Spelling(v) {
			return "", fmt.Errorf("%q は IP アドレスの別の表記です。IP は 8.8.8.8 のような通常の表記で登録してください", value)
		}
		if method != "dns" && method != "http" {
			return "", fmt.Errorf("確認の方法が正しくありません: %q", method)
		}
	case "ip":
		if net.ParseIP(v) == nil {
			return "", fmt.Errorf("IP アドレスとして読めません: %q", value)
		}
		if method != "http" {
			return "", errors.New("IP アドレスは、Web サーバーのファイルでのみ確認できます")
		}
	default:
		return "", fmt.Errorf("対象の種類が正しくありません: %q", kind)
	}
	if !HostNeedsOwnership(v) {
		return "", fmt.Errorf("%s はプライベートな対象なので、所有の確認は不要です", v)
	}
	return v, nil
}

// validDomainName accepts letters, digits, hyphens and dots, in labels of 1 to 63 characters.
func validDomainName(v string) bool {
	if len(v) == 0 || len(v) > 253 {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// CreateTargetOwnership starts a challenge with a fresh random token. It is not verified yet.
func (d *DB) CreateTargetOwnership(kind, value, method string) (TargetOwnership, error) {
	v, err := validateOwnershipTarget(kind, value, method)
	if err != nil {
		return TargetOwnership{}, err
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return TargetOwnership{}, err
	}
	return scanTargetOwnership(d.QueryRow(`
INSERT INTO target_ownership(kind, value, method, token) VALUES ($1, $2, $3, $4)
RETURNING `+targetOwnershipCols, kind, v, method, hex.EncodeToString(raw)))
}

// GetTargetOwnership returns one challenge.
func (d *DB) GetTargetOwnership(id int64) (TargetOwnership, error) {
	return scanTargetOwnership(d.QueryRow(`SELECT `+targetOwnershipCols+` FROM target_ownership WHERE id = $1`, id))
}

// ListTargetOwnerships returns every challenge, newest first.
func (d *DB) ListTargetOwnerships() ([]TargetOwnership, error) {
	rows, err := d.Query(`SELECT ` + targetOwnershipCols + ` FROM target_ownership ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetOwnership
	for rows.Next() {
		t, err := scanTargetOwnership(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RecordOwnershipCheck stores a check's outcome: nil verifies the target (restarting its
// validity), an error keeps or makes it unverified and keeps the reason.
func (d *DB) RecordOwnershipCheck(id int64, checkErr error) error {
	var res sql.Result
	var err error
	if checkErr == nil {
		res, err = d.Exec(`UPDATE target_ownership SET verified_at = NOW(), last_checked_at = NOW(), last_error = '' WHERE id = $1`, id)
	} else {
		res, err = d.Exec(`UPDATE target_ownership SET verified_at = NULL, last_checked_at = NOW(), last_error = $2 WHERE id = $1`, id, checkErr.Error())
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteTargetOwnership removes a challenge; the target stops counting as owned at once.
func (d *DB) DeleteTargetOwnership(id int64) error {
	_, err := d.Exec(`DELETE FROM target_ownership WHERE id = $1`, id)
	return err
}

// VerifiedOwnerships returns the ownerships the gate judges with (expiry is judged by Covers).
func (d *DB) VerifiedOwnerships() (OwnedTargets, error) {
	rows, err := d.Query(`SELECT ` + targetOwnershipCols + ` FROM target_ownership WHERE verified_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out OwnedTargets
	for rows.Next() {
		t, err := scanTargetOwnership(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
