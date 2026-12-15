package server

import (
	"net/http"
	"sync"
	"time"
)

const (
	// loginFreeAttempts is how many consecutive failures a client gets before
	// each further failure starts a lockout.
	loginFreeAttempts = 5
	loginBaseLockout  = 30 * time.Second
	loginMaxLockout   = 15 * time.Minute
	// loginForgetAfter must exceed loginMaxLockout: otherwise an entry would be
	// forgotten the moment its longest lockout ends, restarting the free attempts.
	loginForgetAfter = time.Hour
	// loginMaxTracked bounds memory when an attacker rotates source addresses.
	loginMaxTracked  = 10000
	loginOverflowKey = "overflow"
)

type loginAttempts struct {
	count       int
	last        time.Time
	lockedUntil time.Time
}

// loginLimiter throttles password checks per client. It is in-memory: a restart
// clears it. The zero value is ready to use.
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*loginAttempts
}

// acquire counts one attempt before the password is checked, so parallel requests
// cannot slip past the limit while the hash is computed. A success calls reset to clear it.
// When ok is false, retryAfter is the remaining lockout.
func (l *loginLimiter) acquire(key string, now time.Time) (retryAfter time.Duration, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[string]*loginAttempts)
	}
	e := l.entries[key]
	if e != nil && now.Sub(e.last) >= loginForgetAfter {
		delete(l.entries, key)
		e = nil
	}
	if e == nil {
		if len(l.entries) >= loginMaxTracked {
			l.prune(now)
		}
		if len(l.entries) >= loginMaxTracked {
			key = loginOverflowKey
			e = l.entries[key]
		}
		if e == nil {
			e = &loginAttempts{}
			l.entries[key] = e
		}
	}
	if now.Before(e.lockedUntil) {
		return e.lockedUntil.Sub(now), false
	}
	e.count++
	e.last = now
	if e.count >= loginFreeAttempts {
		e.lockedUntil = now.Add(loginLockout(e.count - loginFreeAttempts))
	}
	return 0, true
}

// lockedFor reports whether key is locked out at now, and for how much longer. It
// counts nothing and creates no entry. Once the tracked clients are full, an
// untracked client is judged by the shared overflow entry, as acquire does: stale
// entries are forgotten first, so they never push a new client onto the overflow.
func (l *loginLimiter) lockedFor(key string, now time.Time) (retryAfter time.Duration, locked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[key]
	if e == nil && len(l.entries) >= loginMaxTracked {
		l.prune(now)
	}
	if e == nil && len(l.entries) >= loginMaxTracked {
		e = l.entries[loginOverflowKey]
	}
	if e == nil || !now.Before(e.lockedUntil) {
		return 0, false
	}
	return e.lockedUntil.Sub(now), true
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *loginLimiter) prune(now time.Time) {
	for key, e := range l.entries {
		if now.Sub(e.last) >= loginForgetAfter {
			delete(l.entries, key)
		}
	}
}

// loginLockout doubles from loginBaseLockout up to loginMaxLockout.
func loginLockout(excess int) time.Duration {
	lockout := loginBaseLockout
	for range excess {
		lockout *= 2
		if lockout >= loginMaxLockout {
			return loginMaxLockout
		}
	}
	return lockout
}

// loginClientKey identifies the client a password check is counted against. It is the
// connection address; a forwarding header is read only when the connection comes from a
// reverse proxy the operator named in LIMINWALL_TRUSTED_PROXIES (see clientAddr), because a
// client can set the header to any value. Without that setting, everyone behind one reverse
// proxy shares a limit. IPv6 clients are grouped by /64, the block a single site typically
// controls.
func loginClientKey(r *http.Request) string {
	addr, ok := clientAddr(r, TrustedProxies)
	if !ok {
		return remoteHost(r.RemoteAddr)
	}
	if addr.Is6() {
		if prefix, err := addr.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return addr.String()
}
