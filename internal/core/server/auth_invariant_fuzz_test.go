package server

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/quick"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var invSteps = []time.Duration{
	time.Second, 29 * time.Second, 30 * time.Second, time.Minute,
	5 * time.Minute, 15 * time.Minute, 59*time.Minute + 59*time.Second, time.Hour, 0,
}

// Invariants L1-L6 on loginLimiter.
func FuzzInvLimiter(f *testing.F) {
	f.Add([]byte{1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 2, 1, 0, 0, 7, 1, 0})
	f.Add([]byte{1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 0, 5, 1, 1, 3, 1, 1, 1})
	f.Fuzz(func(t *testing.T, ops []byte) {
		var l loginLimiter
		now := time.Unix(1_700_000_000, 0)
		keys := []string{"192.0.2.1", "2001:db8::/64", "198.51.100.7"}
		for i := 0; i+1 < len(ops); i += 2 {
			op, arg := ops[i], ops[i+1]
			k := keys[int(arg)%len(keys)]
			switch op % 5 {
			case 0:
				now = now.Add(invSteps[int(arg)%len(invSteps)])
			case 1, 2:
				var before loginAttempts
				if e := l.entries[k]; e != nil {
					before = *e
				}
				ra, locked := l.lockedFor(k, now)
				ra2, ok := l.acquire(k, now)
				if locked == ok {
					t.Fatalf("L1: lockedFor=%v acquire ok=%v (key %s)", locked, ok, k)
				}
				if !ok {
					if ra2 <= 0 || ra2 > loginMaxLockout || ra != ra2 {
						t.Fatalf("L2: retryAfter %v / %v", ra, ra2)
					}
					if e := l.entries[k]; e == nil || *e != before {
						t.Fatalf("L6: refused acquire changed the entry")
					}
				}
			case 3:
				l.reset(k)
				for j := 0; j < loginFreeAttempts; j++ {
					if _, ok := l.acquire(k, now); !ok {
						t.Fatalf("L5: attempt %d after reset refused", j+1)
					}
				}
				if _, ok := l.acquire(k, now); ok {
					t.Fatalf("L5: attempt %d after reset allowed", loginFreeAttempts+1)
				}
			case 4:
				_, _ = l.lockedFor(k, now)
			}
			for key, e := range l.entries {
				if e.lockedUntil.After(e.last.Add(loginMaxLockout)) || !e.lockedUntil.Before(e.last.Add(loginForgetAfter)) && !e.lockedUntil.IsZero() {
					t.Fatalf("L3: %s lockedUntil %v last %v", key, e.lockedUntil, e.last)
				}
				if !e.lockedUntil.IsZero() && e.count < loginFreeAttempts {
					t.Fatalf("L4: %s locked with count %d", key, e.count)
				}
			}
		}
	})
}

func TestInvLockoutSchedule(t *testing.T) {
	prev := time.Duration(0)
	for x := 0; x < 200; x++ {
		d := loginLockout(x)
		if d < prev || d < loginBaseLockout || d > loginMaxLockout {
			t.Fatalf("excess %d: %v (prev %v)", x, d, prev)
		}
		prev = d
	}
	if loginLockout(0) != loginBaseLockout || loginLockout(1000) != loginMaxLockout {
		t.Fatal("lockout endpoints mismatch")
	}
}

func TestInvAttemptsPerHour(t *testing.T) {
	var l loginLimiter
	start := time.Unix(1_700_000_000, 0)
	var times []time.Duration
	for now := start; now.Sub(start) < 5*time.Hour; {
		if ra, ok := l.acquire("k", now); ok {
			times = append(times, now.Sub(start))
		} else {
			now = now.Add(ra)
		}
	}
	count := func(from, to time.Duration) (n int) {
		for _, d := range times {
			if d >= from && d < to {
				n++
			}
		}
		return
	}
	if count(0, time.Hour) > 12 || count(4*time.Hour, 5*time.Hour) > 4 {
		t.Fatalf("attempts/hour exceeded bounds: first=%d steady=%d", count(0, time.Hour), count(4*time.Hour, 5*time.Hour))
	}
}

func TestInvConcurrentAcquire(t *testing.T) {
	for round := 0; round < 50; round++ {
		var l loginLimiter
		now := time.Unix(1_700_000_000, 0)
		var ok atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, allowed := l.acquire("k", now); allowed {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if ok.Load() != loginFreeAttempts {
			t.Fatalf("round %d: %d of 64 passed, want %d", round, ok.Load(), loginFreeAttempts)
		}
	}
}

func TestInvLimiterTrackedBound(t *testing.T) {
	var l loginLimiter
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < loginMaxTracked+500; i++ {
		l.acquire(fmt.Sprintf("k%d", i), now)
		if len(l.entries) > loginMaxTracked+1 {
			t.Fatalf("entries %d after %d clients", len(l.entries), i+1)
		}
	}
	later := now.Add(loginForgetAfter)
	if _, ok := l.acquire("fresh", later); !ok || l.entries["fresh"] == nil {
		t.Fatal("stale entries were not pruned for a new client")
	}
}

var invProxySets = []string{"", "10.0.0.5", "10.0.0.0/8", "10.0.0.0/8,fd00::/8", "2001:db8::1,192.0.2.0/24", "127.0.0.1,::1"}

// Invariants T1-T6 on clientAddr and ParseTrustedProxies.
func FuzzInvClientAddr(f *testing.F) {
	f.Add("10.0.0.5:4321", "198.51.100.1, 10.0.0.5", "6.6.6.6", uint8(2), "10.0.0.0/8")
	f.Add("[::ffff:10.0.0.5]:1", "[2001:db8::7]:99,10.1.1.1", "x", uint8(3), "::/1")
	f.Add("[fe80::1%eth0]:1", "", ",,", uint8(5), "0.0.0.0/1,128.0.0.0/1")
	f.Fuzz(func(t *testing.T, remote, suffix, prefix string, setIdx uint8, spec string) {
		if p, err := ParseTrustedProxies(spec); err == nil {
			for _, x := range p {
				if x.Bits() <= 0 || x != x.Masked() || x.Addr().Is4In6() || x.Addr().Zone() != "" {
					t.Fatalf("T6: %q -> %v", spec, x)
				}
			}
		}
		trusted, err := ParseTrustedProxies(invProxySets[int(setIdx)%len(invProxySets)])
		if err != nil {
			t.Fatal(err)
		}
		peer, peerOK := parseAddr(remoteHost(remote))
		req := func(lines ...string) *http.Request {
			r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
			for _, v := range lines {
				r.Header.Add("X-Forwarded-For", v)
			}
			return r
		}
		got, ok := clientAddr(req(suffix), trusted)
		if ok != peerOK {
			t.Fatalf("ok %v vs peer parse %v", ok, peerOK)
		}
		if !ok {
			return
		}
		if got.Zone() != "" || got.Is4In6() {
			t.Fatalf("T5: %v", got)
		}
		if !inRanges(peer, trusted) && got != peer {
			t.Fatalf("T1: peer %v untrusted but result %v", peer, got)
		}
		if got != peer {
			if inRanges(got, trusted) {
				t.Fatalf("T2: result %v is a trusted proxy", got)
			}
			if g2, _ := clientAddr(req(prefix+","+suffix), trusted); g2 != got {
				t.Fatalf("T3: prefix %q changed %v -> %v", prefix, got, g2)
			}
			if g3, _ := clientAddr(req(prefix, suffix), trusted); g3 != got {
				t.Fatalf("T4: two lines %v vs %v", g3, got)
			}
		}
	})
}

// Invariants K1-K3 on loginClientKey.
func TestInvLoginKeyShape(t *testing.T) {
	saved := TrustedProxies
	TrustedProxies = nil
	defer func() { TrustedProxies = saved }()
	key := func(remote string) string { return loginClientKey(&http.Request{RemoteAddr: remote}) }
	k1 := func(a [4]byte, port uint16) bool {
		v4 := netip.AddrFrom4(a)
		mapped := netip.AddrFrom16(v4.As16())
		return key(netip.AddrPortFrom(v4, port).String()) == key(netip.AddrPortFrom(mapped, port).String())
	}
	k2 := func(a, b [16]byte) bool {
		x, y := netip.AddrFrom16(a), netip.AddrFrom16(b)
		if x.Is4In6() || y.Is4In6() {
			return true
		}
		px, _ := x.Prefix(64)
		py, _ := y.Prefix(64)
		same := key(netip.AddrPortFrom(x, 1).String()) == key(netip.AddrPortFrom(y, 1).String())
		return same == (px == py)
	}
	k2b := func(a [16]byte, low uint64) bool {
		b := a
		for i := 0; i < 8; i++ {
			b[8+i] = byte(low >> (8 * i))
		}
		x, y := netip.AddrFrom16(a), netip.AddrFrom16(b)
		if x.Is4In6() || y.Is4In6() {
			return true
		}
		return key(netip.AddrPortFrom(x, 1).String()) == key(netip.AddrPortFrom(y, 1).String())
	}
	k3 := func(a [16]byte) bool {
		return key(netip.AddrPortFrom(netip.AddrFrom16(a), 1).String()) != loginOverflowKey
	}
	cfg := &quick.Config{MaxCount: 20000}
	for name, fn := range map[string]any{"K1": k1, "K2": k2, "K2b": k2b, "K3": k3} {
		if err := quick.Check(fn, cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func invToken(t testing.TB, key []byte, method jwt.SigningMethod, claims jwt.Claims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Invariants J1-J4 on parseSessionJWT.
func FuzzInvParseSessionJWT(f *testing.F) {
	key := []byte(strings.Repeat("A", 32))
	valid, _ := signSessionJWT(key, "$argon2id$x")
	f.Add(valid)
	f.Add(invToken(f, key, jwt.SigningMethodHS384, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}))
	f.Add(invToken(f, key, jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: "Liminwall"}))
	f.Add(invToken(f, key, jwt.SigningMethodHS256, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour))}))
	none, _ := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	f.Add(none)
	other := []byte(strings.Repeat("B", 32))
	f.Fuzz(func(t *testing.T, tok string) {
		claims, ok := parseSessionJWT(tok, key)
		if !ok {
			return
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("J1: %d segments", len(parts))
		}
		hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("J1: header: %v", err)
		}
		var h map[string]any
		if json.Unmarshal(hdr, &h) != nil || (h["alg"] != "HS512" && h["alg"] != "HS256") {
			t.Fatalf("J1: header %s", hdr)
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("J2: sig: %v", err)
		}
		var newHash func() hash.Hash = sha512.New
		if h["alg"] == "HS256" {
			newHash = sha256.New
		}
		verifyWith := func(k []byte) bool {
			mac := hmac.New(newHash, k)
			mac.Write([]byte(parts[0] + "." + parts[1]))
			return hmac.Equal(mac.Sum(nil), sig)
		}
		validSig := verifyWith(key)
		if h["alg"] == "HS512" && !validSig {
			validSig = verifyWith(sessionSigningKey(key))
		}
		if !validSig {
			t.Fatal("J2: signature does not verify independently")
		}
		if claims.ExpiresAt == nil || !claims.ExpiresAt.After(time.Now()) {
			t.Fatal("J3: exp")
		}
		if _, ok := parseSessionJWT(tok, other); ok {
			t.Fatal("J4: accepted under another key")
		}
	})
}

// Invariant S1: sessionCarriedOver and passwordFingerprint encoding.
func FuzzInvSessionCarriedOver(f *testing.F) {
	f.Add("a.b", "a", "b")
	f.Add(".b", "", "b")
	f.Add("a.b.c", "a", "b.c")
	f.Fuzz(func(t *testing.T, carry, tokFP, cur string) {
		if !sessionCarriedOver(carry, tokFP, cur) {
			return
		}
		if tokFP == "" || cur == "" || carry != tokFP+"."+cur || strings.Contains(tokFP, ".") {
			t.Fatalf("carry %q tok %q cur %q", carry, tokFP, cur)
		}
	})
}

func TestInvFingerprintNeverDot(t *testing.T) {
	key := []byte(strings.Repeat("A", 32))
	if err := quick.Check(func(h string) bool {
		fp := passwordFingerprint(key, h)
		if h == "" {
			return fp == ""
		}
		return fp != "" && !strings.ContainsAny(fp, ".=+/")
	}, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// Invariant P1: passwordPolicyError == "" implies >= 8 runes and <= 72 bytes.
func TestInvPolicyBounds(t *testing.T) {
	if err := quick.Check(func(p string) bool {
		if passwordPolicyError(p) != "" {
			return true
		}
		return len([]rune(p)) >= passwordMinChars && len(p) <= passwordMaxBytes
	}, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}

// Invariants JK1-JK3: loadOrCreateJWTKey never returns a short key or overwrites an existing file.
func TestInvJWTKeyNeverShortOrReplaced(t *testing.T) {
	err := quick.Check(func(content []byte) bool {
		keyDir := t.TempDir()
		path := filepath.Join(keyDir, jwtKeyFilename)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			return false
		}
		key, created, err := loadOrCreateJWTKey(keyDir, keyDir)
		after, _ := os.ReadFile(path)
		if string(after) != string(content) || created {
			return false
		}
		trimmed := strings.TrimSpace(string(content))
		if len(trimmed) < 32 {
			return err != nil
		}
		return err == nil && string(key) == trimmed && len(key) >= 32
	}, &quick.Config{MaxCount: 200})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key, created, err := loadOrCreateJWTKey(dir, dir)
	if err != nil || !created || len(key) != 64 || strings.Trim(string(key), keyChars) != "" {
		t.Fatalf("fresh key %q created=%v err=%v", key, created, err)
	}
}

// Invariant A1: an unauthenticated request reaching a handler behind requireAuth
// can only match one of the five exempt routes, never any other path via traversal/encoding/CONNECT.
func FuzzInvAuthExemption(f *testing.F) {
	for _, s := range []string{
		"/api/auth/../tasks",
		"/api/auth%2F..%2Ftasks",
		"/api/auth/./../settings",
		"/api//auth/../x",
		"/api/health/../tasks",
		"/api/auth/..%2f..%2fapi/tasks",
		"/api/auth/x/../../tasks",
		"/api/auth/other",
		"/api/tasks",
	} {
		f.Add("GET", s)
		f.Add("POST", s)
		f.Add("CONNECT", s)
	}
	exempt := map[string]bool{
		"GET /api/auth/status":           true,
		"GET /api/auth/session":          true,
		"POST /api/auth/init":            true,
		"POST /api/auth/login":           true,
		"POST /api/auth/logout":          true,
		"POST /api/auth/change-password": true,
		"GET /api/health":                true,
	}
	reached := ""
	inner := http.NewServeMux()
	for p := range exempt {
		pat := p
		inner.HandleFunc(pat, func(http.ResponseWriter, *http.Request) { reached = pat })
	}
	// Register representative protected API routes (matching real Handler() patterns;
	// requireAuth exempts /api/auth/* prefix and /api/health, relying on ServeMux cleaning
	// and exact route registration so non-exempt routes never match unauthenticated).
	protected := []string{
		"GET /api/tasks", "POST /api/tasks", "GET /api/tasks/{id}", "DELETE /api/tasks/{id}",
		"GET /api/settings", "PUT /api/settings", "GET /api/stats", "GET /api/logs",
		"POST /api/update/apply", "GET /api/exploration/findings", "GET /api/assets",
		"GET /api/traffic", "GET /api/conversations", "GET /api/agents", "GET /api/tools",
		"GET /api/mcp", "GET /api/skills", "GET /api/llm/profiles", "POST /api/llm/playground",
		"GET /api/llm/batches", "POST /api/llm/batches", "GET /api/llm/agent-sdk/bundle", "GET /api/intercept/rules",
		"GET /api/notify/channels", "GET /api/closed-loop/iterations", "GET /api/defensive/cases",
	}
	for _, p := range protected {
		pat := p
		inner.HandleFunc(pat, func(http.ResponseWriter, *http.Request) { reached = pat })
	}
	s := &Server{jwtKey: []byte(strings.Repeat("A", 32))}
	root := http.NewServeMux()
	root.Handle("/api/", s.requireAuth(inner))
	f.Fuzz(func(t *testing.T, method, target string) {
		if strings.ContainsAny(method+target, " \r\n") || method == "" {
			return
		}
		raw := method + " " + target + " HTTP/1.1\r\nHost: x\r\n\r\n"
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			return
		}
		reached = ""
		root.ServeHTTP(httptest.NewRecorder(), r)
		if reached != "" && !exempt[reached] {
			t.Fatalf("A1: %s %s reached %q without a token", method, target, reached)
		}
	})
}
