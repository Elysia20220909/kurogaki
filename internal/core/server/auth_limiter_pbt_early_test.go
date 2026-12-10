package server

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/quick"
	"time"
)

// PR #19 (0dfc13a, loginLimiter / loginLockout / loginClientKey):
// - At most 5 consecutive failures admitted per key before lockout.
// - Lockout schedule is min(30s * 2^k, 15m) and monotonically non-decreasing in k.
// - IPv6 addresses sharing a /64 produce the same key; distinct /64s produce distinct keys;
//   IPv4 addresses map to their own IP string.

func expectedLoginLockout(k int) time.Duration {
	if k <= 0 {
		return loginBaseLockout
	}
	d := loginBaseLockout
	for range k {
		d *= 2
		if d >= loginMaxLockout {
			return loginMaxLockout
		}
	}
	return d
}

func TestLoginLockoutScheduleProperty(t *testing.T) {
	prev := time.Duration(0)
	for k := 0; k <= 1000; k++ {
		got := loginLockout(k)
		want := expectedLoginLockout(k)
		if got != want {
			t.Fatalf("loginLockout(%d) = %v, want %v", k, got, want)
		}
		if got < prev {
			t.Fatalf("loginLockout decreased at k=%d: %v < %v", k, got, prev)
		}
		if got > loginMaxLockout || got <= 0 {
			t.Fatalf("loginLockout(%d) out of bounds: %v", k, got)
		}
		prev = got
	}
}

func TestLoginLimiterStateMachineProperty(t *testing.T) {
	type modelEntry struct {
		count       int
		last        time.Time
		lockedUntil time.Time
	}

	keys := []string{"k0", "k1", "k2", "k3"}
	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(1903)),
	}
	prop := func(seed int64) bool {
		rng := rand.New(rand.NewSource(seed))
		var lim loginLimiter
		model := map[string]*modelEntry{}
		now := time.Unix(1_700_000_000, 0)

		steps := 25 + rng.Intn(40)
		for step := range steps {
			// Advance clock by 0s..4000s (covering inside lockout, lockout expiry, and >=1h forget).
			switch rng.Intn(5) {
			case 0:
				// 0s
			case 1:
				now = now.Add(time.Duration(1+rng.Intn(29)) * time.Second)
			case 2:
				now = now.Add(time.Duration(30+rng.Intn(300)) * time.Second)
			case 3:
				now = now.Add(time.Duration(900+rng.Intn(600)) * time.Second)
			default:
				now = now.Add(loginForgetAfter + time.Duration(rng.Intn(60))*time.Second)
			}

			key := keys[rng.Intn(len(keys))]
			op := rng.Intn(10)
			if op < 7 {
				// Failure attempt: acquire without reset.
				e := model[key]
				if e != nil && now.Sub(e.last) >= loginForgetAfter {
					delete(model, key)
					e = nil
				}
				var wantOK bool
				var wantRetry time.Duration
				if e == nil {
					e = &modelEntry{}
					model[key] = e
				}
				if now.Before(e.lockedUntil) {
					wantOK = false
					wantRetry = e.lockedUntil.Sub(now)
				} else {
					wantOK = true
					e.count++
					e.last = now
					if e.count >= loginFreeAttempts {
						e.lockedUntil = now.Add(expectedLoginLockout(e.count - loginFreeAttempts))
					}
				}

				gotRetry, gotOK := lim.acquire(key, now)
				if gotOK != wantOK || gotRetry != wantRetry {
					t.Logf("step %d key=%s op=fail: got (ok=%v retry=%v), want (ok=%v retry=%v)", step, key, gotOK, gotRetry, wantOK, wantRetry)
					return false
				}
				// Invariant: after reaching 5 admitted attempts without reset/forget, immediate next attempt MUST be locked out.
				if wantOK && e.count >= loginFreeAttempts {
					lockRetry, locked := lim.lockedFor(key, now)
					wantLock := expectedLoginLockout(e.count - loginFreeAttempts)
					if !locked || lockRetry != wantLock {
						t.Logf("step %d key=%s count=%d: lockedFor=(%v, %v), want (%v, true)", step, key, e.count, lockRetry, locked, wantLock)
						return false
					}
				}
			} else if op < 9 {
				// Success: acquire (if allowed) then reset.
				e := model[key]
				if e != nil && now.Sub(e.last) >= loginForgetAfter {
					delete(model, key)
					e = nil
				}
				if e != nil && now.Before(e.lockedUntil) {
					gotRetry, gotOK := lim.acquire(key, now)
					if gotOK || gotRetry != e.lockedUntil.Sub(now) {
						t.Logf("step %d key=%s locked success unexpectedly allowed", step, key)
						return false
					}
				} else {
					if _, gotOK := lim.acquire(key, now); !gotOK {
						t.Logf("step %d key=%s unlocked attempt unexpectedly refused", step, key)
						return false
					}
					lim.reset(key)
					delete(model, key)
				}
			} else {
				// Pure lockedFor query must not mutate state.
				e := model[key]
				wantLocked := e != nil && now.Before(e.lockedUntil)
				var wantRetry time.Duration
				if wantLocked {
					wantRetry = e.lockedUntil.Sub(now)
				}
				gotRetry, gotLocked := lim.lockedFor(key, now)
				if gotLocked != wantLocked || gotRetry != wantRetry {
					t.Logf("step %d key=%s lockedFor=(%v, %v), want (%v, %v)", step, key, gotRetry, gotLocked, wantRetry, wantLocked)
					return false
				}
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestLoginClientKeyIPv4AndIPv6Property(t *testing.T) {
	prevTrusted := TrustedProxies
	TrustedProxies = nil
	t.Cleanup(func() { TrustedProxies = prevTrusted })

	reqFrom := func(remote, xff string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(1904)),
	}
	prop := func(a, b, c, d byte, p1, p2, p3, p4 uint16, hostA1, hostA2, hostB1, hostB2 uint32, port1, port2 uint16) bool {
		// 1. IPv4 maps directly to its own address (and ignores untrusted X-Forwarded-For).
		v4 := fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
		gotV4 := loginClientKey(reqFrom(fmt.Sprintf("%s:%d", v4, 1024+int(port1%60000)), "203.0.113.99"))
		if gotV4 != v4 {
			t.Logf("IPv4 %s -> %q, want %q", v4, gotV4, v4)
			return false
		}
		// IPv4-mapped IPv6 unmaps to the same IPv4 key.
		gotMapped := loginClientKey(reqFrom(fmt.Sprintf("[::ffff:%s]:%d", v4, 1024+int(port2%60000)), ""))
		if gotMapped != v4 {
			t.Logf("IPv4-mapped ::ffff:%s -> %q, want %q", v4, gotMapped, v4)
			return false
		}

		// 2. Two IPv6 addresses in the same /64 prefix must map to the exact same key.
		// Avoid ::ffff:0:0/96 (p1=0,p2=0,p3=0,p4=0) so it stays a genuine IPv6 /64.
		if p1 == 0 {
			p1 = 0x2001
		}
		addr1 := fmt.Sprintf("[%x:%x:%x:%x:%x:%x:%x:%x]:%d",
			p1, p2, p3, p4, uint16(hostA1>>16), uint16(hostA1), uint16(hostA2>>16), uint16(hostA2), 1024+int(port1%60000))
		addr2 := fmt.Sprintf("[%x:%x:%x:%x:%x:%x:%x:%x]:%d",
			p1, p2, p3, p4, uint16(hostB1>>16), uint16(hostB1), uint16(hostB2>>16), uint16(hostB2), 1024+int(port2%60000))
		k1 := loginClientKey(reqFrom(addr1, "198.51.100.1"))
		k2 := loginClientKey(reqFrom(addr2, "198.51.100.2"))
		if k1 != k2 {
			t.Logf("same /64 IPv6 %s and %s gave different keys: %q vs %q", addr1, addr2, k1, k2)
			return false
		}

		// 3. Changing any bit in the /64 prefix must yield a different key.
		diffP4 := p4 ^ 1
		addrOther := fmt.Sprintf("[%x:%x:%x:%x:%x:%x:%x:%x]:%d",
			p1, p2, p3, diffP4, uint16(hostA1>>16), uint16(hostA1), uint16(hostA2>>16), uint16(hostA2), 1024+int(port1%60000))
		kOther := loginClientKey(reqFrom(addrOther, ""))
		if kOther == k1 {
			t.Logf("different /64 IPv6 %s and %s collided on key %q", addr1, addrOther, k1)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
