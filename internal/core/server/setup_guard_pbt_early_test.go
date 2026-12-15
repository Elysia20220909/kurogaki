package server

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/quick"
)

// PR #64 (1642a6b):
// 1. setupTokenMatches(want, got) is true iff want != "" && want == got;
//    newSetupToken rejects trimmed LIMINWALL_SETUP_TOKEN < 16 chars and generates unique tokens when empty.
// 2. HostGuard allows /api/* iff normalized Host is IP, localhost, *.localhost, or in LIMINWALL_ALLOWED_HOSTS;
//    normalization is invariant to case, port, IPv6 brackets, and trailing dot;
//    non-/api/* paths are unaffected; X-Forwarded-Host never changes the decision.

func TestSetupTokenMatchesAndNewSetupTokenProperty(t *testing.T) {
	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6401)),
	}
	// Part 1: setupTokenMatches
	propMatch := func(want, got string, forceEqual bool) bool {
		if forceEqual {
			got = want
		}
		expected := want != "" && want == got
		if actual := setupTokenMatches(want, got); actual != expected {
			t.Logf("setupTokenMatches(%q, %q) = %v, want %v", want, got, actual, expected)
			return false
		}
		// Empty want must ALWAYS return false, even for ("", "").
		if setupTokenMatches("", got) {
			t.Logf("setupTokenMatches(\"\", %q) = true, want false", got)
			return false
		}
		return true
	}
	if err := quick.Check(propMatch, cfg); err != nil {
		t.Fatal(err)
	}

	// Part 2: newSetupToken env validation
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	propNew := func(seed int64, rawLen uint8, padSpaces uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		n := int(rawLen % 40)
		buf := make([]byte, n)
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		trimmed := string(buf)
		pad := strings.Repeat(" ", int(padSpaces%4))
		envVal := pad + trimmed + pad

		tok, fromEnv, err := newSetupToken(func(k string) string {
			if k == "LIMINWALL_SETUP_TOKEN" {
				return envVal
			}
			return ""
		})

		if len(trimmed) == 0 {
			if err != nil || fromEnv || len(tok) < setupTokenMinLen {
				t.Logf("empty env: tok=%q fromEnv=%v err=%v", tok, fromEnv, err)
				return false
			}
			return true
		}
		if len(trimmed) < setupTokenMinLen {
			if err == nil || tok != "" || fromEnv {
				t.Logf("short token %q (len=%d) was accepted: tok=%q fromEnv=%v err=%v", trimmed, len(trimmed), tok, fromEnv, err)
				return false
			}
			return true
		}
		if err != nil || !fromEnv || tok != trimmed {
			t.Logf("valid token %q failed: tok=%q fromEnv=%v err=%v", trimmed, tok, fromEnv, err)
			return false
		}
		return true
	}
	if err := quick.Check(propNew, cfg); err != nil {
		t.Fatal(err)
	}

	// Part 3: Unset LIMINWALL_SETUP_TOKEN yields distinct random tokens every time.
	seen := make(map[string]struct{}, 200)
	for range 200 {
		tok, fromEnv, err := newSetupToken(func(string) string { return "" })
		if err != nil || fromEnv || len(tok) < setupTokenMinLen {
			t.Fatalf("random token generation failed: tok=%q fromEnv=%v err=%v", tok, fromEnv, err)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate random setup token generated: %q", tok)
		}
		seen[tok] = struct{}{}
	}
}

func TestHostGuardAndNormalizationProperty(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	allowed := ParseAllowedHosts(" Panel.Example.COM. , proxy.corp.internal:8443 ")
	guarded := HostGuard(okHandler, allowed)

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(6402)),
	}
	prop := func(seed int64, hostKind uint8, withPort bool, upperCase bool, trailingDot bool, nonAPIPath bool, spoofXFH bool) bool {
		rng := rand.New(rand.NewSource(seed))
		port := 1000 + rng.Intn(60000)

		var baseHost string
		var isIPv6 bool
		var wantAllowed bool

		switch hostKind % 9 {
		case 0: // IPv4
			baseHost = fmt.Sprintf("%d.%d.%d.%d", 1+rng.Intn(223), rng.Intn(256), rng.Intn(256), 1+rng.Intn(254))
			wantAllowed = true
		case 1: // IPv6
			baseHost = fmt.Sprintf("2001:db8::%x", 1+rng.Intn(0xffff))
			isIPv6 = true
			wantAllowed = true
		case 2: // localhost
			baseHost = "localhost"
			wantAllowed = true
		case 3: // *.localhost
			baseHost = fmt.Sprintf("sub%d.app%d.localhost", rng.Intn(100), rng.Intn(100))
			wantAllowed = true
		case 4: // Configured in LIMINWALL_ALLOWED_HOSTS
			if rng.Intn(2) == 0 {
				baseHost = "panel.example.com"
			} else {
				baseHost = "proxy.corp.internal"
			}
			wantAllowed = true
		case 5: // Attacker domain
			baseHost = fmt.Sprintf("evil%d.attacker.test", rng.Intn(1000))
			wantAllowed = false
		case 6: // Confusable prefix "localhost.attacker.test"
			baseHost = fmt.Sprintf("localhost.evil%d.test", rng.Intn(100))
			wantAllowed = false
		case 7: // Suffix without dot "notlocalhost"
			baseHost = fmt.Sprintf("foo%dlocalhost", rng.Intn(100))
			wantAllowed = false
		default: // Empty host
			baseHost = ""
			wantAllowed = false
		}

		// Build Host header applying case, trailing dot, brackets, and port.
		h := baseHost
		if upperCase {
			h = strings.ToUpper(h)
		}
		if trailingDot && h != "" && !isIPv6 {
			h += "."
		}
		if isIPv6 {
			if withPort {
				h = fmt.Sprintf("[%s]:%d", h, port)
			} else if rng.Intn(2) == 0 {
				h = "[" + h + "]"
			}
		} else if withPort && h != "" {
			h = fmt.Sprintf("%s:%d", h, port)
		}

		// Normalization invariance check (for non-empty non-IPv6 hosts: h vs strings.ToUpper(h)+".:8787").
		if baseHost != "" && !isIPv6 {
			if hostAllowed(baseHost, allowed) != hostAllowed(strings.ToUpper(baseHost)+".:8787", allowed) {
				t.Logf("normalization not invariant for %q vs %q", baseHost, strings.ToUpper(baseHost)+".:8787")
				return false
			}
		}
		if isIPv6 {
			if hostAllowed(baseHost, allowed) != hostAllowed(fmt.Sprintf("[%s]:8787", strings.ToUpper(baseHost)), allowed) {
				t.Logf("IPv6 normalization not invariant for %q", baseHost)
				return false
			}
		}

		path := fmt.Sprintf("/api/items/%d", rng.Intn(100))
		if nonAPIPath {
			switch rng.Intn(3) {
			case 0:
				path = "/"
			case 1:
				path = "/dashboard"
			default:
				path = "/assets/app.js"
			}
		}

		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = h
		if spoofXFH {
			// Spoofing X-Forwarded-Host to localhost or attacker must never alter HostGuard's decision.
			if wantAllowed {
				r.Header.Set("X-Forwarded-Host", "evil.attacker.test")
			} else {
				r.Header.Set("X-Forwarded-Host", "localhost:8787")
			}
		}

		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, r)

		wantCode := http.StatusOK
		if !nonAPIPath && !wantAllowed {
			wantCode = http.StatusForbidden
		}
		if rec.Code != wantCode {
			t.Logf("Host=%q path=%q XFH=%q -> %d, want %d", h, path, r.Header.Get("X-Forwarded-Host"), rec.Code, wantCode)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}

	// loopbackListen property over random addresses.
	propLoopback := func(a, b, c, d byte, port uint16, kind uint8) bool {
		p := 1 + int(port%65534)
		switch kind % 6 {
		case 0:
			return loopbackListen(fmt.Sprintf("127.%d.%d.%d:%d", b, c, d, p))
		case 1:
			return loopbackListen(fmt.Sprintf("localhost:%d", p))
		case 2:
			return loopbackListen(fmt.Sprintf("[::1]:%d", p))
		case 3:
			return !loopbackListen(fmt.Sprintf(":%d", p)) && !loopbackListen(fmt.Sprintf("0.0.0.0:%d", p)) && !loopbackListen(fmt.Sprintf("[::]:%d", p))
		case 4:
			if a == 127 {
				a = 10
			}
			return !loopbackListen(fmt.Sprintf("%d.%d.%d.%d:%d", a, b, c, d, p))
		default:
			return !loopbackListen("127.0.0.1") // missing port
		}
	}
	if err := quick.Check(propLoopback, cfg); err != nil {
		t.Fatal(err)
	}
}
