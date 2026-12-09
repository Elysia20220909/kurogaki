package server

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func pbtAddr(rng *rand.Rand, v6 bool) netip.Addr {
	if v6 {
		var b [16]byte
		b[0], b[1], b[2], b[3] = 0x20, 0x01, 0x0d, 0xb8
		for i := 4; i < 16; i++ {
			b[i] = byte(rng.IntN(256))
		}
		// Small pools so trusted ranges are hit often.
		b[4], b[5], b[6] = 0, 0, byte(rng.IntN(3))
		return netip.AddrFrom16(b)
	}
	return netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(3)), byte(rng.IntN(256))})
}

// #188 (1)-(3): clientAddr. A peer outside the trusted ranges is the result whatever
// X-Forwarded-For says. Inside, the result is the first untrusted entry from the right, or the
// peer; a trusted address is never returned except as the peer. An unreadable entry met from the
// right falls back to the peer.
func TestPBT188ClientAddrProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(188, 1))
	for iter := range 3000 {
		trusted := []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(3)), 0}), 24),
			netip.MustParsePrefix(fmt.Sprintf("2001:db8:0:%d::/64", rng.IntN(3))),
		}
		peer := pbtAddr(rng, rng.IntN(2) == 0)
		remote := netip.AddrPortFrom(peer, uint16(1024+rng.IntN(60000))).String()

		var hops []string
		for range rng.IntN(5) {
			a := pbtAddr(rng, rng.IntN(2) == 0)
			var s string
			switch rng.IntN(6) {
			case 0:
				s = netip.AddrPortFrom(a, 443).String()
			case 1:
				if a.Is4() {
					s = "::ffff:" + a.String()
				} else {
					s = a.String()
				}
			case 2:
				s = []string{"unknown", "", "not-an-ip", "1.2.3"}[rng.IntN(4)]
			default:
				s = a.String()
			}
			if rng.IntN(3) == 0 {
				s = "  " + s + " "
			}
			hops = append(hops, s)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
		r.RemoteAddr = remote
		if len(hops) > 0 {
			// Split the list over one or two header lines; clientAddr joins them.
			cut := rng.IntN(len(hops) + 1)
			if cut > 0 {
				r.Header.Add("X-Forwarded-For", strings.Join(hops[:cut], ","))
			}
			if cut < len(hops) {
				r.Header.Add("X-Forwarded-For", strings.Join(hops[cut:], ","))
			}
		}

		got, ok := clientAddr(r, trusted)
		if !ok {
			t.Fatalf("iter %d: clientAddr failed for a readable peer %s", iter, remote)
		}
		// Reference: scan from the right.
		want := peer
		if inRanges(peer, trusted) {
			for i := len(hops) - 1; i >= 0; i-- {
				hop, readable := parseForwardedAddr(hops[i])
				if !readable {
					break
				}
				if !inRanges(hop, trusted) {
					want = hop
					break
				}
			}
		}
		if got != want {
			t.Fatalf("iter %d peer %s hops %q: clientAddr = %s, want %s", iter, remote, hops, got, want)
		}
		if !inRanges(peer, trusted) && got != peer {
			t.Fatalf("iter %d: untrusted peer %s, result %s", iter, peer, got)
		}
		if got != peer && inRanges(got, trusted) {
			t.Fatalf("iter %d: returned trusted address %s that is not the peer", iter, got)
		}
	}
}

// #188 (4) & (5): loginClientKey groups IPv6 by /64, reads IPv4-mapped as IPv4, and ignores
// zone and port. Behind one trusted proxy, one client's failures never refuse another client.
func TestPBT188LoginClientKeyProperties(t *testing.T) {
	saved := TrustedProxies
	t.Cleanup(func() { TrustedProxies = saved })
	rng := rand.New(rand.NewPCG(188, 2))

	TrustedProxies = nil
	for iter := range 500 {
		var b [16]byte
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		b[0] = 0x20
		a := netip.AddrFrom16(b)
		b2 := b
		for i := 8; i < 16; i++ { // same /64, different interface id
			b2[i] = byte(rng.IntN(256))
		}
		a2 := netip.AddrFrom16(b2)
		key := func(remote string) string {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = remote
			return loginClientKey(r)
		}
		k1 := key(netip.AddrPortFrom(a, uint16(rng.IntN(65535))).String())
		k2 := key("[" + a2.String() + "%eth" + fmt.Sprint(rng.IntN(9)) + "]:" + fmt.Sprint(rng.IntN(65535)))
		if k1 != k2 || k1 != netip.PrefixFrom(a, 64).Masked().String() {
			t.Fatalf("iter %d: same /64 gave keys %q and %q", iter, k1, k2)
		}
		v4 := netip.AddrFrom4([4]byte{byte(1 + rng.IntN(220)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
		kv4 := key(netip.AddrPortFrom(v4, 1).String())
		kmapped := key("[::ffff:" + v4.String() + "]:" + fmt.Sprint(1+rng.IntN(65534)))
		if kv4 != v4.String() || kmapped != kv4 {
			t.Fatalf("iter %d: IPv4 key %q, mapped key %q, want %q", iter, kv4, kmapped, v4)
		}
	}

	proxy := netip.MustParseAddr("10.9.9.9")
	TrustedProxies = []netip.Prefix{netip.PrefixFrom(proxy, 32)}
	for iter := range 100 {
		s := &Server{}
		attacker := pbtAddr(rng, rng.IntN(2) == 0)
		victim := pbtAddr(rng, rng.IntN(2) == 0)
		if netip.PrefixFrom(attacker, 64).Masked() == netip.PrefixFrom(victim, 64).Masked() || attacker == victim {
			continue
		}
		req := func(client netip.Addr) *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			r.RemoteAddr = netip.AddrPortFrom(proxy, 443).String()
			r.Header.Set("X-Forwarded-For", client.String())
			return r
		}
		for range loginFreeAttempts + rng.IntN(5) {
			s.acquireLoginAttempt(httptest.NewRecorder(), req(attacker))
		}
		if loginClientKey(req(attacker)) == loginClientKey(req(victim)) {
			t.Fatalf("iter %d: %s and %s share a key behind the proxy", iter, attacker, victim)
		}
		if _, ok := s.acquireLoginAttempt(httptest.NewRecorder(), req(victim)); !ok {
			t.Fatalf("iter %d: %s's failures locked out %s", iter, attacker, victim)
		}
	}
}
