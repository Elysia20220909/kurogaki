package ownercheck

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/quick"
)

// Invariants O1-O3:
//   - O1: if any resolved address (or IP literal) is disallowed, nothing is dialed.
//   - O2: every dial targets the checked/pinned address only.
//   - O3: IP literals attempt at most one scheme (http only).
func FuzzInvDialPinned(f *testing.F) {
	f.Add("example.com", "tok", []byte{93, 184, 216, 34}, []byte{})
	f.Add("example.com", "../../x?y#z", []byte{8, 8, 8, 8}, []byte{127, 0, 0, 1})
	f.Add("1.2.3.4", "t", []byte{}, []byte{})
	f.Add("[::1]", "t", []byte{}, []byte{})
	f.Add("evil.com@127.0.0.1", "t", []byte{8, 8, 4, 4}, []byte{})
	f.Fuzz(func(t *testing.T, host, token string, a, b []byte) {
		var answer []net.IP
		for _, raw := range [][]byte{a, b} {
			if len(raw) == 4 || len(raw) == 16 {
				answer = append(answer, net.IP(raw))
			}
		}
		var dialled []string
		v := &Verifier{
			LookupIP: func(context.Context, string) ([]net.IP, error) { return answer, nil },
			Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialled = append(dialled, addr)
				return nil, errors.New("no network in test")
			},
		}
		_ = v.VerifyHTTP(context.Background(), host, token)
		checked := answer
		if ip := net.ParseIP(host); ip != nil {
			checked = []net.IP{ip}
		}
		allAllowed := len(checked) > 0
		for _, ip := range checked {
			if !PublicAddress(ip) {
				allAllowed = false
			}
		}
		if !allAllowed {
			if len(dialled) != 0 {
				t.Fatalf("O1: dialled %v for %v", dialled, checked)
			}
			return
		}
		for _, d := range dialled {
			h, _, err := net.SplitHostPort(d)
			if err != nil || !net.ParseIP(h).Equal(checked[0]) {
				t.Fatalf("O2: dialled %q, checked %v", d, checked[0])
			}
		}
		if net.ParseIP(host) != nil && len(dialled) > 1 {
			t.Fatalf("O3: %d dials for an IP literal", len(dialled))
		}
	})
}

// Invariant: PublicAddress returns the same result for 4-byte IPv4 and 16-byte IPv4-mapped IPv6 forms.
func TestInvPublicAddressFormInvariant(t *testing.T) {
	if err := quick.Check(func(a [4]byte) bool {
		v4 := net.IP(a[:])
		v6 := net.IP(netip.AddrFrom16(netip.AddrFrom4(a).As16()).AsSlice())
		return PublicAddress(v4) == PublicAddress(v6)
	}, &quick.Config{MaxCount: 20000}); err != nil {
		t.Fatal(err)
	}
}
