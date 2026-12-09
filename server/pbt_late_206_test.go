package server

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

// #206: ParseTrustedProxies. Every accepted range has Bits() > 0 and is masked. Anything that
// masks to /0, IPv4-mapped ranges or addresses, zoned addresses and unreadable items are errors.
// The accepted set contains exactly the addresses one of the input ranges contains, and how commas
// and spaces are arranged does not change the result.
func TestPBT206ParseTrustedProxiesProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(206, 1))
	goodItem := func() (string, netip.Prefix) {
		if rng.IntN(2) == 0 {
			a := netip.AddrFrom4([4]byte{byte(1 + rng.IntN(220)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))})
			if rng.IntN(3) == 0 {
				return a.String(), netip.PrefixFrom(a, 32)
			}
			p := netip.PrefixFrom(a, 1+rng.IntN(32))
			return p.String(), p
		}
		var b [16]byte
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		b[0] = 0x20
		a := netip.AddrFrom16(b)
		if rng.IntN(3) == 0 {
			return a.String(), netip.PrefixFrom(a, 128)
		}
		p := netip.PrefixFrom(a, 1+rng.IntN(128))
		return p.String(), p
	}
	badItems := []string{
		"0.0.0.0/0", "::/0", "8.8.8.8/0", "2001:db8::1/0", "::ffff:10.0.0.1", "::ffff:10.0.0.0/104",
		"fe80::1%eth0", "10.0.0.1/33", "not-an-ip", "10.0.0", "10.0.0.1/", "/24", "1.2.3.4/-1",
	}
	seps := []string{",", " ,", ", ", " , ", ",,", ", ,"}
	join := func(items []string) string {
		var b strings.Builder
		if rng.IntN(2) == 0 {
			b.WriteString("  ")
		}
		for i, it := range items {
			if i > 0 {
				b.WriteString(seps[rng.IntN(len(seps))])
			}
			b.WriteString(it)
		}
		if rng.IntN(2) == 0 {
			b.WriteString(" ,")
		}
		return b.String()
	}

	for iter := range 1500 {
		n := 1 + rng.IntN(4)
		items := make([]string, n)
		inputs := make([]netip.Prefix, n)
		for i := range n {
			items[i], inputs[i] = goodItem()
		}
		bad := rng.IntN(4) == 0
		if bad {
			items = append(items, "")
			copy(items[1:], items)
			items[rng.IntN(len(items))] = badItems[rng.IntN(len(badItems))]
		}
		v := join(items)
		got, err := ParseTrustedProxies(v)
		if bad {
			if err == nil {
				t.Fatalf("iter %d: ParseTrustedProxies(%q) accepted a bad item: %v", iter, v, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("iter %d: ParseTrustedProxies(%q): %v", iter, v, err)
		}
		again, err := ParseTrustedProxies(join(items))
		if err != nil || fmt.Sprint(again) != fmt.Sprint(got) {
			t.Fatalf("iter %d: separators changed the result: %v vs %v (%v)", iter, got, again, err)
		}
		for _, p := range got {
			if p.Bits() <= 0 || p != p.Masked() {
				t.Fatalf("iter %d: accepted %s is /0 or not masked", iter, p)
			}
		}
		for range 30 {
			var probe netip.Addr
			base := inputs[rng.IntN(len(inputs))].Addr()
			if base.Is4() {
				b := base.As4()
				b[3] ^= byte(rng.IntN(256))
				if rng.IntN(2) == 0 {
					b[1] ^= byte(rng.IntN(256))
				}
				probe = netip.AddrFrom4(b)
			} else {
				b := base.As16()
				b[15] ^= byte(rng.IntN(256))
				if rng.IntN(2) == 0 {
					b[3] ^= byte(rng.IntN(256))
				}
				probe = netip.AddrFrom16(b)
			}
			want := false
			for _, p := range inputs {
				want = want || p.Contains(probe)
			}
			if inRanges(probe, got) != want {
				t.Fatalf("iter %d: Contains(%s) = %v, inputs say %v (%v)", iter, probe, !want, want, inputs)
			}
		}
	}
}
