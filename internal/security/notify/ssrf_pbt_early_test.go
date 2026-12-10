package notify

import (
	"math/rand"
	"net"
	"testing"
	"testing/quick"
)

// PR #80: IsBlockedDialIP matches loopback, link-local, unspecified, and multicast
// exclusively, treats IPv4-mapped IPv6 identically to its IPv4 address, and never
// blocks RFC1918 private addresses.

func expectedBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func TestIsBlockedDialIPProperty(t *testing.T) {
	if !IsBlockedDialIP(nil) {
		t.Fatal("IsBlockedDialIP(nil) = false, want true")
	}

	cfg := &quick.Config{
		MaxCount: 600,
		Rand:     rand.New(rand.NewSource(8001)),
	}
	prop := func(seed int64, mode uint8) bool {
		rng := rand.New(rand.NewSource(seed))
		switch mode % 7 {
		case 0: // Arbitrary IPv4 + its IPv4-mapped IPv6 form
			v4 := net.IPv4(byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))).To4()
			mapped := make(net.IP, 16)
			mapped[10], mapped[11] = 0xff, 0xff
			copy(mapped[12:], v4)

			got4 := IsBlockedDialIP(v4)
			gotMapped := IsBlockedDialIP(mapped)
			want := expectedBlockedDialIP(v4)
			if got4 != want || gotMapped != got4 {
				t.Logf("IPv4 %s / mapped %s: got4=%v gotMapped=%v want=%v", v4, mapped, got4, gotMapped, want)
				return false
			}
			return true

		case 1: // Arbitrary 16-byte IPv6
			ip := make(net.IP, 16)
			for i := range ip {
				ip[i] = byte(rng.Intn(256))
			}
			if got, want := IsBlockedDialIP(ip), expectedBlockedDialIP(ip); got != want {
				t.Logf("IPv6 %s: got=%v want=%v", ip, got, want)
				return false
			}
			return true

		case 2: // RFC1918 private addresses (must NEVER be blocked)
			var v4 net.IP
			switch rng.Intn(3) {
			case 0:
				v4 = net.IPv4(10, byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
			case 1:
				v4 = net.IPv4(172, byte(16+rng.Intn(16)), byte(rng.Intn(256)), byte(rng.Intn(256)))
			default:
				v4 = net.IPv4(192, 168, byte(rng.Intn(256)), byte(rng.Intn(256)))
			}
			if IsBlockedDialIP(v4) || IsBlockedDialIP(v4.To16()) {
				t.Logf("RFC1918 %s was wrongly blocked", v4)
				return false
			}
			return true

		case 3: // Loopback (127.0.0.0/8 and ::1, plus ::ffff:127.x.y.z)
			v4 := net.IPv4(127, byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
			if !IsBlockedDialIP(v4) || !IsBlockedDialIP(v4.To16()) || !IsBlockedDialIP(net.IPv6loopback) {
				t.Logf("loopback %s was not blocked", v4)
				return false
			}
			return true

		case 4: // Link-local (169.254.0.0/16 and fe80::/10)
			v4 := net.IPv4(169, 254, byte(rng.Intn(256)), byte(rng.Intn(256)))
			v6 := make(net.IP, 16)
			v6[0] = 0xfe
			v6[1] = 0x80 | byte(rng.Intn(0x40))
			for i := 2; i < 16; i++ {
				v6[i] = byte(rng.Intn(256))
			}
			if !IsBlockedDialIP(v4) || !IsBlockedDialIP(v4.To16()) || !IsBlockedDialIP(v6) {
				t.Logf("link-local %s or %s was not blocked", v4, v6)
				return false
			}
			return true

		case 5: // Multicast (224.0.0.0/4 and ff00::/8)
			v4 := net.IPv4(byte(224+rng.Intn(16)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256)))
			v6 := make(net.IP, 16)
			v6[0] = 0xff
			for i := 1; i < 16; i++ {
				v6[i] = byte(rng.Intn(256))
			}
			if !IsBlockedDialIP(v4) || !IsBlockedDialIP(v4.To16()) || !IsBlockedDialIP(v6) {
				t.Logf("multicast %s or %s was not blocked", v4, v6)
				return false
			}
			return true

		default: // Unspecified (0.0.0.0 and ::)
			if !IsBlockedDialIP(net.IPv4zero) || !IsBlockedDialIP(net.IPv4zero.To16()) || !IsBlockedDialIP(net.IPv6zero) {
				t.Log("unspecified IP was not blocked")
				return false
			}
			return true
		}
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
