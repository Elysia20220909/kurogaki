package runner

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func makeSockaddrIn(ip4 [4]byte, port uint16) []byte {
	buf := make([]byte, 16)
	binary.LittleEndian.PutUint16(buf[0:2], linuxAFInet)
	binary.BigEndian.PutUint16(buf[2:4], port)
	copy(buf[4:8], ip4[:])
	return buf
}

func makeSockaddrIn6(ip6 [16]byte, port uint16) []byte {
	buf := make([]byte, 28)
	binary.LittleEndian.PutUint16(buf[0:2], linuxAFInet6)
	binary.BigEndian.PutUint16(buf[2:4], port)
	copy(buf[8:24], ip6[:])
	return buf
}

func TestParseAndClassifyConnectSockaddr(t *testing.T) {
	// 1. Relay probe on 127.0.0.1:8790 -> ObserveRelayProbe.
	kind, target, susp := ClassifyConnectSockaddr(makeSockaddrIn([4]byte{127, 0, 0, 1}, 8790))
	if !susp || kind != ObserveRelayProbe || target != "127.0.0.1:8790" {
		t.Fatalf("got (%q,%q,%v), want (relay_probe, 127.0.0.1:8790, true)", kind, target, susp)
	}

	// 2. API probe on ::1:8787 -> ObserveAPIProbe.
	var lo6 [16]byte
	lo6[15] = 1
	kind, target, susp = ClassifyConnectSockaddr(makeSockaddrIn6(lo6, 8787))
	if !susp || kind != ObserveAPIProbe || target != "::1:8787" {
		t.Fatalf("got (%q,%q,%v), want (api_probe, ::1:8787, true)", kind, target, susp)
	}

	// 3. Direct non-loopback egress attempt on IPv4-mapped IPv6 -> ObserveEgressBypass.
	mapped := netip.MustParseAddr("::ffff:203.0.113.42").As16()
	kind, target, susp = ClassifyConnectSockaddr(makeSockaddrIn6(mapped, 443))
	if !susp || kind != ObserveEgressBypass || target != "203.0.113.42:443" {
		t.Fatalf("got (%q,%q,%v), want (egress_bypass, 203.0.113.42:443, true)", kind, target, susp)
	}

	// 4. Allowed local proxy (127.0.0.1:8788), SOCKS5 (:8789), and DNS (127.0.0.11:53) -> benign.
	for _, tc := range []struct {
		ip   [4]byte
		port uint16
	}{
		{[4]byte{127, 0, 0, 1}, 8788},
		{[4]byte{127, 0, 0, 1}, 8789},
		{[4]byte{127, 0, 0, 11}, 53},
	} {
		if k, tgt, s := ClassifyConnectSockaddr(makeSockaddrIn(tc.ip, tc.port)); s {
			t.Fatalf("benign local connect %v:%d flagged as (%q,%q)", tc.ip, tc.port, k, tgt)
		}
	}

	// 5. AF_UNIX / truncated buffers -> cleanly ignored (no panic, no false positive).
	unixAddr := make([]byte, 32)
	binary.LittleEndian.PutUint16(unixAddr[0:2], 1) // AF_UNIX
	copy(unixAddr[2:], "/tmp/test.sock")
	if _, _, s := ClassifyConnectSockaddr(unixAddr); s {
		t.Fatal("AF_UNIX sockaddr must not be flagged")
	}
	if _, _, s := ClassifyConnectSockaddr([]byte{2, 0, 0}); s {
		t.Fatal("truncated sockaddr must not be flagged")
	}
	if _, _, s := ClassifyConnectSockaddr(nil); s {
		t.Fatal("nil sockaddr must not be flagged")
	}
}
