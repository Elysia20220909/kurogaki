package runner

import (
	"encoding/binary"
	"net/netip"
)

const (
	linuxAFInet  uint16 = 2
	linuxAFInet6 uint16 = 10
)

// ParseSockaddr parses raw Linux sockaddr_in / sockaddr_in6 bytes (little-endian
// family header, network byte-order port and IP) captured from connect(2).
// Non-IP address families (e.g. AF_UNIX, AF_NETLINK) return ok=false so they
// never produce false-positive network observations.
func ParseSockaddr(raw []byte) (ip netip.Addr, port uint16, ok bool) {
	if len(raw) < 2 {
		return netip.Addr{}, 0, false
	}
	family := binary.LittleEndian.Uint16(raw[0:2])
	switch family {
	case linuxAFInet:
		if len(raw) < 8 {
			return netip.Addr{}, 0, false
		}
		port = binary.BigEndian.Uint16(raw[2:4])
		var addr4 [4]byte
		copy(addr4[:], raw[4:8])
		return netip.AddrFrom4(addr4), port, true
	case linuxAFInet6:
		if len(raw) < 24 {
			return netip.Addr{}, 0, false
		}
		port = binary.BigEndian.Uint16(raw[2:4])
		var addr6 [16]byte
		copy(addr6[:], raw[8:24])
		return netip.AddrFrom16(addr6).Unmap(), port, true
	default:
		return netip.Addr{}, 0, false
	}
}

// ClassifyConnectSockaddr classifies a raw Linux sockaddr argument passed to
// connect(2) using the exact same rules as ClassifySocket (#249 / RFC 0005 5d).
func ClassifyConnectSockaddr(raw []byte) (kind ObserveKind, target string, suspicious bool) {
	ip, port, ok := ParseSockaddr(raw)
	if !ok {
		return "", "", false
	}
	return ClassifySocket(procSocket{
		RemoteIP:   ip,
		RemotePort: port,
		State:      0x02, // TCP_SYN_SENT
	})
}
