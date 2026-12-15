package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// TrustedProxiesVar names the environment variable that lists the trusted reverse proxies.
const TrustedProxiesVar = "LIMINWALL_TRUSTED_PROXIES"

// TrustedProxies lists the reverse proxies whose X-Forwarded-For header the login limiter
// believes. Empty, the default, means no forwarding header is read. Set once at startup.
var TrustedProxies []netip.Prefix

// ParseTrustedProxies reads LIMINWALL_TRUSTED_PROXIES: comma-separated IP addresses and CIDR
// ranges. An item that cannot be read is an error, not skipped: the operator would believe
// the proxy is trusted while every client behind it still shares one login limit. A range
// that covers every address (0.0.0.0/0, ::/0) is an error too: every client could then
// write X-Forwarded-For and pick the address it is counted against.
func ParseTrustedProxies(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		prefix, ok := parseProxyRange(item)
		if !ok {
			return nil, fmt.Errorf(locale.T("%s の %q を読めません。信頼するリバースプロキシの IP アドレスか CIDR を、カンマ区切りで指定してください（例：10.0.0.5）"), TrustedProxiesVar, item)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf(locale.T("%s の %q は、すべてのアドレスを含むため受け付けません。すべての接続元が X-Forwarded-For を書いて、ログインの試行回数の制限を逃れられるようになります。リバースプロキシのアドレスだけを指定してください（例：10.0.0.5）"), TrustedProxiesVar, item)
		}
		out = append(out, prefix)
	}
	return out, nil
}

// parseProxyRange reads one address or CIDR range. IPv4-mapped IPv6 is refused because
// addresses are compared after unmapping, so such a range would never match.
func parseProxyRange(item string) (netip.Prefix, bool) {
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		if err != nil || prefix.Addr().Is4In6() {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(item)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// clientAddr returns the address a request is counted against, or false when the connection
// address cannot be read.
//
// It is the connection address unless that address is a trusted proxy. Then it is the first
// X-Forwarded-For entry from the right that is not a trusted proxy: each proxy appends the
// address it saw, so that entry was written by a trusted proxy, and everything to its left
// may have been written by the client. An entry that cannot be read, or a header that names
// only trusted proxies, falls back to the connection address rather than guessing.
func clientAddr(r *http.Request, trusted []netip.Prefix) (netip.Addr, bool) {
	peer, ok := parseAddr(remoteHost(r.RemoteAddr))
	if !ok {
		return netip.Addr{}, false
	}
	if !inRanges(peer, trusted) {
		return peer, true
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, ok := parseForwardedAddr(hops[i])
		if !ok {
			return peer, true
		}
		if !inRanges(hop, trusted) {
			return hop, true
		}
	}
	return peer, true
}

// remoteHost drops the port from a connection address.
func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// parseAddr reads an address and drops what does not identify the client: the zone and the
// IPv4-mapped form.
func parseAddr(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone("").Unmap(), true
}

// parseForwardedAddr reads one X-Forwarded-For entry. Some proxies add the client's port.
func parseForwardedAddr(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	if addr, ok := parseAddr(entry); ok {
		return addr, true
	}
	if addrPort, err := netip.ParseAddrPort(entry); err == nil {
		return addrPort.Addr().WithZone("").Unmap(), true
	}
	return netip.Addr{}, false
}

func inRanges(addr netip.Addr, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Contains(addr) {
			return true
		}
	}
	return false
}
