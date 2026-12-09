// Package ownercheck verifies that someone owns a public target before AegisLoop lets an allow
// rule open it (RFC 0002 stage 4): a DNS TXT record proves a domain and its subdomains, a file on
// the web server proves that one host.
//
// The check reaches out to the Internet, so it guards itself: it only ever asks for one fixed
// name or path, it connects only to public addresses (the address it checked, so a second DNS
// answer cannot swap in an internal server), it follows no redirect, and it reads a few bytes.
package ownercheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	challengeLabel = "_aegisloop-challenge."
	valuePrefix    = "aegisloop-verify="
	wellKnownPath  = "/.well-known/aegisloop-verify/"
	maxBody        = 4 << 10
	defaultTimeout = 5 * time.Second
)

// ChallengeName is the DNS name that must hold the TXT record for domain.
func ChallengeName(domain string) string { return challengeLabel + domain }

// ChallengeValue is the TXT record's content.
func ChallengeValue(token string) string { return valuePrefix + token }

// ChallengePath is where the web server must serve the token, as the whole body.
func ChallengePath(token string) string { return wellKnownPath + token }

// Verifier runs the checks. The zero value uses the system resolver and the network directly;
// tests replace the functions.
type Verifier struct {
	LookupTXT   func(ctx context.Context, name string) ([]string, error)
	LookupIP    func(ctx context.Context, host string) ([]net.IP, error)
	Dial        func(ctx context.Context, network, addr string) (net.Conn, error)
	AddrAllowed func(net.IP) bool // nil: PublicAddress
	TLSConfig   *tls.Config       // nil: the system roots
	Timeout     time.Duration     // per attempt; 0: 5 seconds
}

func (v *Verifier) timeout() time.Duration {
	if v.Timeout > 0 {
		return v.Timeout
	}
	return defaultTimeout
}

// VerifyDNS checks that ChallengeName(domain) holds ChallengeValue(token).
func (v *Verifier) VerifyDNS(ctx context.Context, domain, token string) error {
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	lookup := v.LookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	name := ChallengeName(domain)
	records, err := lookup(ctx, name)
	if err != nil {
		return fmt.Errorf("%s の TXT レコードを読めませんでした: %w", name, err)
	}
	if !slices.Contains(records, ChallengeValue(token)) {
		return fmt.Errorf("%s に、確認用の TXT レコードが見つかりません", name)
	}
	return nil
}

// VerifyHTTP checks that host serves token at ChallengePath(token). A name is tried over HTTPS,
// then HTTP; an IP over HTTP only, since its certificate would not name it.
func (v *Verifier) VerifyHTTP(ctx context.Context, host, token string) error {
	ip, err := v.pickAddress(ctx, host)
	if err != nil {
		return err
	}
	schemes := []string{"https", "http"}
	if net.ParseIP(host) != nil {
		schemes = []string{"http"}
	}
	var errs []error
	for _, scheme := range schemes {
		err := v.fetch(ctx, scheme, host, ip, token)
		if err == nil {
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", scheme, err))
	}
	return fmt.Errorf("%s%s で確認できませんでした: %w", host, ChallengePath("…"), errors.Join(errs...))
}

// pickAddress resolves host and returns an address to connect to, refusing the host if any of
// its addresses is not public.
func (v *Verifier) pickAddress(ctx context.Context, host string) (net.IP, error) {
	allowed := v.AddrAllowed
	if allowed == nil {
		allowed = PublicAddress
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookup := v.LookupIP
		if lookup == nil {
			lookup = func(ctx context.Context, h string) ([]net.IP, error) {
				return net.DefaultResolver.LookupIP(ctx, "ip", h)
			}
		}
		lctx, cancel := context.WithTimeout(ctx, v.timeout())
		defer cancel()
		var err error
		if ips, err = lookup(lctx, host); err != nil {
			return nil, fmt.Errorf("%s の名前解決に失敗しました: %w", host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s のアドレスが見つかりません", host)
	}
	for _, ip := range ips {
		if !allowed(ip) {
			return nil, fmt.Errorf("%s は公開されていないアドレス（%s）を指すので、確認しません", host, ip)
		}
	}
	return ips[0], nil
}

func (v *Verifier) fetch(ctx context.Context, scheme, host string, ip net.IP, token string) error {
	ctx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	dial := v.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tlsConfig := v.TLSConfig.Clone()
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.ServerName = host
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil, // straight to the checked address
			// Whatever address the URL names, connect only to the address checked above.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return dial(ctx, network, net.JoinHostPort(ip.String(), port))
			},
			TLSClientConfig:   tlsConfig,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+hostForURL(host)+ChallengePath(token), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(body)) != token {
		return errors.New("ファイルの中身が、確認用の値と一致しません")
	}
	return nil
}

func hostForURL(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "[" + host + "]"
	}
	return host
}

// notPublic lists the blocks PublicAddress refuses: the IANA special-purpose registries
// (RFC 6890 and later) and the IPv6 blocks that carry an IPv4 address, whatever that address is,
// since a translator may forward to an internal network. Shared address space (100.64.0.0/10) is
// a carrier's internal network. A whole block is refused even where IANA marks a few addresses
// in it as reachable: the check has no reason to connect there.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network
	netip.MustParsePrefix("10.0.0.0/8"),      // private
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local
	netip.MustParsePrefix("172.16.0.0/12"),   // private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation (TEST-NET-1)
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast (deprecated)
	netip.MustParsePrefix("192.168.0.0/16"),  // private
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation (TEST-NET-3)
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, and the limited broadcast address

	netip.MustParsePrefix("::/96"),          // unspecified, loopback, IPv4-compatible (deprecated)
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001::/23"),      // IETF protocol assignments, Teredo (2001::/32) among them
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("3fff::/20"),      // documentation
	netip.MustParsePrefix("5f00::/16"),      // SRv6 SIDs
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("fec0::/10"),      // site-local (deprecated)
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// globalUnicastV6 is the only IPv6 block allocated for global unicast; nothing outside it is public.
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

// PublicAddress reports whether ip is an ordinary Internet address the check may connect to.
// An IPv4-mapped IPv6 address is judged as the IPv4 address it maps.
func PublicAddress(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.Is6() && !globalUnicastV6.Contains(addr) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}
