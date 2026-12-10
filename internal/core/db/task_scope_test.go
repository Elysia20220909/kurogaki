package db

import (
	"net"
	"testing"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Regression (#254): IPv4-mapped IPv6 addresses (::ffff:10.0.0.1) must unmap to canonical
// IPv4 /32 rather than emitting ::ffff:10.0.0.1/32 (a /32 prefix in 128-bit space).
func TestIPToHostCIDR(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"10.0.0.1", "10.0.0.1/32"},
		{" 192.0.2.5 ", "192.0.2.5/32"},
		{"::ffff:10.0.0.1", "10.0.0.1/32"},
		{"::FFFF:192.0.2.1", "192.0.2.1/32"},
		{"::ffff:0a00:0001", "10.0.0.1/32"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:0db8::0001", "2001:db8::1/128"},
		{"::1", "::1/128"},
		{"fe80::1%eth0", ""},
		{"10.0.0.1/24", ""},
		{"not-an-ip", ""},
		{"", ""},
	}
	for _, tc := range cases {
		got := ipToHostCIDR(tc.in)
		if got != tc.want {
			t.Errorf("ipToHostCIDR(%q) = %q, want %q", tc.in, got, tc.want)
			continue
		}
		if got != "" {
			_, ipNet, err := net.ParseCIDR(got)
			if err != nil {
				t.Errorf("ipToHostCIDR(%q) = %q is not a valid CIDR: %v", tc.in, got, err)
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if ones != bits {
				t.Errorf("ipToHostCIDR(%q) = %q is not a single-host CIDR (/%d of %d bits)", tc.in, got, ones, bits)
			}
		}
	}
}
