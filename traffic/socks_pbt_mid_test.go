package traffic

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/quick"
)

// PR #132: serverNetworkOf と socksTarget の性質。
// - serverNetworks が nil / 空 / エラーなら、あらゆる IP を拒否する（fail-closed）
// - serverNetworks のいずれかに含まれる IP は、許可ルールにかかわらず拒否する
// - 含まれず許可ルールが許す非ローカル IP は従来どおり通す
// - 接続（socksTarget 呼び出し）ごとに serverNetworks を毎回呼び直す

type pbtSOCKSNetCase struct {
	Nets    []*net.IPNet
	Target  net.IP
	IsV6    bool
	ErrMode int // 0=normal non-empty, 1=nil slice, 2=empty slice, 3=error
}

// pbtGenRoutableIPv4 generates an IPv4 address outside loopback (127/8),
// unspecified (0/8), link-local (169.254/16), and the test sandbox (172.31.255/24).
func pbtGenRoutableIPv4(r *rand.Rand) net.IP {
	firstOctets := []byte{10, 11, 45, 93, 100, 172, 192, 198, 203}
	a := firstOctets[r.Intn(len(firstOctets))]
	b := byte(r.Intn(256))
	c := byte(r.Intn(256))
	d := byte(1 + r.Intn(254))
	if a == 172 && b == 31 && c == 255 {
		c = 254
	}
	return net.IPv4(a, b, c, d).To4()
}

// pbtGenRoutableIPv6 generates a global unicast IPv6 address in 2001:db8::/32.
func pbtGenRoutableIPv6(r *rand.Rand) net.IP {
	ip := make(net.IP, net.IPv6len)
	ip[0], ip[1], ip[2], ip[3] = 0x20, 0x01, 0x0d, 0xb8
	for i := 4; i < 16; i++ {
		ip[i] = byte(r.Intn(256))
	}
	return ip
}

func (pbtSOCKSNetCase) Generate(r *rand.Rand, _ int) reflect.Value {
	isV6 := r.Intn(4) == 0
	nCount := 1 + r.Intn(4)
	nets := make([]*net.IPNet, 0, nCount)
	for i := 0; i < nCount; i++ {
		if r.Intn(4) == 0 {
			ip := pbtGenRoutableIPv6(r)
			ones := []int{32, 48, 64, 96, 128}[r.Intn(5)]
			mask := net.CIDRMask(ones, 128)
			nets = append(nets, &net.IPNet{IP: ip.Mask(mask), Mask: mask})
		} else {
			ip := pbtGenRoutableIPv4(r)
			ones := []int{8, 16, 24, 28, 32}[r.Intn(5)]
			mask := net.CIDRMask(ones, 32)
			nets = append(nets, &net.IPNet{IP: ip.Mask(mask), Mask: mask})
		}
	}

	var target net.IP
	if r.Intn(2) == 0 {
		// Pick an IP guaranteed to lie inside one of the generated networks (boundary or interior).
		chosen := nets[r.Intn(len(nets))]
		if ip4 := chosen.IP.To4(); ip4 != nil {
			ones, bits := chosen.Mask.Size()
			ipCopy := append(net.IP(nil), ip4...)
			if ones < bits {
				hostBits := uint32(r.Uint32()) & ((uint32(1) << uint(bits-ones)) - 1)
				v := uint32(ipCopy[0])<<24 | uint32(ipCopy[1])<<16 | uint32(ipCopy[2])<<8 | uint32(ipCopy[3])
				v |= hostBits
				ipCopy = net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
			}
			// Avoid accidentally landing in sandbox 172.31.255.0/24 or loopback/link-local.
			_, sb, _ := net.ParseCIDR("172.31.255.0/24")
			if !ipCopy.IsLoopback() && !ipCopy.IsUnspecified() && !ipCopy.IsLinkLocalUnicast() && !sb.Contains(ipCopy) {
				target = ipCopy
			}
		} else {
			ones, bits := chosen.Mask.Size()
			ipCopy := append(net.IP(nil), chosen.IP.To16()...)
			for bit := ones; bit < bits; bit++ {
				if r.Intn(2) == 1 {
					ipCopy[bit/8] |= 1 << uint(7-(bit%8))
				}
			}
			if !ipCopy.IsLoopback() && !ipCopy.IsUnspecified() && !ipCopy.IsLinkLocalUnicast() {
				target = ipCopy
			}
		}
	}
	if target == nil {
		if isV6 {
			target = pbtGenRoutableIPv6(r)
		} else {
			target = pbtGenRoutableIPv4(r)
		}
	}

	errMode := 0
	if roll := r.Intn(10); roll < 3 {
		errMode = roll + 1 // 1=nil, 2=empty, 3=error
	}
	return reflect.ValueOf(pbtSOCKSNetCase{
		Nets:    nets,
		Target:  target,
		IsV6:    isV6,
		ErrMode: errMode,
	})
}

func pbtAnyContains(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func TestServerNetworkOfAndSOCKSTargetPBT(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	// Allow every host in connectGate so server-network enforcement is what decides.
	tr.SetConnectGate(func(int64, string) error { return nil })

	saved := serverNetworks
	t.Cleanup(func() { serverNetworks = saved })

	cfg := &quick.Config{
		MaxCount: 200,
		Rand:     rand.New(rand.NewSource(13201)),
	}
	prop := func(tc pbtSOCKSNetCase) bool {
		var calls atomic.Int64
		serverNetworks = func() ([]*net.IPNet, error) {
			calls.Add(1)
			switch tc.ErrMode {
			case 1:
				return nil, nil
			case 2:
				return []*net.IPNet{}, nil
			case 3:
				return tc.Nets, errors.New("interface read failed")
			default:
				return tc.Nets, nil
			}
		}

		// 1) Direct serverNetworkOf check.
		matchedNet, netErr := serverNetworkOf(tc.Target)
		if calls.Load() != 1 {
			t.Errorf("serverNetworkOf called serverNetworks %d times; want 1", calls.Load())
			return false
		}
		if tc.ErrMode != 0 {
			if netErr == nil || matchedNet != nil {
				t.Errorf("errMode=%d: serverNetworkOf(%s) = (%v, %v); want (nil, err)", tc.ErrMode, tc.Target, matchedNet, netErr)
				return false
			}
		} else {
			wantHit := pbtAnyContains(tc.Nets, tc.Target)
			if netErr != nil {
				t.Errorf("serverNetworkOf(%s) unexpected err: %v", tc.Target, netErr)
				return false
			}
			if wantHit && (matchedNet == nil || !matchedNet.Contains(tc.Target)) {
				t.Errorf("serverNetworkOf(%s) = %v; want matching net from %v", tc.Target, matchedNet, tc.Nets)
				return false
			}
			if !wantHit && matchedNet != nil {
				t.Errorf("serverNetworkOf(%s) = %v; want nil for outside IP", tc.Target, matchedNet)
				return false
			}
		}

		// 2) Full socksTarget check (with permissive allow rule).
		gotIP, dialErr := tr.socksTarget(7, tc.Target.String())
		if calls.Load() != 2 {
			t.Errorf("socksTarget called serverNetworks total %d times; want 2", calls.Load())
			return false
		}
		wantDeny := tc.ErrMode != 0 || pbtAnyContains(tc.Nets, tc.Target)
		if wantDeny {
			if dialErr == nil {
				t.Errorf("errMode=%d target=%s nets=%v: socksTarget allowed (%v); want deny",
					tc.ErrMode, tc.Target, tc.Nets, gotIP)
				return false
			}
		} else {
			if dialErr != nil || !gotIP.Equal(tc.Target) {
				t.Errorf("target=%s outside nets=%v: socksTarget = (%v, %v); want (%s, nil)",
					tc.Target, tc.Nets, gotIP, dialErr, tc.Target)
				return false
			}
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestSOCKSFreshServerNetworksPerConnectionPBT(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	_, sandbox, _ := net.ParseCIDR("172.31.255.0/24")
	tr.SetSandboxNet(sandbox)
	tr.SetConnectGate(func(int64, string) error { return nil })

	saved := serverNetworks
	t.Cleanup(func() { serverNetworks = saved })

	_, baseNet, _ := net.ParseCIDR("10.200.0.0/16")
	_, dynamicNet, _ := net.ParseCIDR("10.99.0.0/16")
	const probeIP = "10.99.12.34"

	cfg := &quick.Config{
		MaxCount: 40,
		Rand:     rand.New(rand.NewSource(13202)),
	}
	prop := func(flags []bool) bool {
		if len(flags) == 0 {
			flags = []bool{false, true, false}
		}
		if len(flags) > 12 {
			flags = flags[:12]
		}
		var calls atomic.Int64
		var current []*net.IPNet
		serverNetworks = func() ([]*net.IPNet, error) {
			calls.Add(1)
			return current, nil
		}

		for i, attached := range flags {
			if attached {
				current = []*net.IPNet{baseNet, dynamicNet}
			} else {
				current = []*net.IPNet{baseNet}
			}
			_, err := tr.socksTarget(7, probeIP)
			if attached && err == nil {
				t.Errorf("step %d: dynamic network attached, but %s was allowed", i, probeIP)
				return false
			}
			if !attached && err != nil {
				t.Errorf("step %d: dynamic network detached, but %s was denied: %v", i, probeIP, err)
				return false
			}
		}
		if got := calls.Load(); got != int64(len(flags)) {
			t.Errorf("serverNetworks called %d times for %d connections; want %d", got, len(flags), len(flags))
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
	_ = fmt.Sprint
}
