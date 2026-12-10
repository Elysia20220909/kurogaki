package traffic

import (
	"math/rand"
	"net"
	"testing"
	"testing/quick"
)

// PR #132 (live interface PBT using only pre-existing socksTarget API):
// ランナー構成（sandbox != nil）では、サーバー自身のインターフェースが属する非ループバック
// ネットワーク上の任意の IP は、タスクの許可ルールが許していても socksTarget で必ず拒否される。

func TestSOCKSTargetRefusesRealHostNetworksPBT(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var hostNets []*net.IPNet
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := n.IP
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			hostNets = append(hostNets, &net.IPNet{IP: ip4.Mask(n.Mask), Mask: n.Mask})
		}
	}
	if len(hostNets) == 0 {
		t.Skip("this machine has no non-loopback IPv4 interface network")
	}

	// Pick a sandbox CIDR disjoint from all real host networks so sandbox.Contains does not mask the check.
	var sandbox *net.IPNet
	for _, cand := range []string{"172.31.255.0/24", "198.18.255.0/24", "100.64.255.0/24"} {
		_, c, _ := net.ParseCIDR(cand)
		overlap := false
		for _, hn := range hostNets {
			if hn.Contains(c.IP) || c.Contains(hn.IP) {
				overlap = true
				break
			}
		}
		if !overlap {
			sandbox = c
			break
		}
	}
	if sandbox == nil {
		t.Skip("could not pick a sandbox CIDR disjoint from host interfaces")
	}

	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetSandboxNet(sandbox)
	tr.SetConnectGate(func(int64, string) error { return nil })

	cfg := &quick.Config{
		MaxCount: 80,
		Rand:     rand.New(rand.NewSource(13203)),
	}
	prop := func(netIdx uint8, hostSeed uint32) bool {
		chosen := hostNets[int(netIdx)%len(hostNets)]
		ip4 := chosen.IP.To4()
		ones, bits := chosen.Mask.Size()
		v := uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
		if ones < bits {
			mask := (uint32(1) << uint(bits-ones)) - 1
			v = (v & ^mask) | (hostSeed & mask)
		}
		target := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
		if target.IsLoopback() || target.IsUnspecified() || target.IsLinkLocalUnicast() || sandbox.Contains(target) {
			return true
		}
		if got, err := tr.socksTarget(7, target.String()); err == nil {
			t.Errorf("target %s lies on real host network %s, but socksTarget allowed (%v)", target, chosen, got)
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
