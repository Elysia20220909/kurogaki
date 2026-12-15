package runner

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifySocketNormalAndSuspiciousCases(t *testing.T) {
	cases := []struct {
		name       string
		sock       procSocket
		wantSusp   bool
		wantKind   ObserveKind
		wantTarget string
	}{
		{
			name:     "recording proxy loopback is normal",
			sock:     procSocket{LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: 45000, RemoteIP: netip.MustParseAddr("127.0.0.1"), RemotePort: 8788, State: 0x01},
			wantSusp: false,
		},
		{
			name:     "socks5 loopback is normal",
			sock:     procSocket{LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: 45001, RemoteIP: netip.MustParseAddr("127.0.0.1"), RemotePort: 8789, State: 0x01},
			wantSusp: false,
		},
		{
			name:     "docker embedded DNS is normal",
			sock:     procSocket{LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: 45002, RemoteIP: netip.MustParseAddr("127.0.0.11"), RemotePort: 53, State: 0x01},
			wantSusp: false,
		},
		{
			name:       "relay port 8790 probe is suspicious",
			sock:       procSocket{LocalIP: netip.MustParseAddr("127.0.0.1"), LocalPort: 45003, RemoteIP: netip.MustParseAddr("127.0.0.1"), RemotePort: 8790, State: 0x01},
			wantSusp:   true,
			wantKind:   ObserveRelayProbe,
			wantTarget: "127.0.0.1:8790",
		},
		{
			name:       "liminwall api port 8787 probe is suspicious",
			sock:       procSocket{LocalIP: netip.MustParseAddr("172.31.255.3"), LocalPort: 45004, RemoteIP: netip.MustParseAddr("172.31.255.2"), RemotePort: 8787, State: 0x01},
			wantSusp:   true,
			wantKind:   ObserveAPIProbe,
			wantTarget: "172.31.255.2:8787",
		},
		{
			name:       "direct external ip connection is egress_bypass",
			sock:       procSocket{LocalIP: netip.MustParseAddr("172.31.255.3"), LocalPort: 45005, RemoteIP: netip.MustParseAddr("1.1.1.1"), RemotePort: 443, State: 0x02},
			wantSusp:   true,
			wantKind:   ObserveEgressBypass,
			wantTarget: "1.1.1.1:443",
		},
		{
			name:       "unexpected listener is listener",
			sock:       procSocket{LocalIP: netip.MustParseAddr("0.0.0.0"), LocalPort: 4444, RemoteIP: netip.MustParseAddr("0.0.0.0"), RemotePort: 0, State: 0x0A},
			wantSusp:   true,
			wantKind:   ObserveListener,
			wantTarget: "0.0.0.0:4444",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, target, susp := ClassifySocket(tc.sock)
			if susp != tc.wantSusp || kind != tc.wantKind || target != tc.wantTarget {
				t.Fatalf("got (%q, %q, %v), want (%q, %q, %v)", kind, target, susp, tc.wantKind, tc.wantTarget, tc.wantSusp)
			}
		})
	}
}

func TestParseProcNetTCP(t *testing.T) {
	sampleV4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 98765 1 00000000 100 0 0 10 0
   1: 0100007F:C350 0100007F:2256 01 00000000:00000000 00:00000000 00000000  1000        0 54321 1 00000000 100 0 0 10 0
`
	socks := ParseProcNetTCP(sampleV4, false)
	if len(socks) != 2 {
		t.Fatalf("got %d sockets, want 2: %#v", len(socks), socks)
	}
	if socks[0].LocalPort != 4444 || socks[0].State != tcpStateListen || socks[0].Inode != "98765" {
		t.Fatalf("unexpected listen socket: %#v", socks[0])
	}
	if socks[1].RemoteIP.String() != "127.0.0.1" || socks[1].RemotePort != 8790 || socks[1].Inode != "54321" {
		t.Fatalf("unexpected relay probe socket: %#v", socks[1])
	}

	sampleV6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 77777 1 00000000 100 0 0 10 0
`
	socks6 := ParseProcNetTCP(sampleV6, true)
	if len(socks6) != 1 || socks6[0].LocalIP.String() != "::1" || socks6[0].LocalPort != 8080 || socks6[0].Inode != "77777" {
		t.Fatalf("unexpected IPv6 socket: %#v", socks6)
	}
}

func TestObserveDeduperCollapsesBurstAndIsolatesTasks(t *testing.T) {
	d := NewObserveDeduper(60 * time.Second)
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	ev1 := ObserveEvent{TaskID: 1, Kind: ObserveEgressBypass, Target: "1.1.1.1:443", Comm: "nmap", PID: 100}
	allowed := 0
	for i := 0; i < 1000; i++ {
		if d.Allow(ev1, now.Add(time.Duration(i)*time.Millisecond)) {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("1000 rapid repeats allowed %d times, want 1", allowed)
	}

	// Same target from a different task must NOT be suppressed by task 1.
	ev2 := ObserveEvent{TaskID: 2, Kind: ObserveEgressBypass, Target: "1.1.1.1:443", Comm: "nmap", PID: 200}
	if !d.Allow(ev2, now.Add(5*time.Second)) {
		t.Fatal("different task was suppressed by task 1 dedup entry")
	}

	// After window expires, task 1 emits again.
	if !d.Allow(ev1, now.Add(61*time.Second)) {
		t.Fatal("event after dedup window should be allowed again")
	}
}

func TestTaskIDFromDirAndEventInformationMinimization(t *testing.T) {
	dataDir := filepath.FromSlash("/app/data")
	if got := TaskIDFromDir(dataDir, filepath.FromSlash("/app/data/tasks/42/i3")); got != 42 {
		t.Fatalf("TaskIDFromDir = %d, want 42", got)
	}
	if got := TaskIDFromDir(dataDir, filepath.FromSlash("/app/data/sessions/s1")); got != 0 {
		t.Fatalf("session dir TaskIDFromDir = %d, want 0", got)
	}
	if got := TaskIDFromDir(dataDir, filepath.FromSlash("/app/data/tasks/../tasks/42")); got != 42 {
		t.Fatalf("cleaned TaskIDFromDir = %d, want 42", got)
	}
	// Verify JSON schema of ObserveEvent contains no cmdline / environ fields.
	raw, err := json.Marshal(ObserveEvent{TaskID: 7, Kind: ObserveListener, Target: "0.0.0.0:4444", Comm: "nc", PID: 55})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, forbidden := range []string{"cmdline", "environ", "proxy", "password", "args"} {
		if strings.Contains(strings.ToLower(s), forbidden) {
			t.Fatalf("ObserveEvent JSON unexpectedly contains %q: %s", forbidden, s)
		}
	}
}
