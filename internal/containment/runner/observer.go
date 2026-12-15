package runner

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ObserveKind categorizes a suspicious process/socket observation inside the
// runner container (#249 / RFC 0005 Section 5d).
type ObserveKind string

const (
	ObserveRelayProbe   ObserveKind = "relay_probe"   // connection toward runner relay (:8790)
	ObserveAPIProbe     ObserveKind = "api_probe"     // connection toward liminwall API (:8787)
	ObserveEgressBypass ObserveKind = "egress_bypass" // direct non-loopback TCP outside proxy/DNS
	ObserveListener     ObserveKind = "listener"      // unexpected TCP LISTEN socket bound by a task process
)

// ObserveEvent is a minimized observation record streamed from the runner to
// the server over kWatch. By design it carries NO command-line arguments, NO
// environment variables, and NO proxy credentials (#249 information minimization).
type ObserveEvent struct {
	TaskID     int64       `json:"task_id"`
	Kind       ObserveKind `json:"kind"`
	Target     string      `json:"target"`
	Comm       string      `json:"comm"`
	PID        int         `json:"pid"`
	ObservedAt time.Time   `json:"observed_at"`
}

// procSocket is one parsed line from /proc/net/tcp or /proc/net/tcp6.
type procSocket struct {
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	State      uint8
	Inode      string
}

const (
	tcpStateListen uint8 = 0x0A
	tcpStateClose  uint8 = 0x07
)

// ParseProcNetTCP parses /proc/net/tcp (ipv6=false) or /proc/net/tcp6 (ipv6=true).
func ParseProcNetTCP(raw string, ipv6 bool) []procSocket {
	var out []procSocket
	sc := bufio.NewScanner(strings.NewReader(raw))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "sl ") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport, ok1 := parseProcHexAddr(fields[1], ipv6)
		rip, rport, ok2 := parseProcHexAddr(fields[2], ipv6)
		st64, errSt := strconv.ParseUint(fields[3], 16, 8)
		inode := fields[9]
		if !ok1 || !ok2 || errSt != nil || inode == "" || inode == "0" {
			continue
		}
		out = append(out, procSocket{
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      uint8(st64),
			Inode:      inode,
		})
	}
	return out
}

func parseProcHexAddr(s string, ipv6 bool) (netip.Addr, uint16, bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	p64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(ipHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	if !ipv6 {
		if len(b) != 4 {
			return netip.Addr{}, 0, false
		}
		// /proc/net/tcp encodes IPv4 in host (little-endian on amd64/arm64) 32-bit word order.
		var raw [4]byte
		v := binary.BigEndian.Uint32(b)
		binary.LittleEndian.PutUint32(raw[:], v)
		return netip.AddrFrom4(raw), uint16(p64), true
	}
	if len(b) != 16 {
		return netip.Addr{}, 0, false
	}
	var raw [16]byte
	for i := 0; i < 16; i += 4 {
		v := binary.BigEndian.Uint32(b[i : i+4])
		binary.LittleEndian.PutUint32(raw[i:i+4], v)
	}
	addr := netip.AddrFrom16(raw).Unmap()
	return addr, uint16(p64), true
}

// ClassifySocket classifies one socket belonging to a task process inside the
// runner. Normal proxy (127.0.0.1:8788/8789) and Docker embedded DNS
// (127.0.0.11:53) connections return suspicious=false.
func ClassifySocket(sock procSocket) (kind ObserveKind, target string, suspicious bool) {
	if sock.State == tcpStateClose {
		return "", "", false
	}
	if sock.State == tcpStateListen {
		return ObserveListener, fmt.Sprintf("%s:%d", sock.LocalIP, sock.LocalPort), true
	}
	// Outbound / active connection classification.
	if sock.RemotePort == 0 {
		return "", "", false
	}
	if sock.RemotePort == 8790 {
		return ObserveRelayProbe, fmt.Sprintf("%s:%d", sock.RemoteIP, sock.RemotePort), true
	}
	if sock.RemotePort == 8787 {
		return ObserveAPIProbe, fmt.Sprintf("%s:%d", sock.RemoteIP, sock.RemotePort), true
	}
	// Normal runner local forwarders (recording proxy :8788, SOCKS5 :8789) and DNS (127.0.0.11:53).
	if sock.RemoteIP.IsLoopback() {
		if sock.RemotePort == 8788 || sock.RemotePort == 8789 || sock.RemotePort == 53 {
			return "", "", false
		}
		// Other loopback ephemeral connections (e.g. Chromium CDP / local test servers) are allowed.
		return "", "", false
	}
	// Any non-loopback TCP target from a task inside the sandbox is an egress bypass attempt.
	return ObserveEgressBypass, fmt.Sprintf("%s:%d", sock.RemoteIP, sock.RemotePort), true
}

// TaskIDFromDir extracts the numeric task ID from a runner path such as
// "<dataDir>/tasks/42" or "<dataDir>/tasks/42/i3". Returns 0 for non-task dirs.
func TaskIDFromDir(dataDir, dir string) int64 {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(dir) == "" {
		return 0
	}
	rel, err := filepath.Rel(filepath.Clean(dataDir), filepath.Clean(dir))
	if err != nil || !filepath.IsLocal(rel) {
		return 0
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) < 2 || parts[0] != "tasks" {
		return 0
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

// ObserveDeduper collapses repeated (taskID, kind, target) events within a
// rolling time window so rapid bursts (e.g. nmap scans) count once per window
// and never bleed across tasks (#249).
type ObserveDeduper struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[observeKey]time.Time
}

type observeKey struct {
	taskID int64
	kind   ObserveKind
	target string
}

// NewObserveDeduper returns a deduplicator for the given window (defaults to 60s).
func NewObserveDeduper(window time.Duration) *ObserveDeduper {
	if window <= 0 {
		window = 60 * time.Second
	}
	return &ObserveDeduper{
		window: window,
		seen:   make(map[observeKey]time.Time),
	}
}

// Allow reports whether ev should be emitted at time now (true on first sight
// or once the previous emission is older than window).
func (d *ObserveDeduper) Allow(ev ObserveEvent, now time.Time) bool {
	if d == nil {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) > 4096 {
		cutoff := now.Add(-d.window)
		for k, ts := range d.seen {
			if !ts.After(cutoff) {
				delete(d.seen, k)
			}
		}
	}
	key := observeKey{taskID: ev.TaskID, kind: ev.Kind, target: ev.Target}
	if prev, ok := d.seen[key]; ok && now.Sub(prev) < d.window {
		return false
	}
	d.seen[key] = now
	return true
}

// WatchEvents connects to a runner's kWatch stream and invokes onEvent for each
// observed suspicious event. It reconnects with bounded backoff until ctx is
// cancelled and reports liveness transitions via onStatus.
func WatchEvents(ctx context.Context, addr, token string, onEvent func(ObserveEvent), onStatus func(active bool, errMsg string)) {
	addr = strings.TrimSpace(addr)
	if addr == "" || ctx == nil {
		return
	}
	if strings.TrimSpace(token) == "" {
		token = DefaultToken()
	}
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		err := watchOnce(ctx, addr, token, onEvent, onStatus)
		if ctx.Err() != nil {
			return
		}
		if onStatus != nil {
			msg := "disconnected"
			if err != nil {
				msg = err.Error()
			}
			onStatus(false, msg)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 5*time.Second {
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
		}
	}
}

func watchOnce(ctx context.Context, addr, token string, onEvent func(ObserveEvent), onStatus func(active bool, errMsg string)) error {
	dialer := net.Dialer{Timeout: controlTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	bw := bufio.NewWriter(conn)
	if err := gob.NewEncoder(bw).Encode(msg{Kind: kWatch, Token: token}); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	dec := gob.NewDecoder(conn)
	var first msg
	if err := dec.Decode(&first); err != nil {
		return err
	}
	if first.Kind != kAck || first.Code != 0 {
		return fmt.Errorf("runner kWatch rejected (kind=%d code=%d)", first.Kind, first.Code)
	}
	if onStatus != nil {
		onStatus(true, "")
	}
	for {
		var m msg
		if err := dec.Decode(&m); err != nil {
			return err
		}
		if m.Kind == kEvent && m.Event != nil && onEvent != nil {
			onEvent(*m.Event)
		}
	}
}
