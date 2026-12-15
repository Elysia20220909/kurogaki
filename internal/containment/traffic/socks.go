package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/torpolicy"
)

// The SOCKS5 gate (RFC 0004, stage 3b). The command runner's network has no way out but this
// process, and the recording proxy carries only HTTP and HTTPS. This gate carries any other
// TCP connection (a connect scan, ssh, nc) for a task, to the hosts its allow rules allow.
//
// It speaks RFC 1928 with username/password authentication (RFC 1929) and the CONNECT command
// only. The username and password are the task's proxy credential (TaskProxyAddr); nothing is
// connected without one. What passes is logged, not recorded: the traffic store holds HTTP
// exchanges.

type pendingDial struct{ cancel context.CancelFunc }

func (d *pendingDial) Close() error { d.cancel(); return nil }

const socksTimeout = 10 * time.Second // for the handshake, and for reaching the target

// SOCKS5 reply codes (RFC 1928, section 6).
const (
	socksOK             = 0
	socksNotAllowed     = 2
	socksRefused        = 5
	socksBadCommand     = 7
	socksBadAddressType = 8
)

// serverNetworks lists the networks this process's interfaces are on. With a runner these are
// the control network (postgres, the server itself, the Docker host's gateway), the runner's
// network, and any network attached later. Neither the gate nor the recording proxy dials into
// them (ownSide). It is a variable so tests can stand in for the container's interfaces.
var serverNetworks = interfaceNetworks

// lookupIP resolves a target's name. It is a variable so tests can stand in for DNS.
var lookupIP = net.DefaultResolver.LookupIPAddr

func interfaceNetworks() ([]*net.IPNet, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var nets []*net.IPNet
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			nets = append(nets, n)
		}
	}
	return nets, nil
}

// ServeSOCKS serves the gate on ln until ln is closed.
func (t *Traffic) ServeSOCKS(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go t.serveSOCKS(c)
	}
}

func (t *Traffic) serveSOCKS(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(socksTimeout))
	failed := false
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			failed = true
		}
		return b
	}

	// Greeting: only username/password (method 2) is accepted.
	hello := read(2)
	methods := read(int(hello[1]))
	if failed || hello[0] != 5 {
		return
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == 2
	}
	if !offered {
		c.Write([]byte{5, 0xFF})
		log.Printf("[traffic] SOCKS5: %s からの接続を断りました: タスクの認証情報がありません", c.RemoteAddr())
		return
	}
	c.Write([]byte{5, 2})

	head := read(2)
	user := string(read(int(head[1])))
	secret := string(read(int(read(1)[0])))
	if failed || head[0] != 1 {
		return
	}
	taskID, ok := t.taskOf(user, secret)
	if !ok {
		c.Write([]byte{1, 1})
		log.Printf("[traffic] SOCKS5: %s からの接続を断りました: 認証情報 %q が無効です", c.RemoteAddr(), user)
		return
	}
	c.Write([]byte{1, 0})

	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	req := read(4)
	var host string
	switch req[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 4:
		host = net.IP(read(16)).String()
	case 3:
		host = string(read(int(read(1)[0])))
	default:
		reply(socksBadAddressType)
		return
	}
	p := read(2)
	if failed || req[0] != 5 {
		return
	}
	if req[1] != 1 { // BIND and UDP ASSOCIATE would open ways in and out that nothing judges
		reply(socksBadCommand)
		return
	}
	port := strconv.Itoa(int(p[0])<<8 | int(p[1]))

	ip, err := t.socksTarget(taskID, host)
	if err != nil {
		reply(socksNotAllowed)
		log.Printf("[traffic] SOCKS5: タスク %d の %s への接続を断りました: %v", taskID, net.JoinHostPort(host, port), err)
		return
	}
	// The address that was judged is the one dialed: the name is not resolved a second time.
	ctx, cancel := context.WithTimeout(context.Background(), socksTimeout)
	defer cancel()
	if t.containment != nil {
		dial := &pendingDial{cancel}
		if err := t.containment.Admit(taskID, dial); err != nil {
			reply(socksNotAllowed)
			return
		}
		defer t.containment.Forget(dial)
	}
	up, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	if err != nil {
		reply(socksRefused)
		return
	}
	defer up.Close()
	if t.containment != nil {
		if err := t.containment.Admit(taskID, c); err != nil {
			reply(socksNotAllowed)
			return
		}
		defer t.containment.Forget(c)
		if err := t.containment.Admit(taskID, up); err != nil {
			reply(socksNotAllowed)
			return
		}
		defer t.containment.Forget(up)
	}
	log.Printf("[traffic] SOCKS5: タスク %d を %s（%s）へつなぎました", taskID, net.JoinHostPort(host, port), ip)
	reply(socksOK)
	c.SetDeadline(time.Time{})
	go func() { io.Copy(up, c); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
}

// socksTarget judges host for the task and returns the address to dial, or why not.
func (t *Traffic) socksTarget(taskID int64, host string) (net.IP, error) {
	if torpolicy.HostIsOnion(host) {
		return nil, errors.New("Tor の隠しサービス（.onion）にはつなぎません")
	}
	if t.connectGate == nil && t.taskGate == nil {
		return nil, errors.New("接続先を判定する仕組みが設定されていません")
	}
	if err := t.checkTask(taskID, host, "socks5"); err != nil {
		return nil, err
	}
	// shortcut: no dialing through the global egress proxy; while one is set nothing is
	// connected (dialing directly would go around it). Upgrade when someone needs both.
	if st := t.upstream.Load(); st != nil && (st.url != nil || st.blocked) {
		return nil, errors.New("全体の出口プロキシを設定しているあいだ、SOCKS5 は使えません")
	}
	return t.targetAddr(host)
}

// targetAddr resolves host once and returns the address to dial. The SOCKS5 gate and the
// recording proxy dial exactly this address and never resolve the name again, so a name whose
// answer changes after the check (DNS rebinding) is not followed.
//
// With a runner, this process's own side is never a target, whatever the allow rules say: its
// loopback services see a local caller, the runner's network is where the request came from, and
// the other networks it is on hold postgres and the other services that only the server should
// reach (ownSide).
func (t *Traffic) targetAddr(host string) (net.IP, error) {
	ip := net.ParseIP(host)
	if ip == nil {
		ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
		defer cancel()
		addrs, err := lookupIP(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("%s のアドレスが見つかりません", host)
		}
		ip = addrs[0].IP
	}
	if t.sandbox != nil {
		if err := ownSide(t.sandbox, ip); err != nil {
			return nil, err
		}
	}
	return ip, nil
}

const lookupTimeout = 10 * time.Second

// ownSide returns why ip is on this process's own side (see targetAddr), or nil. It is a variable
// only so that the local-page fixture, whose page is served on loopback by design, can stand in.
var ownSide = func(sandbox *net.IPNet, ip net.IP) error {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || sandbox.Contains(ip) {
		return fmt.Errorf("%s はサーバー自身の側のアドレスです", ip)
	}
	n, err := serverNetworkOf(ip)
	if err != nil {
		return fmt.Errorf("サーバーのつながるネットワークを確認できないため、つなぎません: %w", err)
	}
	if n != nil {
		return fmt.Errorf("%s は、サーバーのつながるネットワーク（%s）のアドレスです", ip, n)
	}
	return nil
}

// serverNetworkOf returns the network of this process's interfaces that holds ip, or nil.
// The interfaces are read for each connection, so a network attached while running counts too.
// With a runner the server is always on some network (at least the runner's), so finding none
// (no addresses, or only kinds interfaceNetworks cannot use) is an error, not "outside them all".
func serverNetworkOf(ip net.IP) (*net.IPNet, error) {
	nets, err := serverNetworks()
	if err != nil {
		return nil, err
	}
	if len(nets) == 0 {
		return nil, errors.New("インターフェースから、つながるネットワークが見つかりません")
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return n, nil
		}
	}
	return nil, nil
}
