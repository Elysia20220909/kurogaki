package traffic

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// The proxy owns its connection wrappers. Cancel requests and interrupt socket I/O
// without closing those wrappers concurrently with a new upstream connection.
type httpStream struct {
	client   net.Conn
	mu       sync.Mutex
	upstream net.Conn
	ctx      context.Context
	cancel   context.CancelFunc
}

func (s *httpStream) Close() error {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.upstream != nil {
		_ = s.upstream.SetDeadline(now)
	}
	return s.client.SetDeadline(now)
}
func (s *httpStream) attach(up net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstream = up
	if s.ctx.Err() != nil && up != nil {
		_ = up.SetDeadline(time.Now())
	}
}
func (t *Traffic) SetContainment(p *containment.Policy, gate func(int64, string, string) error) {
	t.containment = p
	t.taskGate = gate
}
func (t *Traffic) checkTask(id int64, host, kind string) error {
	if t.taskGate != nil {
		return t.taskGate(id, host, kind)
	}
	if t.connectGate == nil {
		return errors.New("接続先を判定できません")
	}
	return t.connectGate(id, host)
}
func (s *sink) ClientConnected(c *mproxy.ClientConn) {
	if s.t.containment != nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.t.clients.Store(c.Conn.RemoteAddr().String(), &httpStream{client: c.Conn, ctx: ctx, cancel: cancel})
	}
}
func (s *sink) ServerConnected(c *mproxy.ConnContext) {
	if v, ok := s.t.clients.Load(c.ClientConn.Conn.RemoteAddr().String()); ok {
		stream := v.(*httpStream)
		if stream.client == c.ClientConn.Conn {
			stream.attach(c.ServerConn.Conn)
		}
	}
}
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	addr := c.Conn.RemoteAddr().String()
	s.t.checked.Delete(addr)
	if v, ok := s.t.clients.Load(addr); ok {
		stream := v.(*httpStream)
		if stream.client != c.Conn {
			return
		}
		s.t.clients.CompareAndDelete(addr, stream)
		stream.cancel()
		s.t.containment.Forget(stream)
	}
}
func (t *Traffic) bindHTTP(id int64, req *http.Request) error {
	if t.containment == nil {
		return nil
	}
	v, ok := t.clients.Load(req.RemoteAddr)
	if !ok {
		return errors.New("プロキシ接続の状態を確認できません")
	}
	stream := v.(*httpStream)
	if err := t.containment.Admit(id, stream); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(stream.ctx, cancel)
	context.AfterFunc(ctx, func() { stop() })
	*req = *req.WithContext(ctx)
	return nil
}
