package traffic

import (
	"bufio"
	"context"
	"github.com/Elysia20220909/liminwall/internal/containment/containment"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestCoolingCutsEstablishedSOCKS(t *testing.T) {
	f := newSOCKSFixture(t, "127.0.0.1")
	p := oneDenialPolicy()
	f.tr.SetContainment(p, func(id int64, host, kind string) error { return f.tr.connectGate(id, host) })
	d, err := proxy.SOCKS5("tcp", f.socks, &proxy.Auth{User: f.user, Password: f.secret}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", f.target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		t.Fatal(err)
	}
	p.Deny(7)
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("cooling left SOCKS stream open")
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		t.Fatal("stream did not close")
	}
}
func oneDenialPolicy() *containment.Policy {
	l, _ := containment.FromEnv(func(string) string { return "" })
	l.Denials = 1
	return containment.New(l, time.Now)
}
func TestCoolingCutsEstablishedHTTP(t *testing.T) {
	stop := make(chan struct{})
	arrived := make(chan struct{})
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		io.WriteString(w, "start\n")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer page.Close()
	defer close(stop)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	p := oneDenialPolicy()
	tr.SetContainment(p, func(id int64, host, kind string) error { return p.Admit(id, nil) })
	go tr.Start()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	u, err := url.Parse(tr.TaskProxyAddr(7))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", page.URL, nil)
	// The recording proxy buffers short responses. Waiting for the origin instead of the
	// client's first byte also covers admitted requests that have not yet returned headers.
	result := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			_, err = bufio.NewReader(resp.Body).ReadString(0)
		}
		result <- err
	}()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("origin never received the admitted request")
	}
	p.Deny(7)
	select {
	case <-result:
		if ctx.Err() != nil {
			t.Fatal("client expired instead of closing")
		}
	case <-ctx.Done():
		t.Fatal("stream stayed open")
	}
}
