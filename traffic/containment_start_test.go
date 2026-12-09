package traffic

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestCoolingInterruptsLateUpstream(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	upstream, origin := net.Pipe()
	defer upstream.Close()
	defer origin.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &httpStream{client: client, ctx: ctx, cancel: cancel}
	p := oneDenialPolicy()
	if err := p.Admit(7, stream); err != nil {
		t.Fatal(err)
	}
	p.Deny(7)
	stream.attach(upstream)
	done := make(chan error, 1)
	go func() { _, err := upstream.Write([]byte("test")); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("late upstream accepted data")
		}
	case <-time.After(time.Second):
		t.Fatal("late upstream remained writable")
	}
	if ctx.Err() == nil {
		t.Fatal("request was not canceled")
	}
}
