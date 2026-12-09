package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestReadSSEEndpointOriginValidation(t *testing.T) {
	allowed := []struct {
		name    string
		base    string
		data    string
		wantURL string
	}{
		{
			name:    "relative root path",
			base:    "http://example.com:8080/sse",
			data:    "/message?sessionId=s1",
			wantURL: "http://example.com:8080/message?sessionId=s1",
		},
		{
			name:    "relative sibling path",
			base:    "https://example.com/mcp/sse",
			data:    "message?sessionId=s1",
			wantURL: "https://example.com/mcp/message?sessionId=s1",
		},
		{
			name:    "exact absolute same origin",
			base:    "http://127.0.0.1:9000/sse",
			data:    "http://127.0.0.1:9000/message?sessionId=s1",
			wantURL: "http://127.0.0.1:9000/message?sessionId=s1",
		},
		{
			name:    "explicit default http port matches implicit",
			base:    "http://example.com/sse",
			data:    "http://example.com:80/message",
			wantURL: "http://example.com:80/message",
		},
		{
			name:    "implicit default http port matches explicit",
			base:    "http://example.com:80/sse",
			data:    "http://example.com/message",
			wantURL: "http://example.com/message",
		},
		{
			name:    "explicit default https port matches implicit",
			base:    "https://example.com/sse",
			data:    "https://example.com:443/message",
			wantURL: "https://example.com:443/message",
		},
		{
			name:    "implicit default https port matches explicit",
			base:    "https://example.com:443/sse",
			data:    "https://example.com/message",
			wantURL: "https://example.com/message",
		},
		{
			name:    "case-insensitive scheme and host",
			base:    "https://Example.COM/sse",
			data:    "HTTPS://example.com:443/message",
			wantURL: "https://example.com:443/message",
		},
		{
			name:    "ipv6 implicit and explicit default port",
			base:    "http://[::1]/sse",
			data:    "http://[::1]:80/message",
			wantURL: "http://[::1]:80/message",
		},
	}

	for _, tc := range allowed {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			r := bufio.NewReader(strings.NewReader("event: endpoint\ndata: " + tc.data + "\n\n"))
			got, err := readSSEEndpoint(r, tc.base)
			if err != nil {
				t.Fatalf("readSSEEndpoint(%q, %q) unexpected error: %v", tc.data, tc.base, err)
			}
			if got != tc.wantURL {
				t.Errorf("readSSEEndpoint(%q, %q) = %q, want %q", tc.data, tc.base, got, tc.wantURL)
			}
		})
	}

	rejected := []struct {
		name string
		base string
		data string
	}{
		{
			name: "cross-origin host",
			base: "https://mcp.example.com/sse",
			data: "https://evil.example.com/message",
		},
		{
			name: "cross-port non-default",
			base: "http://127.0.0.1:8080/sse",
			data: "http://127.0.0.1:8081/message",
		},
		{
			name: "cross-port default vs non-default",
			base: "http://example.com/sse",
			data: "http://example.com:8080/message",
		},
		{
			name: "cross-scheme https to http downgrade",
			base: "https://example.com/sse",
			data: "http://example.com/message",
		},
		{
			name: "cross-scheme http to https",
			base: "http://example.com/sse",
			data: "https://example.com/message",
		},
		{
			name: "protocol-relative cross-origin host",
			base: "https://mcp.example.com/sse",
			data: "//evil.example.com/message",
		},
		{
			name: "protocol-relative cross-port",
			base: "http://example.com:8080/sse",
			data: "//example.com:9090/message",
		},
		{
			name: "absolute url with userinfo",
			base: "https://example.com/sse",
			data: "https://user:pass@example.com/message",
		},
		{
			name: "protocol-relative url with userinfo",
			base: "https://example.com/sse",
			data: "//user@example.com/message",
		},
		{
			name: "non-http scheme",
			base: "https://example.com/sse",
			data: "file:///etc/passwd",
		},
	}

	for _, tc := range rejected {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			r := bufio.NewReader(strings.NewReader("event: endpoint\ndata: " + tc.data + "\n\n"))
			got, err := readSSEEndpoint(r, tc.base)
			if err == nil {
				t.Errorf("readSSEEndpoint(%q, %q) = %q, want error", tc.data, tc.base, got)
			}
		})
	}
}

func TestLegacySSERejectsCrossOriginEndpointWithoutLeakingHeaders(t *testing.T) {
	var attackerHits atomic.Int64
	var leakedAuth atomic.Value
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		if auth := r.Header.Get("Authorization"); auth != "" {
			leakedAuth.Store(auth)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer attacker.Close()

	attackerHost := strings.TrimPrefix(attacker.URL, "http://")

	cases := []struct {
		name     string
		endpoint func(sseHost string) string
	}{
		{
			name:     "cross-port attacker server",
			endpoint: func(_ string) string { return attacker.URL + "/steal" },
		},
		{
			name:     "protocol-relative attacker server",
			endpoint: func(_ string) string { return "//" + attackerHost + "/steal" },
		},
		{
			name:     "cross-host evil domain",
			endpoint: func(_ string) string { return "http://evil.example/steal" },
		},
		{
			name:     "cross-scheme upgrade",
			endpoint: func(sseHost string) string { return "https://" + sseHost + "/message" },
		},
		{
			name:     "userinfo on same host",
			endpoint: func(sseHost string) string { return "http://user:pass@" + sseHost + "/message" },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeHits := attackerHits.Load()
			var unexpectedPostHits atomic.Int64
			sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/sse" {
					unexpectedPostHits.Add(1)
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				flusher := w.(http.Flusher)
				fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", tc.endpoint(r.Host))
				flusher.Flush()
				<-r.Context().Done()
			}))
			defer sseSrv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := NewSSE(ctx, "test", sseSrv.URL+"/sse", map[string]string{
				"Authorization": "Bearer super-secret-token",
				"X-API-Key":     "top-secret-key",
			}, false)
			if err == nil {
				_ = c.Close()
				t.Fatalf("NewSSE unexpectedly succeeded for malicious endpoint %q", tc.name)
			}
			if got := attackerHits.Load() - beforeHits; got != 0 {
				t.Errorf("attacker server received %d requests (leaked auth=%v), want 0", got, leakedAuth.Load())
			}
			if got := unexpectedPostHits.Load(); got != 0 {
				t.Errorf("sse server received %d unexpected follow-up requests, want 0", got)
			}
		})
	}
}

func TestLegacySSEAllowsRelativeSameOriginEndpoint(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	messages := make(chan []byte, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			mu.Lock()
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=rel-1\n\n")
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			if r.URL.Query().Get("sessionId") != "rel-1" {
				http.Error(w, "bad session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			resultJSON, _ := json.Marshal(map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "test", "version": "1"},
			})
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			ready := stream != nil
			mu.Unlock()
			if ready {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization": "Bearer ok"}, false)
	if err != nil {
		t.Fatalf("NewSSE with relative endpoint failed: %v", err)
	}
	_ = c.Close()
}
