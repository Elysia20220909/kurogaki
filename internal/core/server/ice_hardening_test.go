package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/containment/runner"
	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
)

// TestICERunnerLockdownResyncAcrossRunnerRestart verifies that when the server
// is in LEVEL 5 ABSOLUTE ICE, its background resync loop automatically pushes
// runner lockdown again if the runner restarts independently.
func TestICERunnerLockdownResyncAcrossRunnerRestart(t *testing.T) {
	prevInterval := runnerLockdownSyncInterval
	runnerLockdownSyncInterval = 25 * time.Millisecond
	t.Cleanup(func() { runnerLockdownSyncInterval = prevInterval })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Minimal gob mock matching runner's control wire format (kKillAll = 9, kAck = 11).
	type wireMsg struct {
		Kind       byte
		Data       []byte
		Code       int
		Args       []string
		Dir        string
		Env        []string
		TTY        bool
		Rows, Cols uint16
	}
	var killAllHits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var req wireMsg
				if err := gob.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				if req.Kind == 9 { // kKillAll
					killAllHits.Add(1)
				}
				bw := bufio.NewWriter(conn)
				if err := gob.NewEncoder(bw).Encode(wireMsg{Kind: 11, Code: 0}); err == nil {
					_ = bw.Flush()
				}
			}(c)
		}
	}()

	t.Setenv(runner.AddrVar, ln.Addr().String())
	s, _, _ := newICEEvidenceTestServer(t)

	// Start locked down (simulating restart with persistent ice-lockdown.json).
	if err := s.ice.Lockdown("resync test", "admin"); err != nil {
		t.Fatalf("Lockdown: %v", err)
	}
	// Reset counter after initial Lockdown callback so we prove the background resync fires.
	killAllHits.Store(0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.startRunnerLockdownResync(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killAllHits.Load() >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := killAllHits.Load(); got < 2 {
		t.Fatalf("expected background resync to re-assert LockdownAll >= 2 times, got %d", got)
	}

	// Once recovered, background resync must stop sending LockdownAll.
	if err := s.ice.Recover("admin", "recovered"); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	afterRecover := killAllHits.Load()
	time.Sleep(80 * time.Millisecond)
	if killAllHits.Load() != afterRecover {
		t.Fatalf("resync kept firing after recovery: before=%d after=%d", afterRecover, killAllHits.Load())
	}
}

// TestICEEvidenceKeyDirAutoDiscoveryAndStrictPQFailClosed verifies:
//  1. <keyDir>/archive-pq.pub.pem is auto-discovered when LIMINWALL_ARCHIVE_PQ_PUBKEY is unset.
//  2. LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1 fails closed and refuses plaintext .json output
//     when no valid PQ public key is available.
func TestICEEvidenceKeyDirAutoDiscoveryAndStrictPQFailClosed(t *testing.T) {
	s, handler, keyDir := newICEEvidenceTestServer(t)
	t.Setenv(archivePQPubKeyVar, "")

	// Part 1: Strict PQ mode with NO key -> must refuse plaintext write.
	t.Setenv(iceRequirePQEvidenceVar, "1")
	rec, err := s.preserveICEEvidence(ice.LevelBlack, "BLACK_ICE", "task", "91", "strict pq check")
	if err == nil || rec != nil {
		t.Fatalf("expected strict PQ refusal without key, got rec=%+v err=%v", rec, err)
	}
	entries, _ := os.ReadDir(filepath.Join(keyDir, iceEvidenceDirName))
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".json") && ent.Name() != iceEvidenceIndexName {
			t.Fatalf("strict PQ mode leaked plaintext evidence file: %s", ent.Name())
		}
	}
	stRec := httptest.NewRecorder()
	handler.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	var st iceStatusResponse
	if err := json.Unmarshal(stRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.PQEvidenceRequired || st.PQEvidenceConfigured || st.PQEvidenceSource != "none" {
		t.Fatalf("unexpected strict status without key: required=%v configured=%v source=%q",
			st.PQEvidenceRequired, st.PQEvidenceConfigured, st.PQEvidenceSource)
	}

	// Part 2: Drop public key at <keyDir>/archive-pq.pub.pem -> auto-discovered & encrypted!
	pub, priv, err := pqarchive.GenerateKey(pqarchive.SuiteMLKEM1024P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubPEM, err := pqarchive.MarshalPublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("MarshalPublicKeyPEM: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, keyDirPQPubKeyFilename), pubPEM, 0o600); err != nil {
		t.Fatalf("write keydir pubkey: %v", err)
	}

	rec2, err := s.preserveICEEvidence(ice.LevelBlack, "BLACK_ICE", "task", "92", "keydir autodiscover")
	if err != nil || rec2 == nil || !rec2.Encrypted || !strings.HasSuffix(rec2.Filename, ".json.pq") {
		t.Fatalf("keyDir auto-discovery failed: rec=%+v err=%v", rec2, err)
	}
	encBytes, err := os.ReadFile(filepath.Join(keyDir, iceEvidenceDirName, rec2.Filename))
	if err != nil {
		t.Fatalf("read encrypted evidence: %v", err)
	}
	var plainBuf bytes.Buffer
	if err := pqarchive.DecryptStream(&plainBuf, bytes.NewReader(encBytes), priv); err != nil {
		t.Fatalf("DecryptStream: %v", err)
	}
	if !strings.Contains(plainBuf.String(), "keydir autodiscover") {
		t.Fatalf("decrypted evidence missing expected reason")
	}

	stRec2 := httptest.NewRecorder()
	handler.ServeHTTP(stRec2, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	var st2 iceStatusResponse
	if err := json.Unmarshal(stRec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode status 2: %v", err)
	}
	if !st2.PQEvidenceConfigured || st2.PQEvidenceSource != "keydir" || !st2.PQEvidenceRequired {
		t.Fatalf("expected keydir auto-discovered PQ status, got configured=%v source=%q required=%v",
			st2.PQEvidenceConfigured, st2.PQEvidenceSource, st2.PQEvidenceRequired)
	}
}

// TestICELiminalReverseProxyClientSeparationAndUntrustedHeaderWarning verifies:
//  1. When LIMINWALL_TRUSTED_PROXIES is unset and forwarding headers arrive, ICE
//     reports untrusted_proxy_headers_seen + untrusted_proxy_peer so operators
//     immediately notice misconfiguration.
//  2. When LIMINWALL_TRUSTED_PROXIES includes the proxy IP, decoy hits behind the
//     same proxy are cleanly attributed to distinct client IPs from X-Forwarded-For.
func TestICELiminalReverseProxyClientSeparationAndUntrustedHeaderWarning(t *testing.T) {
	prev := TrustedProxies
	t.Cleanup(func() { TrustedProxies = prev })

	// Scenario A: Proxy headers arrive while LIMINWALL_TRUSTED_PROXIES is empty.
	TrustedProxies = nil
	s1, baseHandler1, _ := newICEEvidenceTestServer(t)
	h1 := s1.iceLiminalGate(baseHandler1)

	reqA := httptest.NewRequest(http.MethodGet, "/.env", nil)
	reqA.RemoteAddr = "10.0.0.5:44321"
	reqA.Header.Set("X-Forwarded-For", "203.0.113.10")
	h1.ServeHTTP(httptest.NewRecorder(), reqA)

	stRec1 := httptest.NewRecorder()
	h1.ServeHTTP(stRec1, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	var st1 iceStatusResponse
	if err := json.Unmarshal(stRec1.Body.Bytes(), &st1); err != nil {
		t.Fatalf("decode st1: %v", err)
	}
	if st1.UntrustedProxyHeadersSeen != 1 || st1.UntrustedProxyPeer != "10.0.0.5" {
		t.Fatalf("expected untrusted proxy warning (count=1, peer=10.0.0.5), got count=%d peer=%q",
			st1.UntrustedProxyHeadersSeen, st1.UntrustedProxyPeer)
	}

	// Scenario B: LIMINWALL_TRUSTED_PROXIES configured with proxy IP 10.0.0.5/32.
	TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}
	s2, baseHandler2, _ := newICEEvidenceTestServer(t)
	h2 := s2.iceLiminalGate(baseHandler2)

	for _, clientIP := range []string{"203.0.113.10", "198.51.100.20"} {
		req := httptest.NewRequest(http.MethodGet, "/.env", nil)
		req.RemoteAddr = "10.0.0.5:55123"
		req.Header.Set("X-Forwarded-For", clientIP)
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("decoy /.env for %s returned %d", clientIP, rec.Code)
		}
	}

	stRec2 := httptest.NewRecorder()
	h2.ServeHTTP(stRec2, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	var st2 iceStatusResponse
	if err := json.Unmarshal(stRec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode st2: %v", err)
	}
	if st2.UntrustedProxyHeadersSeen != 0 || !st2.TrustedProxiesConfigured {
		t.Fatalf("expected 0 untrusted headers when proxy trusted, got count=%d configured=%v",
			st2.UntrustedProxyHeadersSeen, st2.TrustedProxiesConfigured)
	}
	seenTargets := map[string]bool{}
	for _, ev := range st2.RecentEvents {
		if ev.Action == "decoy_tripped" {
			seenTargets[ev.Target] = true
		}
	}
	if !seenTargets["203.0.113.10"] || !seenTargets["198.51.100.20"] {
		t.Fatalf("expected distinct client IPs in ICE ledger, got targets=%v", seenTargets)
	}
}

// TestValidateICEStartupConfigFailFast verifies that LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1
// refuses server startup immediately when no valid PQ public key is configured,
// and succeeds when either <keyDir>/archive-pq.pub.pem or LIMINWALL_ARCHIVE_PQ_PUBKEY is valid.
func TestValidateICEStartupConfigFailFast(t *testing.T) {
	keyDir := t.TempDir()
	t.Setenv(archivePQPubKeyVar, "")

	// Strict mode off -> startup allowed without PQ key.
	t.Setenv(iceRequirePQEvidenceVar, "")
	if err := ValidateICEStartupConfig(keyDir); err != nil {
		t.Fatalf("expected nil when strict mode disabled, got %v", err)
	}

	// Strict mode on without key -> fail fast!
	t.Setenv(iceRequirePQEvidenceVar, "1")
	if err := ValidateICEStartupConfig(keyDir); err == nil {
		t.Fatal("expected ValidateICEStartupConfig error when strict mode enabled without PQ key")
	}

	// Drop valid public key into keyDir -> startup succeeds!
	pub, _, err := pqarchive.GenerateKey(pqarchive.SuiteMLKEM1024P384)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubPEM, err := pqarchive.MarshalPublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("MarshalPublicKeyPEM: %v", err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, keyDirPQPubKeyFilename), pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	if err := ValidateICEStartupConfig(keyDir); err != nil {
		t.Fatalf("expected startup validation to pass with keyDir pubkey, got %v", err)
	}
}
