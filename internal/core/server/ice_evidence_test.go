package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/ice"
	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
)

func newICEEvidenceTestServer(t *testing.T) (*Server, http.Handler, string) {
	t.Helper()
	keyDir := t.TempDir()
	eng := ice.New(keyDir, nil)
	key := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	eng.SetLiminal(ice.NewLiminal(key))
	s := &Server{
		keyDir: keyDir,
		jwtKey: key,
		ice:    eng,
	}
	eng.SetOnLockdown(s.haltAllTasksForLockdown)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ice/status", s.iceStatus)
	mux.HandleFunc("GET /api/ice/decoys", s.iceDecoys)
	mux.HandleFunc("GET /api/ice/evidence", s.iceEvidence)
	mux.HandleFunc("POST /api/ice/lockdown", s.iceLockdown)
	mux.HandleFunc("POST /api/ice/recover", s.iceRecover)
	return s, s.iceGate(mux), keyDir
}

func TestICEEvidencePreservationPlaintextAndPQ(t *testing.T) {
	s, handler, keyDir := newICEEvidenceTestServer(t)

	// 1. Plaintext preservation when LIMINWALL_ARCHIVE_PQ_PUBKEY is unset.
	t.Setenv(archivePQPubKeyVar, "")
	rec, err := s.preserveICEEvidence(ice.LevelBlack, "BLACK_ICE", "task", "77", "forbidden command")
	if err != nil {
		t.Fatalf("preserveICEEvidence plaintext: %v", err)
	}
	if rec == nil || rec.Encrypted || !strings.HasSuffix(rec.Filename, ".json") {
		t.Fatalf("unexpected plaintext record: %+v", rec)
	}
	rawPath := filepath.Join(keyDir, iceEvidenceDirName, rec.Filename)
	rawBytes, err := os.ReadFile(rawPath)
	if err != nil {
		t.Fatalf("read plaintext evidence: %v", err)
	}
	sum := sha256.Sum256(rawBytes)
	if got := hex.EncodeToString(sum[:]); got != rec.SHA256 {
		t.Fatalf("sha256 mismatch: got %s, record has %s", got, rec.SHA256)
	}
	var bundle iceEvidenceBundle
	if err := json.Unmarshal(rawBytes, &bundle); err != nil {
		t.Fatalf("unmarshal plaintext bundle: %v", err)
	}
	if bundle.Trigger != "BLACK_ICE" || bundle.Target != "77" || !bundle.Snapshot.ChainValid {
		t.Fatalf("unexpected bundle contents: %+v", bundle)
	}
	if snap := s.ice.Snapshot(); snap.Level != ice.LevelBlack || !snap.ChainValid {
		t.Fatalf("expected ICE posture to stay BLACK_ICE with valid chain, got level=%s valid=%v", snap.LevelTag, snap.ChainValid)
	}

	// 2. Post-quantum HPKE encrypted preservation on ABSOLUTE ICE lockdown.
	pub, priv, err := pqarchive.GenerateKey(pqarchive.SuiteMLKEM1024P384)
	if err != nil {
		t.Fatalf("pqarchive.GenerateKey: %v", err)
	}
	pubPEM, err := pqarchive.MarshalPublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("MarshalPublicKeyPEM: %v", err)
	}
	pubPath := filepath.Join(t.TempDir(), "archive-pq.pub.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pubkey: %v", err)
	}
	t.Setenv(archivePQPubKeyVar, pubPath)

	lockRec := httptest.NewRecorder()
	lockReq := httptest.NewRequest(http.MethodPost, "/api/ice/lockdown", strings.NewReader(`{"confirm":"LOCKDOWN","reason":"pq evidence drill"}`))
	handler.ServeHTTP(lockRec, lockReq)
	if lockRec.Code != http.StatusOK {
		t.Fatalf("lockdown status=%d body=%s", lockRec.Code, lockRec.Body.String())
	}

	// GET /api/ice/evidence and /api/ice/decoys must remain readable during ABSOLUTE ICE lockdown.
	evRec := httptest.NewRecorder()
	handler.ServeHTTP(evRec, httptest.NewRequest(http.MethodGet, "/api/ice/evidence", nil))
	if evRec.Code != http.StatusOK {
		t.Fatalf("GET /api/ice/evidence during lockdown = %d, want 200", evRec.Code)
	}
	decoyRec := httptest.NewRecorder()
	handler.ServeHTTP(decoyRec, httptest.NewRequest(http.MethodGet, "/api/ice/decoys", nil))
	if decoyRec.Code != http.StatusOK {
		t.Fatalf("GET /api/ice/decoys during lockdown = %d, want 200", decoyRec.Code)
	}

	var evResp struct {
		PQPubKeyConfigured bool                `json:"pq_pubkey_configured"`
		PQSuite            string              `json:"pq_suite"`
		Count              int                 `json:"count"`
		Records            []ICEEvidenceRecord `json:"records"`
	}
	if err := json.Unmarshal(evRec.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode /api/ice/evidence: %v", err)
	}
	if !evResp.PQPubKeyConfigured || evResp.PQSuite == "" || evResp.Count != 2 || len(evResp.Records) != 2 {
		t.Fatalf("unexpected evidence response: %+v", evResp)
	}
	pqItem := evResp.Records[0] // newest first
	if !pqItem.Encrypted || pqItem.Trigger != "ABSOLUTE_ICE" || !strings.HasSuffix(pqItem.Filename, ".json.pq") {
		t.Fatalf("expected newest evidence to be PQ-encrypted ABSOLUTE_ICE, got %+v", pqItem)
	}
	encBytes, err := os.ReadFile(filepath.Join(keyDir, iceEvidenceDirName, pqItem.Filename))
	if err != nil {
		t.Fatalf("read PQ evidence file: %v", err)
	}
	encSum := sha256.Sum256(encBytes)
	if hex.EncodeToString(encSum[:]) != pqItem.SHA256 {
		t.Fatalf("PQ evidence sha256 mismatch")
	}
	if bytes.Contains(encBytes, []byte("pq evidence drill")) {
		t.Fatal("PQ evidence file leaked plaintext reason")
	}

	var plainBuf bytes.Buffer
	if err := pqarchive.DecryptStream(&plainBuf, bytes.NewReader(encBytes), priv); err != nil {
		t.Fatalf("pqarchive.DecryptStream: %v", err)
	}
	var decBundle iceEvidenceBundle
	if err := json.Unmarshal(plainBuf.Bytes(), &decBundle); err != nil {
		t.Fatalf("unmarshal decrypted PQ bundle: %v", err)
	}
	if decBundle.Trigger != "ABSOLUTE_ICE" || decBundle.Reason != "pq evidence drill" || !decBundle.Snapshot.Lockdown.Active {
		t.Fatalf("unexpected decrypted PQ bundle: %+v", decBundle)
	}
}

func TestICEStatusReportsTrustedProxiesVisibility(t *testing.T) {
	_, handler, _ := newICEEvidenceTestServer(t)

	prev := TrustedProxies
	t.Cleanup(func() { TrustedProxies = prev })

	TrustedProxies = nil
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("status=%d", rec1.Code)
	}
	var resp1 iceStatusResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp1.TrustedProxiesConfigured || resp1.TrustedProxyCount != 0 {
		t.Fatalf("expected trusted proxies unconfigured, got configured=%v count=%d", resp1.TrustedProxiesConfigured, resp1.TrustedProxyCount)
	}

	TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("172.16.0.0/12")}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/ice/status", nil))
	var resp2 iceStatusResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp2.TrustedProxiesConfigured || resp2.TrustedProxyCount != 2 {
		t.Fatalf("expected 2 trusted proxies configured, got configured=%v count=%d", resp2.TrustedProxiesConfigured, resp2.TrustedProxyCount)
	}
}
