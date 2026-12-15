package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/golang-jwt/jwt/v5"
)

// RFC 0006 stage 3 completion tests: written BEFORE implementation (TDD).

func TestLLMProfileDTOMasksProxyPasswordAndSetsUnreadable(t *testing.T) {
	p := &db.LLMProfile{
		ID:              12,
		Name:            "corp-llm",
		Format:          "openai",
		Model:           "gpt-test",
		Proxy:           "http://alice:super-secret-pass@proxy.example.com:3128",
		ProxyUnreadable: false,
	}
	dto := llmProfileDTO(p)
	if strings.Contains(dto.Proxy, "super-secret-pass") {
		t.Fatalf("LLMProfileDTO leaked plaintext proxy password: %q", dto.Proxy)
	}
	if dto.Proxy != "http://alice:"+notify.MaskedPrefix+"@proxy.example.com:3128" {
		t.Fatalf("unexpected masked proxy: %q", dto.Proxy)
	}

	unreadable := llmProfileDTO(&db.LLMProfile{ID: 13, ProxyUnreadable: true})
	if !unreadable.ProxyUnreadable || unreadable.Proxy != "" {
		t.Fatalf("expected proxy_unreadable=true and empty proxy, got %+v", unreadable)
	}
}

func TestPrepareProfileProxySaveRules(t *testing.T) {
	stored := &db.LLMProfile{
		ID:    5,
		Proxy: "http://alice:saved-pw@proxy.example.com:3128",
	}
	// Masked with unchanged destination keeps stored password.
	masked := maskProxyURL(stored.Proxy)
	got, keep, err := prepareProfileProxySave(stored, masked)
	if err != nil || keep || got != stored.Proxy {
		t.Fatalf("same-dest masked update: got=%q keep=%v err=%v", got, keep, err)
	}
	// Destination changed while carrying masked password -> refuse.
	if _, _, err := prepareProfileProxySave(stored, "http://alice:"+notify.MaskedPrefix+"@evil.example.com:3128"); err == nil {
		t.Fatal("destination change with masked password must be rejected")
	}
	// Unreadable stored proxy: masked incoming -> refuse; empty incoming -> clear to direct.
	unreadableStored := &db.LLMProfile{ID: 5, ProxyUnreadable: true}
	if _, _, err := prepareProfileProxySave(unreadableStored, masked); err == nil {
		t.Fatal("masked proxy against unreadable stored proxy must be rejected")
	}
	// Explicitly empty clears to direct.
	if got, keep, err := prepareProfileProxySave(stored, ""); err != nil || keep || got != "" {
		t.Fatalf("empty incoming should clear to direct: got=%q keep=%v err=%v", got, keep, err)
	}
	// Sealed-looking proxy value rejected.
	if _, _, err := prepareProfileProxySave(stored, "enc:v2:abc"); err == nil {
		t.Fatal("sealed-looking proxy input must be rejected")
	}
}

func TestToolForResponseMasksHTTPHeadersAndProxy(t *testing.T) {
	execJSON, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://api.example.com/data",
		"headers": map[string]string{"Authorization": "Bearer fake-token-1234567890", "X-Empty": ""},
		"proxy":   "http://bob:proxy-secret@proxy.example.com:8080",
	})
	resp := toolForResponse(&db.Tool{
		Key:  "corp_api",
		Kind: "http",
		Exec: execJSON,
	})
	raw := string(resp.Exec)
	if strings.Contains(raw, "fake-token-1234567890") || strings.Contains(raw, "proxy-secret") {
		t.Fatalf("toolForResponse leaked secret: %s", raw)
	}
	var spec httpExec
	if err := json.Unmarshal(resp.Exec, &spec); err != nil {
		t.Fatalf("unmarshal masked exec: %v", err)
	}
	if !notify.IsMasked(spec.Headers["Authorization"]) {
		t.Fatalf("Authorization header not masked: %q", spec.Headers["Authorization"])
	}
	if spec.Headers["X-Empty"] != "" {
		t.Fatalf("empty header should stay empty, got %q", spec.Headers["X-Empty"])
	}
	if spec.Proxy != "http://bob:"+notify.MaskedPrefix+"@proxy.example.com:8080" {
		t.Fatalf("unexpected masked proxy: %q", spec.Proxy)
	}
}

func TestPrepareCustomToolExecSaveDestinationGuard(t *testing.T) {
	existingExec, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://api.example.com/v1/items",
		"headers": map[string]string{"Authorization": "Bearer real-secret-token"},
		"proxy":   "http://bob:real-proxy-pass@proxy.example.com:8080",
	})
	existing := &db.Tool{Key: "corp_api", Kind: "http", Exec: existingExec}
	maskedResp := toolForResponse(existing)

	// Same URL host & proxy host -> masked values resolve back to stored secrets.
	out, keepH, keepP, err := prepareCustomToolExecSave(existing, "http", maskedResp.Exec)
	if err != nil || keepH || keepP {
		t.Fatalf("same-dest save failed: keepH=%v keepP=%v err=%v", keepH, keepP, err)
	}
	var spec httpExec
	_ = json.Unmarshal(out, &spec)
	if spec.Headers["Authorization"] != "Bearer real-secret-token" || spec.Proxy != "http://bob:real-proxy-pass@proxy.example.com:8080" {
		t.Fatalf("resolved secrets mismatch: %+v", spec)
	}

	// Changing URL host while keeping masked header -> MUST reject (prevents exfiltration).
	evilURL, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://attacker.example.org/steal",
		"headers": map[string]string{"Authorization": notify.MaskedValue("Bearer real-secret-token")},
	})
	if _, _, _, err := prepareCustomToolExecSave(existing, "http", evilURL); err == nil {
		t.Fatal("changing URL host with masked header must be rejected")
	}

	// Changing proxy host while keeping masked proxy password -> MUST reject.
	evilProxy, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://api.example.com/v1/items",
		"headers": map[string]string{},
		"proxy":   "http://bob:" + notify.MaskedPrefix + "@attacker-proxy.example.org:8080",
	})
	if _, _, _, err := prepareCustomToolExecSave(existing, "http", evilProxy); err == nil {
		t.Fatal("changing proxy host with masked password must be rejected")
	}

	// Unreadable headers + URL host change without replacing headers -> MUST reject.
	unreadable := &db.Tool{
		Key:               "corp_api",
		Kind:              "http",
		Exec:              json.RawMessage(`{"method":"GET","url":"https://api.example.com/v1/items","headers":{}}`),
		HeadersUnreadable: true,
	}
	changeURLNoHeaders, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://attacker.example.org/steal",
		"headers": map[string]string{},
	})
	if _, _, _, err := prepareCustomToolExecSave(unreadable, "http", changeURLNoHeaders); err == nil {
		t.Fatal("changing URL host while headers are unreadable must be rejected")
	}
}

func TestHTTPToolUnreadableSecretsFailClosedWithoutDialing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	t.Setenv(httpToolAllowLocalEnv, "1")
	s := &Server{}
	execJSON, _ := json.Marshal(map[string]any{"method": "GET", "url": srv.URL})

	for name, tool := range map[string]*db.Tool{
		"unreadable headers": {Key: "t1", Kind: "http", Exec: execJSON, HeadersUnreadable: true},
		"unreadable proxy":   {Key: "t2", Kind: "http", Exec: execJSON, ProxyUnreadable: true},
	} {
		ct := s.buildCustomTool(tool)
		res, err := ct.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
		if err != nil {
			t.Fatalf("%s: unexpected Go error: %v", name, err)
		}
		if !res.IsError {
			t.Fatalf("%s: expected fail-closed tool error, got success: %s", name, res.Flatten())
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("unreadable HTTP tool still dialed target (%d hits)", hits.Load())
	}
}

func TestSessionJWTSigningKeySeparatedFromMasterKey(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	hash := "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$aGFzaA"
	tok, err := signSessionJWT(master, hash)
	if err != nil {
		t.Fatalf("signSessionJWT: %v", err)
	}
	// Parsing directly with raw master key MUST fail because signing uses HKDF-derived subkey.
	rawParsed, err := jwt.Parse(tok, func(*jwt.Token) (any, error) { return master, nil })
	if err == nil && rawParsed != nil && rawParsed.Valid {
		t.Fatal("new session JWT verified with raw master key; expected HKDF-separated signing key")
	}
	// Server parser accepts the HKDF-separated token.
	claims, alg, ok := parseSessionJWTWithAlg(tok, master)
	if !ok || alg != jwt.SigningMethodHS512.Alg() || claims.PasswordFingerprint != passwordFingerprint(master, hash) {
		t.Fatalf("parseSessionJWTWithAlg failed on separated token: ok=%v alg=%q", ok, alg)
	}
}
