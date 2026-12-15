package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, third stage (item 4): custom HTTP tool exec.headers and exec.proxy
// sealed inside tools.exec JSONB, bound to tools.exec/<key>.

func toolSecretDB(t *testing.T, first byte) *DB {
	t.Helper()
	d := &DB{}
	d.SetToolSecretBox(fixtureBoxFor(t, first, CustomToolSecretPurpose))
	return d
}

func fixtureHTTPToolExec(tag string) (raw json.RawMessage, hdrName, hdrVal, proxyURL string) {
	hdrName = "X-Api-" + strings.ToUpper(tag)
	hdrVal = "fake-secret-" + tag + "-token"
	proxyURL = "http://user-" + tag + ":fake-pw-" + tag + "@proxy.example.com:3128"
	raw, _ = json.Marshal(map[string]any{
		"method":              "POST",
		"url":                 "https://api.example.com/v1/query",
		"headers":             map[string]string{hdrName: hdrVal},
		"body":                `{"q":"{query}"}`,
		"timeout_ms":          15000,
		"proxy":               proxyURL,
		"use_recording_proxy": false,
	})
	return raw, hdrName, hdrVal, proxyURL
}

func TestToolExecSecretsSealedAndReadBack(t *testing.T) {
	d := toolSecretDB(t, 0)
	raw, hdrName, hdrVal, proxyURL := fixtureHTTPToolExec("round")
	stored, err := d.sealToolExec("my_http_tool", "http", raw)
	if err != nil {
		t.Fatalf("sealToolExec: %v", err)
	}
	text := string(stored)
	if strings.Contains(text, hdrVal) || strings.Contains(text, hdrName) {
		t.Fatal("stored exec leaks plaintext header name or value")
	}
	if strings.Contains(text, proxyURL) || strings.Contains(text, "fake-pw-round") {
		t.Fatal("stored exec leaks plaintext proxy credentials")
	}
	// Non-secret fields remain readable JSON so editors and inspection stay simple.
	var storedObj map[string]any
	if err := json.Unmarshal(stored, &storedObj); err != nil {
		t.Fatalf("stored exec is not valid JSON: %v", err)
	}
	if storedObj["url"] != "https://api.example.com/v1/query" || storedObj["method"] != "POST" {
		t.Fatalf("non-secret fields altered: url=%v method=%v", storedObj["url"], storedObj["method"])
	}
	if s, ok := storedObj[sealedToolHeadersKey].(string); !ok || !secretbox.IsSealed(s) {
		t.Fatalf("missing sealed headers envelope: %v", storedObj[sealedToolHeadersKey])
	}
	if s, ok := storedObj[sealedToolProxyKey].(string); !ok || !secretbox.IsSealed(s) {
		t.Fatalf("missing sealed proxy envelope: %v", storedObj[sealedToolProxyKey])
	}
	if _, has := storedObj["headers"]; has {
		t.Fatal("plaintext headers key remained alongside sealed envelope")
	}
	if _, has := storedObj["proxy"]; has {
		t.Fatal("plaintext proxy key remained alongside sealed envelope")
	}

	tool := &Tool{Key: "my_http_tool", Kind: "http", Exec: stored}
	d.openToolExec(tool)
	if tool.HeadersUnreadable || tool.ProxyUnreadable {
		t.Fatalf("unexpected unreadable flags: headers=%v proxy=%v", tool.HeadersUnreadable, tool.ProxyUnreadable)
	}
	var opened struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
		Proxy   string            `json:"proxy"`
	}
	if err := json.Unmarshal(tool.Exec, &opened); err != nil {
		t.Fatalf("unmarshal opened exec: %v", err)
	}
	if opened.Headers[hdrName] != hdrVal || opened.Proxy != proxyURL {
		t.Fatalf("round-trip mismatch: headers=%v proxy=%q", opened.Headers, opened.Proxy)
	}
}

func TestToolExecSecretsBoundToToolKey(t *testing.T) {
	d := toolSecretDB(t, 0)
	raw, _, _, _ := fixtureHTTPToolExec("row")
	stored, err := d.sealToolExec("tool_a", "http", raw)
	if err != nil {
		t.Fatal(err)
	}
	other := &Tool{Key: "tool_b", Kind: "http", Exec: stored}
	d.openToolExec(other)
	if !other.HeadersUnreadable || !other.ProxyUnreadable {
		t.Fatalf("secrets sealed for tool_a opened in tool_b: headersUnreadable=%v proxyUnreadable=%v", other.HeadersUnreadable, other.ProxyUnreadable)
	}
	if strings.Contains(string(other.Exec), sealedToolHeadersKey) || strings.Contains(string(other.Exec), sealedToolProxyKey) {
		t.Fatal("unreadable envelopes were not stripped from opened Tool.Exec")
	}
}

func TestToolExecSecretsDoNotOpenUnderWrongPurposeOrKey(t *testing.T) {
	writer := toolSecretDB(t, 0)
	raw, _, _, _ := fixtureHTTPToolExec("lost")
	stored, err := writer.sealToolExec("tool_x", "http", raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, reader := range map[string]*DB{
		"other master key": toolSecretDB(t, 1),
		"no box":           {},
		"mcp purpose box": func() *DB {
			d := &DB{}
			d.SetToolSecretBox(fixtureBoxFor(t, 0, MCPEnvPurpose))
			return d
		}(),
	} {
		tool := &Tool{Key: "tool_x", Kind: "http", Exec: stored}
		reader.openToolExec(tool)
		if !tool.HeadersUnreadable || !tool.ProxyUnreadable {
			t.Fatalf("%s: expected both unreadable, got headers=%v proxy=%v", name, tool.HeadersUnreadable, tool.ProxyUnreadable)
		}
		if strings.Contains(string(tool.Exec), "enc:v") {
			t.Fatalf("%s: sealed ciphertext leaked into opened exec", name)
		}
	}
}

func TestToolExecRejectsReservedSealedKeys(t *testing.T) {
	for _, raw := range []string{
		`{"url":"https://example.com","_sealed_headers":"enc:v2:abc"}`,
		`{"url":"https://example.com","_sealed_proxy":"enc:v2:abc"}`,
	} {
		err := checkToolExec("http", json.RawMessage(raw))
		if !errors.Is(err, ErrToolExecSealed) {
			t.Fatalf("checkToolExec(%s) = %v, want ErrToolExecSealed", raw, err)
		}
	}
}

func TestToolExecLegacyPlaintextReadsThrough(t *testing.T) {
	d := toolSecretDB(t, 0)
	raw, hdrName, hdrVal, proxyURL := fixtureHTTPToolExec("legacy")
	tool := &Tool{Key: "legacy_http", Kind: "http", Exec: raw}
	d.openToolExec(tool)
	if tool.HeadersUnreadable || tool.ProxyUnreadable {
		t.Fatalf("legacy plaintext marked unreadable: headers=%v proxy=%v", tool.HeadersUnreadable, tool.ProxyUnreadable)
	}
	var opened struct {
		Headers map[string]string `json:"headers"`
		Proxy   string            `json:"proxy"`
	}
	_ = json.Unmarshal(tool.Exec, &opened)
	if opened.Headers[hdrName] != hdrVal || opened.Proxy != proxyURL {
		t.Fatalf("legacy plaintext altered: headers=%v proxy=%q", opened.Headers, opened.Proxy)
	}
}

func TestProfileProxySealedRowBoundAndFailClosed(t *testing.T) {
	writer := &DB{}
	writer.SetProfileProxyBox(fixtureBoxFor(t, 0, ProfileProxyPurpose))
	proxyURL := "http://alice:fake-proxy-secret@proxy.example.com:8080"

	stored, err := writer.sealProfileProxy(7, proxyURL)
	if err != nil {
		t.Fatalf("sealProfileProxy: %v", err)
	}
	if !secretbox.IsSealed(stored) || strings.Contains(stored, "fake-proxy-secret") {
		t.Fatalf("profile proxy not properly sealed: %q", stored)
	}

	// Same row, same key -> round-trip ok.
	okProf := LLMProfile{ID: 7, Proxy: stored}
	writer.openProfileProxy(&okProf)
	if okProf.Proxy != proxyURL || okProf.ProxyUnreadable {
		t.Fatalf("round-trip failed: proxy=%q unreadable=%v", okProf.Proxy, okProf.ProxyUnreadable)
	}

	// Different row -> fail closed.
	otherRow := LLMProfile{ID: 8, Proxy: stored}
	writer.openProfileProxy(&otherRow)
	if otherRow.Proxy != "" || !otherRow.ProxyUnreadable {
		t.Fatalf("cross-row proxy opened: proxy=%q unreadable=%v", otherRow.Proxy, otherRow.ProxyUnreadable)
	}

	// Wrong key / wrong purpose / no box -> fail closed.
	wrongKey := &DB{}
	wrongKey.SetProfileProxyBox(fixtureBoxFor(t, 1, ProfileProxyPurpose))
	wrongPurpose := &DB{}
	wrongPurpose.SetProfileProxyBox(fixtureBoxFor(t, 0, ProfileKeyPurpose))
	for name, reader := range map[string]*DB{"wrong key": wrongKey, "wrong purpose": wrongPurpose, "no box": {}} {
		p := LLMProfile{ID: 7, Proxy: stored}
		reader.openProfileProxy(&p)
		if p.Proxy != "" || !p.ProxyUnreadable {
			t.Fatalf("%s: expected empty + unreadable, got proxy=%q unreadable=%v", name, p.Proxy, p.ProxyUnreadable)
		}
	}
}

func TestPGProfileProxyToolSecretsAndRotateMasterKey(t *testing.T) {
	d := openProfileSecretsDB(t)
	oldMaster := make([]byte, secretbox.MinMasterLen)
	newMaster := make([]byte, secretbox.MinMasterLen)
	for i := range oldMaster {
		oldMaster[i] = byte('a' + i%26)
		newMaster[i] = byte('A' + i%26)
	}
	wireMaster := func(m []byte) {
		b1, _ := secretbox.New(m, ProfileKeyPurpose)
		b2, _ := secretbox.New(m, ProfileProxyPurpose)
		b3, _ := secretbox.New(m, SettingSecretPurpose)
		b4, _ := secretbox.New(m, ChannelConfigPurpose)
		b5, _ := secretbox.New(m, MCPEnvPurpose)
		b6, _ := secretbox.New(m, CustomToolSecretPurpose)
		d.SetProfileKeyBox(b1)
		d.SetProfileProxyBox(b2)
		d.SetSettingSecretBox(b3)
		d.SetChannelConfigBox(b4)
		d.SetMCPEnvBox(b5)
		d.SetToolSecretBox(b6)
	}
	wireMaster(oldMaster)

	ctx := context.Background()
	proxyURL := "http://rot-user:rot-secret@proxy.example.com:3128"
	profID, err := d.SaveProfile(&LLMProfile{
		Name:   "t-rotate-prof",
		Format: "openai",
		Model:  "gpt-test",
		APIKey: fixtureProfileKey("rotate"),
		Proxy:  proxyURL,
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, profID) })

	// Verify DB column holds sealed proxy ciphertext, not plaintext.
	var rawProxy string
	if err := d.QueryRow(`SELECT proxy FROM llm_profiles WHERE id=$1`, profID).Scan(&rawProxy); err != nil {
		t.Fatal(err)
	}
	if !secretbox.IsSealed(rawProxy) || strings.Contains(rawProxy, "rot-secret") {
		t.Fatalf("llm_profiles.proxy not sealed in DB: %q", rawProxy)
	}

	toolExec, hdrName, hdrVal, toolProxy := fixtureHTTPToolExec("rot")
	toolKey := "t_rotate_http_tool"
	if err := d.CreateCustomTool(&Tool{
		Key: toolKey, Description: "test", Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		Agents: []string{"worker"}, Enabled: true, Kind: "http", Exec: toolExec,
	}); err != nil {
		t.Fatalf("CreateCustomTool: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteCustomTool(toolKey) })

	// Rotate master key from oldMaster -> newMaster.
	rot, err := d.RotateMasterKey(ctx, oldMaster, newMaster)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if rot.ProfileKeys < 1 || rot.ProfileProxies < 1 || rot.CustomTools < 1 {
		t.Fatalf("unexpected rotation counts: %+v", rot)
	}

	// Old key can no longer open rotated rows.
	pOld, err := d.ProfileByID(profID)
	if err != nil || pOld == nil || !pOld.APIKeyUnreadable || !pOld.ProxyUnreadable {
		t.Fatalf("old master unexpectedly opened rotated profile: %+v err=%v", pOld, err)
	}
	tOld, err := d.GetTool(toolKey)
	if err != nil || tOld == nil || !tOld.HeadersUnreadable || !tOld.ProxyUnreadable {
		t.Fatalf("old master unexpectedly opened rotated tool: %+v err=%v", tOld, err)
	}

	// New key opens every rotated secret cleanly.
	wireMaster(newMaster)
	pNew, err := d.ProfileByID(profID)
	if err != nil || pNew == nil || pNew.APIKeyUnreadable || pNew.ProxyUnreadable || pNew.Proxy != proxyURL {
		t.Fatalf("new master failed to open rotated profile: %+v err=%v", pNew, err)
	}
	tNew, err := d.GetTool(toolKey)
	if err != nil || tNew == nil || tNew.HeadersUnreadable || tNew.ProxyUnreadable {
		t.Fatalf("new master failed to open rotated tool: %+v err=%v", tNew, err)
	}
	var opened struct {
		Headers map[string]string `json:"headers"`
		Proxy   string            `json:"proxy"`
	}
	_ = json.Unmarshal(tNew.Exec, &opened)
	if opened.Headers[hdrName] != hdrVal || opened.Proxy != toolProxy {
		t.Fatalf("rotated tool secrets mismatch: headers=%v proxy=%q", opened.Headers, opened.Proxy)
	}
}
