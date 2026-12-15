package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/containment/traffic"
	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// RFC 0006, third stage, item 5: the password in the egress proxy URLs kept in
// settings (web_search_proxy, global_proxy). The fixtures are built at run time
// and are not credentials.

func fixtureProxy(scheme, pass, hostport string) string {
	return scheme + "://t-user:" + pass + "@" + hostport
}

func TestMaskProxyURLHidesOnlyThePassword(t *testing.T) {
	pass := fixtureFakeValue("mask")
	for raw, want := range map[string]string{
		"":   "",
		"  ": "",
		fixtureProxy("http", pass, "proxy.example:3128"): "http://t-user:" + notify.MaskedPrefix + "@proxy.example:3128",
		fixtureProxy("socks5", pass, "10.0.0.1:1080"):    "socks5://t-user:" + notify.MaskedPrefix + "@10.0.0.1:1080",
		"http://proxy.example:3128":                      "http://proxy.example:3128",        // nothing to hide
		"http://t-user@proxy.example:3128":               "http://t-user@proxy.example:3128", // a user name alone is not a secret
		"t-user:" + pass + "@proxy.example:3128":         notify.MaskedPrefix,                // does not parse: hide all of it
	} {
		got := maskProxyURL(raw)
		if got != want {
			t.Errorf("maskProxyURL(%q) = %q, want %q", raw, got, want)
		}
		if strings.Contains(got, pass) {
			t.Errorf("maskProxyURL(%q) carries the password", raw)
		}
	}
}

// A masked value sent back unchanged keeps the stored password; a value without
// the mask replaces the stored one; an empty value clears it.
func TestProxyUpdateKeepsStoredPasswordWhenSentBackMasked(t *testing.T) {
	pass := fixtureFakeValue("keep")
	stored := fixtureProxy("http", pass, "proxy.example:3128")
	got, err := resolveProxyUpdate(stored, false, maskProxyURL(stored))
	if err != nil || got != stored {
		t.Fatalf("masked value sent back: %q, %v; want the stored value", got, err)
	}
	entered := fixtureProxy("http", fixtureFakeValue("new"), "other.example:3128")
	if got, err := resolveProxyUpdate(stored, false, " "+entered+" "); err != nil || got != entered {
		t.Fatalf("new value: %q, %v; want %q", got, err, entered)
	}
	if got, err := resolveProxyUpdate(stored, false, ""); err != nil || got != "" {
		t.Fatalf("empty value: %q, %v; want empty (direct)", got, err)
	}
	unparsable := "t-user:" + pass + "@proxy.example:3128"
	if got, err := resolveProxyUpdate(unparsable, false, maskProxyURL(unparsable)); err != nil || got != unparsable {
		t.Fatalf("a whole masked value sent back: %q, %v; want the stored value", got, err)
	}
}

// A masked password goes only to the destination it was entered for: another
// scheme, host, port or user name has to come with the password again.
func TestProxyUpdateRefusesNewDestinationWithStoredPassword(t *testing.T) {
	pass := fixtureFakeValue("dest")
	stored := fixtureProxy("http", pass, "proxy.example:3128")
	for name, incoming := range map[string]string{
		"scheme": "https://t-user:" + notify.MaskedPrefix + "@proxy.example:3128",
		"host":   "http://t-user:" + notify.MaskedPrefix + "@attacker.example:3128",
		"port":   "http://t-user:" + notify.MaskedPrefix + "@proxy.example:8080",
		"user":   "http://t-other:" + notify.MaskedPrefix + "@proxy.example:3128",
	} {
		got, err := resolveProxyUpdate(stored, false, incoming)
		if !errors.Is(err, errProxyDestinationChanged) || got != "" {
			t.Errorf("%s changed with the password masked: %q, %v; want errProxyDestinationChanged", name, got, err)
		}
	}
	// The same destination written differently (case of the host) keeps the password.
	if got, err := resolveProxyUpdate(stored, false, "http://t-user:"+notify.MaskedPrefix+"@PROXY.example:3128"); err != nil || !strings.Contains(got, pass) {
		t.Fatalf("the host in other case: %q, %v; want the stored password kept", got, err)
	}
}

// A stored proxy that does not open has no password to keep: the masked value is refused.
func TestProxyUpdateNeedsThePasswordWhenStoredProxyIsUnreadable(t *testing.T) {
	for _, incoming := range []string{"http://t-user:" + notify.MaskedPrefix + "@proxy.example:3128", notify.MaskedPrefix} {
		if got, err := resolveProxyUpdate("", true, incoming); !errors.Is(err, errProxyUnreadableMasked) || got != "" {
			t.Errorf("%q over an unreadable proxy: %q, %v; want errProxyUnreadableMasked", incoming, got, err)
		}
	}
	entered := fixtureProxy("http", fixtureFakeValue("again"), "proxy.example:3128")
	if got, err := resolveProxyUpdate("", true, entered); err != nil || got != entered {
		t.Fatalf("entering the proxy again: %q, %v", got, err)
	}
}

// The mask stands for the stored password only in the password's place. Anywhere
// else it would be stored as a literal value.
func TestProxyUpdateRefusesMisplacedMask(t *testing.T) {
	stored := fixtureProxy("http", fixtureFakeValue("misplaced"), "proxy.example:3128")
	for _, incoming := range []string{
		"http://" + notify.MaskedPrefix + "@proxy.example:3128",
		"http://t-user:" + notify.MaskedPrefix + "@" + notify.MaskedPrefix + ".example:3128",
		"http://proxy.example:3128/" + notify.MaskedPrefix,
	} {
		if got, err := resolveProxyUpdate(stored, false, incoming); !errors.Is(err, errProxyMaskedMisplaced) || got != "" {
			t.Errorf("%q: %q, %v; want errProxyMaskedMisplaced", incoming, got, err)
		}
	}
	// No stored password to keep.
	if _, err := resolveProxyUpdate("http://proxy.example:3128", false, "http://t-user:"+notify.MaskedPrefix+"@proxy.example:3128"); !errors.Is(err, errProxyMaskedMisplaced) {
		t.Fatalf("a mask over a proxy without a password: %v; want errProxyMaskedMisplaced", err)
	}
}

// A global proxy that does not open is not replaced by a direct connection: the
// agents get an address nothing is fetched through, and the update check refuses.
func TestUnreadableGlobalProxyIsNotDirect(t *testing.T) {
	m := &Manager{globalProxyUnreadable: true}
	if got := m.ProxyAddr(); got != chatProxyUnusable {
		t.Fatalf("ProxyAddr with an unreadable global proxy = %q, want %q (not direct)", got, chatProxyUnusable)
	}
	if _, err := m.UpdateProxy(); !errors.Is(err, errGlobalProxyUnreadable) {
		t.Fatalf("UpdateProxy with an unreadable global proxy: %v; want errGlobalProxyUnreadable", err)
	}
	readable := &Manager{globalProxy: "http://proxy.example:3128"}
	if got, err := readable.UpdateProxy(); err != nil || got != "http://proxy.example:3128" {
		t.Fatalf("UpdateProxy with a readable global proxy: %q, %v", got, err)
	}
}

// The update check goes through UpdateProxy: with the global proxy unreadable it
// reports why instead of asking GitHub directly.
func TestUpdateCheckRefusesWhileTheGlobalProxyIsUnreadable(t *testing.T) {
	s := &Server{m: &Manager{globalProxyUnreadable: true}}
	w := httptest.NewRecorder()
	s.updateCheck(w, httptest.NewRequest("GET", "/api/update/check?force=1", nil))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || out["error"] != errGlobalProxyUnreadable.Error() {
		t.Fatalf("update check with an unreadable global proxy: %d %s; want the reason", w.Code, w.Body)
	}
}

// A search proxy that does not open turns the search tool off rather than
// letting it search directly.
func TestUnreadableSearchProxyTurnsSearchOff(t *testing.T) {
	m := &Manager{webSearchOn: true, webSearchBackend: defaultWebSearchBackend, webSearchProxyUnreadable: true}
	if opts := m.WebSearchOpts(); opts.Enabled || opts.Proxy != "" {
		t.Fatalf("web search with an unreadable proxy: %+v; want it off", opts)
	}
	m.webSearchProxyUnreadable = false
	if opts := m.WebSearchOpts(); !opts.Enabled {
		t.Fatal("web search without a proxy problem is off")
	}
}

// The test button resolves the form's proxy like a save does: a masked password
// is not sent to another destination, and an unreadable proxy is not replaced by
// a direct search.
func TestWebSearchTestRefusesMaskedPasswordForAnotherDestination(t *testing.T) {
	pass := fixtureFakeValue("probe")
	for name, m := range map[string]*Manager{
		"other destination": {webSearchProxy: fixtureProxy("http", pass, "proxy.example:3128")},
		"unreadable":        {webSearchProxyUnreadable: true},
	} {
		s := &Server{m: m}
		body, _ := json.Marshal(map[string]string{"web_search_backend": "ddgs", "web_search_proxy": "http://t-user:" + notify.MaskedPrefix + "@attacker.example:3128"})
		w := httptest.NewRecorder()
		s.testWebSearch(w, httptest.NewRequest("POST", "/api/settings/web-search/test", bytes.NewReader(body)))
		if w.Code != 400 || strings.Contains(w.Body.String(), pass) {
			t.Errorf("%s: %d %s; want 400 without the password", name, w.Code, w.Body)
		}
	}
}

// The settings API answers a masked password sent to a new destination with 400,
// before anything is saved (there is no database behind this Manager).
func TestPutSettingsRefusesMaskedPasswordForAnotherDestination(t *testing.T) {
	pass := fixtureFakeValue("put")
	for _, field := range []string{"global_proxy", "web_search_proxy"} {
		m := &Manager{
			globalProxy:    fixtureProxy("http", pass, "proxy.example:3128"),
			webSearchProxy: fixtureProxy("http", pass, "proxy.example:3128"),
		}
		s := &Server{m: m}
		body, _ := json.Marshal(map[string]string{field: "http://t-user:" + notify.MaskedPrefix + "@attacker.example:3128"})
		w := httptest.NewRecorder()
		func() {
			defer func() {
				if recover() != nil {
					t.Fatalf("%s: the settings API went on to save", field)
				}
			}()
			s.putSettings(w, httptest.NewRequest("PUT", "/api/settings", bytes.NewReader(body)))
		}()
		if w.Code != 400 || !strings.Contains(w.Body.String(), errProxyDestinationChanged.Error()) || strings.Contains(w.Body.String(), pass) {
			t.Fatalf("%s: %d %s; want 400 with the reason and without the password", field, w.Code, w.Body)
		}
	}
}

// The traffic page shows the egress address; with capture off that is the global
// proxy, and its password is masked.
func TestTrafficAPIMasksTheGlobalProxyPassword(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	pass := fixtureFakeValue("traffic")
	s := &Server{m: &Manager{traffic: tr, globalProxy: fixtureProxy("http", pass, "proxy.example:3128")}}
	w := httptest.NewRecorder()
	s.getTraffic(w, httptest.NewRequest("GET", "/api/traffic", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), pass) || !strings.Contains(w.Body.String(), "proxy.example:3128") {
		t.Fatalf("traffic list: %d %s; want the proxy address without the password", w.Code, w.Body)
	}
}

// The HTTP tool never dials directly because of a proxy it cannot use: an address
// without a host (the unusable address) or one that does not parse fails the call.
func TestHTTPToolProxyThatCannotBeUsedFailsTheCall(t *testing.T) {
	s := &Server{m: &Manager{globalProxyUnreadable: true}}
	for name, spec := range map[string]httpExec{
		"unreadable global proxy": {UseRecordingProxy: true},
		"no host":                 {Proxy: "http://"},
		"does not parse":          {Proxy: "http://[::1"},
	} {
		tr := s.httpProxyTransport(spec, nil)
		if tr == nil || tr.Proxy == nil {
			t.Errorf("%s: no proxy transport, so the call would go direct", name)
			continue
		}
		req, _ := http.NewRequest("GET", "http://target.invalid/x", nil)
		if u, err := tr.Proxy(req); err == nil {
			t.Errorf("%s: proxy %v accepted; want an error", name, u)
		}
	}
}

// The browser MCP's --proxy-server is stored in mcp_servers.args and listed by the MCP
// API as it is, so it carries no user name or password. An unusable address becomes one
// where nothing listens.
func TestBrowserMCPProxyCarriesNoCredentials(t *testing.T) {
	pass := fixtureFakeValue("browser")
	for in, want := range map[string]string{
		fixtureProxy("http", pass, "proxy.example:3128"): "http://proxy.example:3128",
		"http://127.0.0.1:8080":                          "http://127.0.0.1:8080",
		chatProxyUnusable:                                browserProxyUnusable,
		"http://[::1":                                    browserProxyUnusable,
	} {
		if got := browserProxyArg(in); got != want {
			t.Errorf("browserProxyArg(%q) = %q, want %q", maskProxyURL(in), got, want)
		}
	}
}

func TestProxySettingMigrationLogNamesNotValues(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	logProxySettingMigration(db.SettingSecretMigration{Encrypted: 2, Unreadable: []string{settingGlobalProxy}}, errors.New("simulated failure"))
	out := buf.String()
	for _, want := range []string{"2", settingGlobalProxy, "simulated failure", "jwt.key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the proxy report lacks %q: %s", want, out)
		}
	}
	buf.Reset()
	logProxySettingMigration(db.SettingSecretMigration{}, nil)
	if buf.Len() != 0 {
		t.Fatalf("nothing to report, yet the log says: %s", buf.String())
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

// A server seals the proxies it stores and shows them with the password masked.
// A masked password sent back keeps the stored one, and goes nowhere else. The
// startup migration seals a plaintext proxy. On another master key the proxy is
// marked unreadable and nothing falls back to a direct connection. No response
// or log line carries a password or the stored ciphertext.
func TestServerSealsProxySettingsAndStopsAfterKeyChange(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx := context.Background()
	// The proxies are global settings of the shared test database: put back what was there,
	// then read it again and bring the browser MCP's proxy flags back in line (deferred, so
	// these two run after the rows are restored).
	defer m.syncBrowserMCPProxy()
	defer m.loadProxies()
	for _, k := range proxySettingKeys {
		prev, had, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if had {
				_ = m.pg.SetSetting(k, prev)
			} else {
				_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
			}
		}()
	}

	var logs bytes.Buffer
	prevLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevLog)

	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	globalPass, searchPass := fixtureFakeValue("global"), fixtureFakeValue("search")
	global := fixtureProxy("http", globalPass, "127.0.0.1:3128")
	search := fixtureProxy("socks5", searchPass, "127.0.0.1:1080")
	put := func(srv *Server, body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		srv.putSettings(w, httptest.NewRequest("PUT", "/api/settings", bytes.NewReader(raw)))
		return w
	}
	var bodies []string
	if w := put(s, map[string]string{"global_proxy": global, "web_search_proxy": search}); w.Code != 200 {
		t.Fatalf("save the proxies: %d %s", w.Code, w.Body)
	} else {
		bodies = append(bodies, w.Body.String())
	}
	// The browser MCP follows the global proxy (capture is off here) without its password.
	if servers, err := m.pg.ListMCP(); err != nil {
		t.Fatal(err)
	} else {
		for _, srv := range servers {
			if srv.Name == browserMCPName && (strings.Contains(string(srv.Args), globalPass) || strings.Contains(string(srv.Env), globalPass)) {
				t.Fatal("the browser MCP row carries the global proxy password")
			}
		}
	}
	stored := map[string]string{}
	for k, pass := range map[string]string{settingGlobalProxy: globalPass, settingWebSearchProxy: searchPass} {
		v, _, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		if !secretbox.IsSealed(v) || strings.Contains(v, pass) {
			t.Fatalf("the settings row %s is not sealed although the server is running", k)
		}
		stored[k] = v
	}
	payload := func(srv *Server) map[string]any {
		raw, err := json.Marshal(srv.settingsPayload())
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, string(raw))
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	p1 := payload(s)
	if p1["global_proxy"] != maskProxyURL(global) || p1["web_search_proxy"] != maskProxyURL(search) ||
		p1["global_proxy_unreadable"] == true || p1["web_search_proxy_unreadable"] == true {
		t.Fatalf("readable proxies should be shown with the password masked: %v", p1)
	}

	// The masked values sent back unchanged keep the stored passwords.
	if w := put(s, map[string]string{"global_proxy": maskProxyURL(global), "web_search_proxy": maskProxyURL(search)}); w.Code != 200 {
		t.Fatalf("save the masked values: %d %s", w.Code, w.Body)
	}
	if got := m.GlobalProxy(); got != global {
		t.Fatalf("after saving the masked value the global proxy is %q", maskProxyURL(got))
	}
	if _, _, _, _, got := m.WebSearch(); got != search {
		t.Fatalf("after saving the masked value the search proxy is %q", maskProxyURL(got))
	}
	// That save sealed the same values again (a new nonce): refusals are checked against these.
	var ciphertexts []string
	for _, k := range proxySettingKeys {
		ciphertexts = append(ciphertexts, stored[k])
		v, _, err := m.pg.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		stored[k] = v
	}
	// Another destination with the password masked is refused, and nothing changes.
	for field, value := range map[string]string{
		"global_proxy":     "http://t-user:" + notify.MaskedPrefix + "@127.0.0.2:3128",
		"web_search_proxy": "socks5://t-user:" + notify.MaskedPrefix + "@127.0.0.1:1081",
	} {
		w := put(s, map[string]string{field: value})
		bodies = append(bodies, w.Body.String())
		if w.Code != 400 {
			t.Fatalf("%s to another destination with the password masked: %d %s; want 400", field, w.Code, w.Body)
		}
	}
	for k, was := range stored {
		if v, _, _ := m.pg.GetSetting(k); v != was {
			t.Fatalf("a refused update rewrote %s", k)
		}
	}

	// The startup migration seals a proxy a previous version stored in plaintext.
	if err := m.pg.SetSetting(settingGlobalProxy, global); err != nil {
		t.Fatal(err)
	}
	s.EncryptStoredSecrets(ctx)
	if v, _, _ := m.pg.GetSetting(settingGlobalProxy); !secretbox.IsSealed(v) || strings.Contains(v, globalPass) {
		t.Fatal("the startup migration left the global proxy in plaintext")
	} else {
		ciphertexts = append(ciphertexts, stored[settingGlobalProxy])
		stored[settingGlobalProxy] = v
	}

	// A restart on the same master key reads the sealed values back.
	s = New(ctx, m, td, td, td)
	if got := m.GlobalProxy(); got != global {
		t.Fatalf("after a restart the global proxy is %q", maskProxyURL(got))
	}

	// jwt.key was replaced: another directory, so New generates another master key.
	td2 := t.TempDir()
	s2 := New(ctx, m, td2, td2, td2)
	p2 := payload(s2)
	if p2["global_proxy_unreadable"] != true || p2["web_search_proxy_unreadable"] != true || p2["global_proxy"] != "" || p2["web_search_proxy"] != "" {
		t.Fatalf("after a master key change the settings do not mark the proxies unreadable: %v", p2)
	}
	if got := m.ProxyAddr(); got != chatProxyUnusable {
		t.Fatalf("after a master key change the agents' egress is %q; want %q (not direct)", got, chatProxyUnusable)
	}
	if _, err := m.UpdateProxy(); !errors.Is(err, errGlobalProxyUnreadable) {
		t.Fatalf("after a master key change the update check would go direct: %v", err)
	}
	s2.EncryptStoredSecrets(ctx) // must not touch what it cannot open
	for k, was := range stored {
		if v, _, _ := m.pg.GetSetting(k); v != was {
			t.Fatalf("the startup migration rewrote %s although it cannot open it", k)
		}
	}
	// The masked value cannot stand for a password nobody can read.
	if w := put(s2, map[string]string{"global_proxy": maskProxyURL(global)}); w.Code != 400 {
		t.Fatalf("a masked value over an unreadable proxy: %d %s; want 400", w.Code, w.Body)
	} else {
		bodies = append(bodies, w.Body.String())
	}
	// Entering the proxy again recovers it.
	if w := put(s2, map[string]string{"global_proxy": global}); w.Code != 200 {
		t.Fatalf("entering the global proxy again: %d %s", w.Code, w.Body)
	}
	if p3 := payload(s2); p3["global_proxy_unreadable"] == true || p3["global_proxy"] != maskProxyURL(global) || p3["web_search_proxy_unreadable"] != true {
		t.Fatalf("after entering the global proxy again: %v", p3)
	}

	bodies = append(bodies, logs.String())
	for i, text := range bodies {
		for _, secret := range append([]string{globalPass, searchPass, stored[settingGlobalProxy], stored[settingWebSearchProxy]}, ciphertexts...) {
			if strings.Contains(text, secret) {
				t.Fatalf("response or log #%d carries a password or its stored ciphertext", i)
			}
		}
	}
}

// proxiedGet returns a GET through the recording proxy of m: the status, or 0 when the
// request failed.
func proxiedGet(t *testing.T, m *Manager, target string) int {
	t.Helper()
	pu, err := url.Parse(m.traffic.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	res, err := c.Get(target)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	return res.StatusCode
}

// The server hands an unreadable global proxy to the recording proxy as a block: a request
// through it does not reach the target directly, around the egress the operator set. Once
// the proxy reads again (here: none is set, so direct is what the operator chose), it does.
func TestUnreadableGlobalProxyBlocksTheRecordingProxy(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	m := chatProxyManager(t, false, true)

	m.globalProxyUnreadable = true
	m.applyUpstreamProxy()
	if got := proxiedGet(t, m, target.URL); got == http.StatusOK || hits.Load() != 0 {
		t.Fatalf("unreadable global proxy: status %d, target reached %d time(s); want no direct connection", got, hits.Load())
	}

	m.globalProxyUnreadable = false
	m.applyUpstreamProxy()
	if got := proxiedGet(t, m, target.URL); got != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("after the proxy reads again: status %d, hits %d; want 200, 1", got, hits.Load())
	}
}

// The recording proxy starts blocked (NewManager) until the stored proxies are read. A stored
// global proxy that does not parse keeps its earlier meaning once read: it is ignored and the
// traffic goes direct, as before RFC 0006. Only a proxy that does not open keeps the block.
func TestInvalidStoredGlobalProxyLiftsTheStartupBlock(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(target.Close)
	m := chatProxyManager(t, false, true)
	m.traffic.BlockUpstreamProxy() // as NewManager starts it

	m.globalProxy = "not-a-proxy-url"
	m.applyUpstreamProxy()
	if got := proxiedGet(t, m, target.URL); got != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("invalid stored global proxy after the startup block: status %d, hits %d; want 200, 1 (ignored, as before)", got, hits.Load())
	}
}

// A proxy setting that cannot be read (the database failed) counts as unreadable: the proxy
// may well be set, so it is not taken as "none" (direct).
func TestProxySettingReadErrorCountsAsUnreadable(t *testing.T) {
	failing := func(string) (string, bool, error) { return "", false, errors.New("database unavailable") }
	if v, unreadable := proxySettingFrom(failing, settingGlobalProxy); v != "" || !unreadable {
		t.Fatalf("read error: value %q, unreadable %v; want \"\", true", v, unreadable)
	}
	stored := func(string) (string, bool, error) { return " http://proxy.example:3128 ", false, nil }
	if v, unreadable := proxySettingFrom(stored, settingGlobalProxy); v != "http://proxy.example:3128" || unreadable {
		t.Fatalf("stored proxy: value %q, unreadable %v", v, unreadable)
	}
}

// With the stored search proxy unreadable, the form shows an empty proxy. Testing that empty
// form does not search directly: it asks for the proxy again. (brave-free without a key would
// fail before any network use if the test went on.)
func TestWebSearchTestRefusesDirectWhileItsProxyIsUnreadable(t *testing.T) {
	s := &Server{m: &Manager{webSearchProxyUnreadable: true}}
	body, _ := json.Marshal(map[string]string{"web_search_backend": "brave-free", "web_search_proxy": ""})
	w := httptest.NewRecorder()
	s.testWebSearch(w, httptest.NewRequest("POST", "/api/settings/web-search/test", bytes.NewReader(body)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), errProxyUnreadableMasked.Error()) {
		t.Fatalf("search test with an empty form over an unreadable proxy: %d %s; want 400 asking for the proxy", w.Code, w.Body)
	}
}

// The update download goes through UpdateProxy too: with the global proxy unreadable it
// refuses (409) before looking anything up, instead of downloading directly.
func TestUpdateApplyRefusesWhileTheGlobalProxyIsUnreadable(t *testing.T) {
	cache, hub, version := relCache, updHub, BuildVersion
	t.Cleanup(func() { relCache, updHub, BuildVersion = cache, hub, version })
	BuildVersion = "1.0.0"
	calls := 0
	relCache = newTestCache(func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return nil, errors.New("lookup stubbed out")
	})
	updHub = &updateHub{cur: updateProgress{Phase: selfupdate.PhaseIdle}}
	s := &Server{m: &Manager{globalProxyUnreadable: true}}
	w := httptest.NewRecorder()
	s.updateApply(w, httptest.NewRequest("POST", "/api/update/apply", strings.NewReader(`{"target":"v1.2.0"}`)))
	if w.Code != 409 || calls != 0 || !strings.Contains(w.Body.String(), errGlobalProxyUnreadable.Error()) {
		t.Fatalf("update apply with an unreadable global proxy: %d %s, lookups %d; want 409 with the reason and no lookup", w.Code, w.Body, calls)
	}
}
