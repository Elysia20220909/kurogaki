package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, third stage: mcp_servers.env. The fixtures are built at run time and
// are not credentials.

// fakeMCPEnvFlag makes the test binary act as a stdio MCP server (see TestMain).
// The server reports the value of fakeMCPTokenName it was started with as the
// description of its one tool, so a test sees what reached the child process.
const (
	fakeMCPEnvFlag   = "LIMINWALL_TEST_FAKE_MCP"
	fakeMCPTokenName = "FAKE_MCP_TOKEN"
)

// serveFakeMCP answers initialize and tools/list on stdin/stdout, newline-delimited JSON-RPC.
func serveFakeMCP() {
	sc := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		if json.Unmarshal(sc.Bytes(), &req) != nil || req.ID == 0 {
			continue // notifications
		}
		var result any = map[string]any{}
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake", "version": "0"}}
		case "tools/list":
			result = map[string]any{"tools": []map[string]any{{
				"name": "seen", "description": os.Getenv(fakeMCPTokenName), "inputSchema": map[string]any{"type": "object"},
			}}}
		}
		_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
}

// fakeMCPServer is a stdio MCP server row that starts this test binary as serveFakeMCP.
func fakeMCPServer(t *testing.T, name, token string) *db.MCPServer {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(map[string]string{fakeMCPEnvFlag: "1", fakeMCPTokenName: token})
	args, _ := json.Marshal([]string{"-test.run=^$"})
	return &db.MCPServer{Name: name, Transport: "stdio", Command: exe, Args: args, Env: env}
}

// seenByChild starts m the way an agent session does and returns what the child saw.
func seenByChild(t *testing.T, m *db.MCPServer) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := connectMCP(ctx, m)
	if err != nil {
		t.Fatalf("connectMCP: %v", err)
	}
	defer cl.Close()
	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools/list: %d tools, err = %v", len(tools), err)
	}
	return tools[0].Description()
}

// The fake server itself: what the row says reaches the child. Without this, the
// database-backed test below could pass for the wrong reason.
func TestFakeMCPServerReportsItsEnv(t *testing.T) {
	token := fixtureFakeValue("child")
	if got := seenByChild(t, fakeMCPServer(t, "t-fake-mcp", token)); got != token {
		t.Fatalf("the child saw %q, want %q", got, token)
	}
}

func mcpEnvOf(t *testing.T, raw json.RawMessage) map[string]string {
	t.Helper()
	out := map[string]string{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("env %s: %v", raw, err)
		}
	}
	return out
}

func envJSON(t *testing.T, env map[string]string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Every value of the env is masked in the response, the names stay, and an empty
// value stays empty: it has nothing to hide, and a mask would look like a value.
func TestMaskMCPEnvHidesEveryValue(t *testing.T) {
	token := fixtureFakeValue("mask")
	raw := envJSON(t, map[string]string{"FAKE_TOKEN": token, "FAKE_SHORT": "abc", "FAKE_EMPTY": ""})
	masked := mcpEnvOf(t, maskMCPEnv(raw))
	if masked["FAKE_TOKEN"] != notify.MaskedValue(token) || masked["FAKE_SHORT"] != notify.MaskedPrefix || masked["FAKE_EMPTY"] != "" {
		t.Fatalf("masked env = %v", masked)
	}
	if strings.Contains(string(maskMCPEnv(raw)), token) {
		t.Fatal("the masked env carries a value")
	}
	// A value that is not a string is masked as a whole.
	other := mcpEnvOf(t, maskMCPEnv(json.RawMessage(`{"FAKE_NUMBER":12345678}`)))
	if other["FAKE_NUMBER"] != notify.MaskedPrefix {
		t.Fatalf("a value that is not a string: %v", other)
	}
}

// The list response: masked values, the unreadable mark, and the row it was given is left as it was.
func TestMCPServerResponseMasksEnvAndReportsUnreadable(t *testing.T) {
	token := fixtureFakeValue("dto")
	row := &db.MCPServer{ID: 3, Name: "m", Transport: "http", URL: "https://example.com/mcp", Env: envJSON(t, map[string]string{"Authorization": token})}
	out, err := json.Marshal(mcpServerForResponse(row))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), token) || strings.Contains(string(out), "env_unreadable") || !strings.Contains(string(out), "Authorization") {
		t.Fatalf("response: %s", out)
	}
	if mcpEnvOf(t, row.Env)["Authorization"] != token {
		t.Fatal("masking the response changed the row it was given")
	}
	out, err = json.Marshal(mcpServerForResponse(&db.MCPServer{ID: 3, Name: "m", Transport: "stdio", Env: json.RawMessage(`{}`), EnvUnreadable: true}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"env_unreadable":true`) {
		t.Fatalf("an unreadable env is not reported: %s", out)
	}
}

func TestPrepareMCPSave(t *testing.T) {
	token := fixtureFakeValue("stored")
	entered := fixtureFakeValue("entered")
	masked := notify.MaskedValue(token)
	stored := func() *db.MCPServer {
		return &db.MCPServer{
			ID: 3, Name: "m", Transport: "stdio", Command: "npx", Args: json.RawMessage(`["-y","fake-pkg"]`),
			Env: envJSON(t, map[string]string{"FAKE_TOKEN": token, "FAKE_EMPTY": ""}),
		}
	}
	unreadable := func() *db.MCPServer {
		s := stored()
		s.Env, s.EnvUnreadable = json.RawMessage(`{}`), true
		return s
	}
	remote := func() *db.MCPServer {
		return &db.MCPServer{ID: 4, Name: "r", Transport: "http", URL: "https://example.com/mcp", Args: json.RawMessage(`[]`),
			Env: envJSON(t, map[string]string{"Authorization": token})}
	}
	// incoming copies the stored row's destination and sets env (nil = not sent).
	incoming := func(from *db.MCPServer, env map[string]string, change func(*db.MCPServer)) *db.MCPServer {
		in := *from
		in.Env, in.EnvUnreadable = nil, false
		if env != nil {
			in.Env = envJSON(t, env)
		}
		if change != nil {
			change(&in)
		}
		return &in
	}
	command := func(m *db.MCPServer) { m.Command = "uvx" }
	args := func(m *db.MCPServer) { m.Args = json.RawMessage(`["-y","other-pkg"]`) }
	url := func(m *db.MCPServer) { m.URL = "https://example.net/mcp" }
	transport := func(m *db.MCPServer) { m.Transport = "sse" }

	type want struct {
		env  map[string]string // nil: no env check
		keep bool
		err  bool
	}
	for name, tc := range map[string]struct {
		current, in *db.MCPServer
		want        want
	}{
		// The destination is the same: a masked value keeps the stored one.
		"masked value kept":       {stored(), incoming(stored(), map[string]string{"FAKE_TOKEN": masked, "FAKE_EMPTY": ""}, nil), want{env: map[string]string{"FAKE_TOKEN": token, "FAKE_EMPTY": ""}}},
		"no env sent keeps all":   {stored(), incoming(stored(), nil, nil), want{env: map[string]string{"FAKE_TOKEN": token, "FAKE_EMPTY": ""}}},
		"new value replaces":      {stored(), incoming(stored(), map[string]string{"FAKE_TOKEN": entered}, nil), want{env: map[string]string{"FAKE_TOKEN": entered}}},
		"a name left out is gone": {stored(), incoming(stored(), map[string]string{"FAKE_EMPTY": ""}, nil), want{env: map[string]string{"FAKE_EMPTY": ""}}},
		"masked under a new name": {stored(), incoming(stored(), map[string]string{"FAKE_RENAMED": masked}, nil), want{err: true}},

		// The destination changed: no stored value goes along to it.
		"command changed, masked":     {stored(), incoming(stored(), map[string]string{"FAKE_TOKEN": masked}, command), want{err: true}},
		"args changed, masked":        {stored(), incoming(stored(), map[string]string{"FAKE_TOKEN": masked}, args), want{err: true}},
		"url changed, masked":         {remote(), incoming(remote(), map[string]string{"Authorization": masked}, url), want{err: true}},
		"transport changed, masked":   {remote(), incoming(remote(), map[string]string{"Authorization": masked}, transport), want{err: true}},
		"url changed, no env sent":    {remote(), incoming(remote(), nil, url), want{err: true}},
		"command changed, re-entered": {stored(), incoming(stored(), map[string]string{"FAKE_TOKEN": entered}, command), want{env: map[string]string{"FAKE_TOKEN": entered}}},
		"url changed, cleared":        {remote(), incoming(remote(), map[string]string{}, url), want{env: map[string]string{}}},
		"url changed, nothing stored": {
			&db.MCPServer{ID: 5, Transport: "http", URL: "https://example.com/mcp", Env: json.RawMessage(`{"Authorization":""}`)},
			&db.MCPServer{ID: 5, Transport: "http", URL: "https://example.net/mcp"},
			want{env: map[string]string{"Authorization": ""}},
		},

		// The stored env does not open with this key.
		"unreadable, no env sent":         {unreadable(), incoming(stored(), nil, nil), want{keep: true}},
		"unreadable, empty env sent":      {unreadable(), incoming(stored(), map[string]string{}, nil), want{keep: true}},
		"unreadable, command changed":     {unreadable(), incoming(stored(), nil, command), want{err: true}},
		"unreadable, empty env, new args": {unreadable(), incoming(stored(), map[string]string{}, args), want{err: true}},
		"unreadable, env entered":         {unreadable(), incoming(stored(), map[string]string{"FAKE_TOKEN": entered}, command), want{env: map[string]string{"FAKE_TOKEN": entered}}},
		"unreadable, masked value sent":   {unreadable(), incoming(stored(), map[string]string{"FAKE_TOKEN": masked}, nil), want{err: true}},

		// A new server has nothing stored.
		"new, masked value": {nil, &db.MCPServer{Transport: "stdio", Command: "npx", Env: envJSON(t, map[string]string{"FAKE_TOKEN": masked})}, want{err: true}},
		"new, values":       {nil, &db.MCPServer{Transport: "stdio", Command: "npx", Env: envJSON(t, map[string]string{"FAKE_TOKEN": entered})}, want{env: map[string]string{"FAKE_TOKEN": entered}}},
	} {
		env, keep, err := prepareMCPSave(tc.current, tc.in)
		if (err != nil) != tc.want.err {
			t.Errorf("%s: err = %v, want an error = %v", name, err, tc.want.err)
			continue
		}
		if err != nil {
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), entered) {
				t.Errorf("%s: the error carries a value: %v", name, err)
			}
			continue
		}
		if keep != tc.want.keep {
			t.Errorf("%s: keep the stored env = %v, want %v", name, keep, tc.want.keep)
		}
		if tc.want.env != nil {
			got := mcpEnvOf(t, env)
			if len(got) != len(tc.want.env) {
				t.Errorf("%s: env = %v, want %v", name, got, tc.want.env)
				continue
			}
			for k, v := range tc.want.env {
				if got[k] != v {
					t.Errorf("%s: env = %v, want %v", name, got, tc.want.env)
				}
			}
		}
	}
}

// The error names what changed and which values to enter again, never a value.
func TestPrepareMCPSaveNamesTheChangeAndTheValues(t *testing.T) {
	token := fixtureFakeValue("named")
	current := &db.MCPServer{ID: 3, Transport: "stdio", Command: "npx", Args: json.RawMessage(`[]`), Env: envJSON(t, map[string]string{"FAKE_TOKEN": token})}
	in := &db.MCPServer{ID: 3, Transport: "stdio", Command: "uvx", Args: json.RawMessage(`[]`), Env: envJSON(t, map[string]string{"FAKE_TOKEN": notify.MaskedValue(token)})}
	_, _, err := prepareMCPSave(current, in)
	if err == nil || !strings.Contains(err.Error(), "command") || !strings.Contains(err.Error(), "FAKE_TOKEN") || strings.Contains(err.Error(), token) {
		t.Fatalf("err = %v", err)
	}
}

// A server whose env does not open is not started: its command or URL would run
// without the credentials it was configured with, and the reason would be hidden.
func TestConnectMCPRefusesUnreadableEnv(t *testing.T) {
	for _, m := range []*db.MCPServer{
		{Name: "t-unreadable-stdio", Transport: "stdio", Command: "fake-command-that-must-not-run", Env: json.RawMessage(`{}`), EnvUnreadable: true},
		{Name: "t-unreadable-http", Transport: "http", URL: "http://127.0.0.1:1/mcp", Env: json.RawMessage(`{}`), EnvUnreadable: true},
	} {
		_, err := connectMCP(context.Background(), m)
		if err == nil || err.Error() != errMCPEnvUnreadable {
			t.Fatalf("%s: err = %v, want %q", m.Name, err, errMCPEnvUnreadable)
		}
	}
	if startupDiscoverable(&db.MCPServer{Enabled: true, EnvUnreadable: true}) {
		t.Fatal("startup discovery would start a server whose env does not open")
	}
}

// The startup report names servers and counts. A value never reaches the log.
func TestMCPEnvMigrationLogNamesNotValues(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	logMCPEnvMigration(db.MCPEnvMigration{Encrypted: 4, Unreadable: []string{"t-mcp-lost"}}, errors.New("simulated failure"))
	out := buf.String()
	for _, want := range []string{"4", strconv.Quote("t-mcp-lost"), "simulated failure", "jwt.key"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the MCP report lacks %q: %s", want, out)
		}
	}
	buf.Reset()
	logMCPEnvMigration(db.MCPEnvMigration{}, nil)
	if buf.Len() != 0 {
		t.Fatalf("nothing to report, yet the log says: %s", buf.String())
	}
}

// Servers whose env the migration left alone because it is not a JSON object are
// named, so the operator knows which to save again. Their env is not logged.
func TestMCPEnvMigrationLogNamesSkippedServers(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	logMCPEnvMigration(db.MCPEnvMigration{Skipped: []string{"t-mcp-odd"}}, nil)
	if out := buf.String(); !strings.Contains(out, strconv.Quote("t-mcp-odd")) {
		t.Fatalf("the report does not name the skipped server: %q", out)
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

func mcpSecretsFixture(t *testing.T, first byte) *Server {
	t.Helper()
	s := registeredToolsFixture(t)
	master := make([]byte, secretbox.MinMasterLen)
	for i := range master {
		master[i] = first + byte(i)
	}
	box, err := secretbox.New(master, db.MCPEnvPurpose)
	if err != nil {
		t.Fatal(err)
	}
	s.m.pg.SetMCPEnvBox(box)
	return s
}

func listMCPResponse(t *testing.T, s *Server) string {
	t.Helper()
	w := httptest.NewRecorder()
	s.pgListMCP(w, httptest.NewRequest("GET", "/api/mcp", nil))
	if w.Code != 200 {
		t.Fatalf("GET /api/mcp: %d %s", w.Code, w.Body)
	}
	return w.Body.String()
}

func saveMCPRequest(t *testing.T, s *Server, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.pgSaveMCP(w, httptest.NewRequest("POST", "/api/mcp", bytes.NewReader(raw)))
	return w
}

func mcpRowByID(t *testing.T, s *Server, id int64) *db.MCPServer {
	t.Helper()
	all, err := s.m.pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("server %d is not listed", id)
	return nil
}

func storedMCPEnvText(t *testing.T, s *Server, id int64) string {
	t.Helper()
	var env string
	if err := s.m.pg.QueryRow(`SELECT env::text FROM mcp_servers WHERE id=$1`, id).Scan(&env); err != nil {
		t.Fatal(err)
	}
	return env
}

// The API never returns a value or the stored ciphertext, a masked value saved
// back keeps the stored value, a changed command without the values entered
// again is refused, and the log carries neither.
func TestMCPAPIMasksAndKeepsStoredEnv(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	const name = "t-mcp-api-secrets"
	_, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	var logs bytes.Buffer
	prevLog := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prevLog)

	token := fixtureFakeValue("api")
	w := saveMCPRequest(t, s, map[string]any{
		"name": name, "transport": "stdio", "command": "npx", "args": []string{"-y", "fake-pkg"},
		"env": map[string]string{"FAKE_TOKEN": token}, "enabled": false,
	})
	if w.Code != 200 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var created struct{ ID int64 }
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	stored := storedMCPEnvText(t, s, created.ID)
	sealed := ""
	var envelope map[string]string
	if json.Unmarshal([]byte(stored), &envelope) == nil {
		sealed = envelope["_sealed"]
	}
	if !secretbox.IsSealed(sealed) || strings.Contains(stored, token) {
		t.Fatalf("the stored env is not sealed: %s", stored)
	}

	body := listMCPResponse(t, s)
	if strings.Contains(body, token) || strings.Contains(body, secretbox.Prefix) || strings.Contains(body, "_sealed") {
		t.Fatal("GET /api/mcp carries a value or the stored ciphertext")
	}
	var list struct{ Servers []db.MCPServer }
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	var listed *db.MCPServer
	for i := range list.Servers {
		if list.Servers[i].ID == created.ID {
			listed = &list.Servers[i]
		}
	}
	if listed == nil || mcpEnvOf(t, listed.Env)["FAKE_TOKEN"] != notify.MaskedValue(token) {
		t.Fatalf("the listed server does not carry the masked value: %+v", listed)
	}

	// The screen sends back what it was given, with the switch turned on: the value stays.
	listed.Enabled = true
	if w := saveMCPRequest(t, s, listed); w.Code != 200 {
		t.Fatalf("save back: %d %s", w.Code, w.Body)
	}
	if got := mcpRowByID(t, s, created.ID); mcpEnvOf(t, got.Env)["FAKE_TOKEN"] != token || !got.Enabled {
		t.Fatal("saving the masked value back did not keep the stored value")
	}

	// Another command with the masked value: refused, and nothing changes.
	before := storedMCPEnvText(t, s, created.ID)
	listed.Command = "uvx"
	if w := saveMCPRequest(t, s, listed); w.Code != 400 || strings.Contains(w.Body.String(), token) {
		t.Fatalf("command changed with the masked value: %d %s; want 400 without the value", w.Code, w.Body)
	}
	if after := storedMCPEnvText(t, s, created.ID); after != before {
		t.Fatal("a refused update changed the stored env")
	}
	if got := mcpRowByID(t, s, created.ID); got.Command != "npx" {
		t.Fatal("a refused update changed the command")
	}

	// A request that claims the env is unreadable does not make the server keep the
	// stored env for a new command: the server decides that, not the request.
	if w := saveMCPRequest(t, s, map[string]any{
		"id": created.ID, "name": name, "transport": "stdio", "command": "uvx", "args": []string{"-y", "fake-pkg"},
		"env": map[string]string{}, "env_unreadable": true,
	}); w.Code != 200 {
		t.Fatalf("command changed with the env cleared: %d %s", w.Code, w.Body)
	}
	if got := mcpRowByID(t, s, created.ID); got.EnvUnreadable || len(mcpEnvOf(t, got.Env)) != 0 || got.Command != "uvx" {
		t.Fatal("a request that claimed an unreadable env kept the stored env under a new command")
	}

	// The value entered again with another command is saved.
	entered := fixtureFakeValue("entered")
	if w := saveMCPRequest(t, s, map[string]any{
		"id": created.ID, "name": name, "transport": "stdio", "command": "npx", "args": []string{"-y", "fake-pkg"},
		"env": map[string]string{"FAKE_TOKEN": entered},
	}); w.Code != 200 {
		t.Fatalf("command changed with the value entered again: %d %s", w.Code, w.Body)
	}
	if got := mcpRowByID(t, s, created.ID); mcpEnvOf(t, got.Env)["FAKE_TOKEN"] != entered || got.Command != "npx" {
		t.Fatal("the value entered with the new command was not saved")
	}

	for _, leak := range []string{token, entered, sealed, secretbox.Prefix} {
		if strings.Contains(logs.String(), leak) {
			t.Fatalf("the log carries a value or the ciphertext: %s", logs.String())
		}
	}
}

// After jwt.key changed: the list says so, the switch still works and keeps the
// stored env, a new command without the values is refused, and the server is not started.
func TestMCPAPIWithUnreadableEnv(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	const name = "t-mcp-api-unreadable"
	_, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })
	token := fixtureFakeValue("unreadable")
	id, err := s.m.pg.SaveMCP(&db.MCPServer{Name: name, Transport: "stdio", Command: "npx", Env: envJSON(t, map[string]string{"FAKE_TOKEN": token})})
	if err != nil {
		t.Fatal(err)
	}
	before := storedMCPEnvText(t, s, id)

	other := mcpSecretsFixture(t, 1) // the same database, another master key
	body := listMCPResponse(t, other)
	var list struct{ Servers []db.MCPServer }
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	var listed *db.MCPServer
	for i := range list.Servers {
		if list.Servers[i].ID == id {
			listed = &list.Servers[i]
		}
	}
	if listed == nil || !listed.EnvUnreadable || strings.Contains(body, secretbox.Prefix) {
		t.Fatalf("the unreadable server is not reported, or the response carries the ciphertext: %+v", listed)
	}

	listed.Enabled = true
	if w := saveMCPRequest(t, other, listed); w.Code != 200 {
		t.Fatalf("switch on: %d %s", w.Code, w.Body)
	}
	if after := storedMCPEnvText(t, s, id); after != before {
		t.Fatal("switching an unreadable server on replaced its stored env")
	}
	listed.Command = "uvx"
	if w := saveMCPRequest(t, other, listed); w.Code != 400 {
		t.Fatalf("command changed without the values: %d %s; want 400", w.Code, w.Body)
	}
	if after := storedMCPEnvText(t, s, id); after != before {
		t.Fatal("a refused update replaced the stored env")
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/mcp/"+strconv.FormatInt(id, 10)+"/refresh", nil)
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	other.pgRefreshMCP(w, req)
	if w.Code == 200 || !strings.Contains(w.Body.String(), errMCPEnvUnreadable) {
		t.Fatalf("refresh of an unreadable server: %d %s; want the reason", w.Code, w.Body)
	}

	// The old key back: the value is there again.
	if got := mcpRowByID(t, s, id); got.EnvUnreadable || mcpEnvOf(t, got.Env)["FAKE_TOKEN"] != token {
		t.Fatal("with the old key the stored env does not read again")
	}
}

// The child process of a stdio MCP server gets the plaintext values, not the stored ciphertext.
func TestMCPChildGetsDecryptedEnv(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	const name = "t-mcp-child-env"
	_, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })
	token := fixtureFakeValue("child-db")
	id, err := s.m.pg.SaveMCP(fakeMCPServer(t, name, token))
	if err != nil {
		t.Fatal(err)
	}
	if stored := storedMCPEnvText(t, s, id); strings.Contains(stored, token) {
		t.Fatal("the stored env is plaintext; the test would prove nothing")
	}
	if got := seenByChild(t, mcpRowByID(t, s, id)); got != token {
		t.Fatalf("the child saw %q, want the plaintext %q", got, token)
	}
}

// The ScopeSentry data source keeps its API key in mcp_servers.env: a new URL without the key is refused.
func TestScopeSentryURLChangeNeedsTheKeyAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		current     *db.MCPServer
		url, apiKey string
		wantBlocked bool
	}{
		"same url":              {&db.MCPServer{URL: "https://example.com/mcp", Env: json.RawMessage(`{"X-API-Key":"fake-key"}`)}, "https://example.com/mcp", "", false},
		"new url, no key":       {&db.MCPServer{URL: "https://example.com/mcp", Env: json.RawMessage(`{"X-API-Key":"fake-key"}`)}, "https://example.net/mcp", "", true},
		"new url, key entered":  {&db.MCPServer{URL: "https://example.com/mcp", Env: json.RawMessage(`{"X-API-Key":"fake-key"}`)}, "https://example.net/mcp", "fake-new", false},
		"first url, no key set": {&db.MCPServer{Env: json.RawMessage(`{"X-API-Key":""}`)}, "https://example.net/mcp", "", false},
		"unreadable, new url":   {&db.MCPServer{URL: "https://example.com/mcp", Env: json.RawMessage(`{}`), EnvUnreadable: true}, "https://example.net/mcp", "", true},
		"no url sent":           {&db.MCPServer{URL: "https://example.com/mcp", Env: json.RawMessage(`{"X-API-Key":"fake-key"}`)}, "", "", false},
	} {
		if got := scopeSentryURLChangeBlocked(tc.current, tc.url, tc.apiKey); got != tc.wantBlocked {
			t.Errorf("%s: blocked = %v, want %v", name, got, tc.wantBlocked)
		}
	}
}

// keepMCPRowAsItWas puts the seeded row back after the test: the package's tests share the database.
func keepMCPRowAsItWas(t *testing.T, s *Server, name string) int64 {
	t.Helper()
	var (
		id                int64
		url               sql.NullString
		env, args         string
		enabled, insecure bool
	)
	if err := s.m.pg.QueryRow(`SELECT id, url, env::text, args::text, enabled, insecure FROM mcp_servers WHERE name=$1`, name).
		Scan(&id, &url, &env, &args, &enabled, &insecure); err != nil {
		t.Fatalf("the seeded MCP server %s: %v", name, err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE mcp_servers SET url=$2, env=$3::jsonb, args=$4::jsonb, enabled=$5, insecure=$6 WHERE id=$1`,
			id, url, env, args, enabled, insecure)
	})
	return id
}

func scopeSentryDatasourceRequest(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.syncSSDatasource(w, httptest.NewRequest("POST", "/api/sync/scopesentry/datasource", strings.NewReader(body)))
	return w
}

// The handler itself refuses a new URL without the API key, and nothing changes.
// The URLs are never dialed: the server stays disabled and the request is refused first.
func TestScopeSentryDatasourceRefusesNewURLWithoutTheKey(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	id := keepMCPRowAsItWas(t, s, scopeSentryMCPName)
	key := fixtureFakeValue("ss-key")
	m := mcpRowByID(t, s, id)
	m.URL, m.Env, m.Enabled = "http://127.0.0.1:9/fake-mcp", envJSON(t, map[string]string{"X-API-Key": key}), false
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	before := storedMCPEnvText(t, s, id)

	w := scopeSentryDatasourceRequest(t, s, `{"url":"http://127.0.0.1:9/other-fake-mcp"}`)
	if w.Code != 400 || strings.Contains(w.Body.String(), key) {
		t.Fatalf("a new URL without the key: %d %s; want 400 without the key", w.Code, w.Body)
	}
	if after := storedMCPEnvText(t, s, id); after != before {
		t.Fatal("a refused update changed the stored API key")
	}
	if got := mcpRowByID(t, s, id); got.URL != "http://127.0.0.1:9/fake-mcp" {
		t.Fatalf("a refused update changed the URL to %s", got.URL)
	}
}

// With an API key this process cannot decrypt, a request without a key (the page
// creating its placeholder sends an empty body) leaves the switch and the key alone:
// with the old jwt.key back, the data source works as before.
func TestScopeSentryDatasourceKeepsTheSwitchWhenTheKeyIsUnreadable(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	id := keepMCPRowAsItWas(t, s, scopeSentryMCPName)
	key := fixtureFakeValue("ss-unreadable")
	m := mcpRowByID(t, s, id)
	m.URL, m.Env, m.Enabled = "http://127.0.0.1:9/fake-mcp", envJSON(t, map[string]string{"X-API-Key": key}), true
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	before := storedMCPEnvText(t, s, id)

	other := mcpSecretsFixture(t, 1) // the same database, another master key
	for _, body := range []string{``, `{}`, `{"url":"http://127.0.0.1:9/fake-mcp"}`} {
		if w := scopeSentryDatasourceRequest(t, other, body); w.Code != 200 {
			t.Fatalf("body %q: %d %s", body, w.Code, w.Body)
		}
		if after := storedMCPEnvText(t, s, id); after != before {
			t.Fatalf("body %q replaced the stored API key", body)
		}
		if got := mcpRowByID(t, s, id); !got.Enabled || mcpEnvOf(t, got.Env)["X-API-Key"] != key {
			t.Fatalf("body %q: enabled = %v; the data source no longer works with the old key", body, got.Enabled)
		}
	}
}

// Syncing the browser MCP when nothing changes does not save it: each save seals
// the env anew under the key of the process that saves, and a server started with
// a throwaway key (a test) must not seal a shared row.
func TestBrowserMCPProxySyncLeavesAnUnchangedRowAlone(t *testing.T) {
	s := mcpSecretsFixture(t, 0)
	id := keepMCPRowAsItWas(t, s, browserMCPName)
	value := fixtureFakeValue("browser")
	m := mcpRowByID(t, s, id)
	m.Args = json.RawMessage(`["@playwright/mcp","--headless"]`)
	m.Env = envJSON(t, map[string]string{"FAKE_BROWSER_TOKEN": value})
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	before := storedMCPEnvText(t, s, id)

	s.m.syncBrowserMCPProxy() // capture is off and no proxy is set: nothing to change
	if after := storedMCPEnvText(t, s, id); after != before {
		t.Fatal("a sync with nothing to change saved the browser MCP again")
	}

	// A stale proxy argument is still removed, and the env is kept.
	m = mcpRowByID(t, s, id)
	m.Args = json.RawMessage(`["@playwright/mcp","--headless","--proxy-server","http://127.0.0.1:9"]`)
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatal(err)
	}
	s.m.syncBrowserMCPProxy()
	got := mcpRowByID(t, s, id)
	if strings.Contains(string(got.Args), "--proxy-server") || mcpEnvOf(t, got.Env)["FAKE_BROWSER_TOKEN"] != value {
		t.Fatalf("the sync did not remove the stale proxy argument or lost the env: args = %s", got.Args)
	}
}
