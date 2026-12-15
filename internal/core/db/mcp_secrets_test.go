package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// RFC 0006, third stage: mcp_servers.env at rest. The fixtures are built at run
// time and are not credentials.

// fixtureMCPEnv returns an env whose name and value both carry tag.
func fixtureMCPEnv(tag string) (raw json.RawMessage, name, value string) {
	name = "FAKE_" + strings.ToUpper(tag) + "_TOKEN"
	value = "fake-" + tag + "-word"
	raw, _ = json.Marshal(map[string]string{name: value})
	return raw, name, value
}

func mcpEnvDB(t *testing.T, first byte) *DB {
	t.Helper()
	d := &DB{}
	d.SetMCPEnvBox(fixtureBoxFor(t, first, MCPEnvPurpose))
	return d
}

func TestMCPEnvIsSealedAndReadsBack(t *testing.T) {
	d := mcpEnvDB(t, 0)
	raw, name, value := fixtureMCPEnv("round")
	stored, err := d.sealMCPEnv(7, raw)
	if err != nil {
		t.Fatalf("sealMCPEnv: %v", err)
	}
	// The column is JSONB: the stored form must still be a JSON object.
	var envelope map[string]string
	if err := json.Unmarshal([]byte(stored), &envelope); err != nil || len(envelope) != 1 || !secretbox.IsSealed(envelope[sealedConfigKey]) {
		t.Fatalf("the stored form is not a one-key JSON envelope around a sealed value: %v", err)
	}
	// The names are sealed too: at rest, a name such as OPENAI_API_KEY tells which service the value opens.
	if strings.Contains(stored, value) || strings.Contains(stored, name) {
		t.Fatal("the stored form contains a value or a name")
	}
	m := MCPServer{ID: 7, Env: json.RawMessage(stored)}
	d.openMCPEnv(&m)
	if m.EnvUnreadable || !sameJSON(t, m.Env, raw) {
		t.Fatalf("read back: unreadable = %v, env matches = %v; want false, true", m.EnvUnreadable, sameJSON(t, m.Env, raw))
	}
}

func TestMCPEnvBoundToItsRow(t *testing.T) {
	d := mcpEnvDB(t, 0)
	raw, _, _ := fixtureMCPEnv("row")
	stored, err := d.sealMCPEnv(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	m := MCPServer{ID: 8, Env: json.RawMessage(stored)}
	d.openMCPEnv(&m)
	if !m.EnvUnreadable || string(m.Env) != `{}` {
		t.Fatalf("an env sealed for row 7 was read in row 8: unreadable = %v, env = %s; want true, {}", m.EnvUnreadable, m.Env)
	}
}

// An env sealed for an MCP server does not open as a notification channel config, nor the other way round.
func TestMCPEnvDoesNotOpenUnderAnotherPurpose(t *testing.T) {
	raw, _, _ := fixtureMCPEnv("purpose")
	channelSealed, err := channelDB(t, 0).sealChannelConfig(7, raw)
	if err != nil {
		t.Fatal(err)
	}
	m := MCPServer{ID: 7, Env: json.RawMessage(channelSealed)}
	mcpEnvDB(t, 0).openMCPEnv(&m)
	if !m.EnvUnreadable {
		t.Fatal("a notification channel config opened as an MCP server env")
	}
}

// The master key was replaced or lost: the server has an empty env and says so.
// The envelope is never handed on as if it were the env.
func TestMCPEnvUnreadableWithOtherOrMissingMasterKey(t *testing.T) {
	writer := mcpEnvDB(t, 0)
	raw, _, _ := fixtureMCPEnv("lost")
	for name, reader := range map[string]*DB{"other master key": mcpEnvDB(t, 1), "no box": {}} {
		stored, err := writer.sealMCPEnv(7, raw)
		if err != nil {
			t.Fatal(err)
		}
		m := MCPServer{ID: 7, Env: json.RawMessage(stored)}
		reader.openMCPEnv(&m)
		if !m.EnvUnreadable || string(m.Env) != `{}` {
			t.Fatalf("%s: unreadable = %v, env = %s; want true, {}", name, m.EnvUnreadable, m.Env)
		}
	}
}

func TestMCPEnvDamagedEnvelopeIsUnreadable(t *testing.T) {
	d := mcpEnvDB(t, 0)
	for _, stored := range []string{
		`{"_sealed":"` + secretbox.Prefix + `"}`,
		`{"_sealed":"` + secretbox.Prefix + `AAAA"}`,
		`{"_sealed":"not sealed"}`,
		`{"_sealed":7}`,
		`{"_sealed":"` + secretbox.Prefix + `AAAA","FAKE_BESIDE":"fake-beside"}`,
	} {
		m := MCPServer{ID: 7, Env: json.RawMessage(stored)}
		d.openMCPEnv(&m)
		if !m.EnvUnreadable || string(m.Env) != `{}` {
			t.Fatalf("damaged envelope %s: unreadable = %v, env = %s; want true, {}", stored, m.EnvUnreadable, m.Env)
		}
	}
	// A sealed value that opens to something other than a JSON object is not an env.
	notObject, err := d.mcpEnvs.Seal([]byte(`"just a string"`), mcpEnvContext(7))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, _ := json.Marshal(map[string]string{sealedConfigKey: notObject})
	m := MCPServer{ID: 7, Env: wrapped}
	d.openMCPEnv(&m)
	if !m.EnvUnreadable || string(m.Env) != `{}` {
		t.Fatal("a sealed value that is not a JSON object was accepted as an env")
	}
}

// A row written before this stage holds the plaintext env and keeps working until it is migrated.
func TestMCPEnvLegacyPlaintextStillReads(t *testing.T) {
	d := mcpEnvDB(t, 0)
	raw, _, _ := fixtureMCPEnv("legacy")
	m := MCPServer{ID: 7, Env: append(json.RawMessage(nil), raw...)}
	d.openMCPEnv(&m)
	if m.EnvUnreadable || !sameJSON(t, m.Env, raw) {
		t.Fatalf("legacy plaintext: unreadable = %v; want false and the same env", m.EnvUnreadable)
	}
	empty := MCPServer{ID: 7, Env: json.RawMessage(`{}`)}
	d.openMCPEnv(&empty)
	if empty.EnvUnreadable || string(empty.Env) != `{}` {
		t.Fatal("an empty env must not be reported as unreadable")
	}
}

func TestSaveMCPRejectsSealedLookingEnv(t *testing.T) {
	// No database behind this DB: the env is rejected before any query.
	defer func() {
		if recover() != nil {
			t.Fatal("SaveMCP went on to the database with a sealed-looking env")
		}
	}()
	for _, id := range []int64{0, 7} {
		_, err := (&DB{}).SaveMCP(&MCPServer{
			ID: id, Name: "t-sealed-looking", Transport: "stdio", Command: "true",
			Env: json.RawMessage(`{"_sealed":"` + secretbox.Prefix + `AAAA"}`),
		})
		if !errors.Is(err, ErrMCPEnvSealed) {
			t.Fatalf("id %d: err = %v, want ErrMCPEnvSealed", id, err)
		}
	}
}

// An env must be a JSON object of names and values. Anything else (a string, an
// array, a number) is refused before any query: sealed, it would never open as an
// env, and the server would ask for values it never had. Absent and null still mean {}.
func TestSaveMCPRejectsEnvThatIsNotAnObject(t *testing.T) {
	for _, env := range []string{`"fake-string"`, `[]`, `["fake-item"]`, `7`, `true`} {
		for _, d := range []*DB{{}, mcpEnvDB(t, 0)} { // no database behind either
			func() {
				defer func() {
					if recover() != nil {
						t.Fatalf("env %s: SaveMCP went on to the database", env)
					}
				}()
				if _, err := d.SaveMCP(&MCPServer{Name: "t-not-object", Transport: "stdio", Command: "true", Env: json.RawMessage(env)}); err == nil {
					t.Fatalf("env %s was accepted", env)
				}
			}()
		}
	}
}

func TestEncryptLegacyMCPEnvsNeedsABox(t *testing.T) {
	if _, err := (&DB{}).EncryptLegacyMCPEnvs(context.Background()); !errors.Is(err, ErrNoMCPEnvBox) {
		t.Fatalf("err = %v, want ErrNoMCPEnvBox", err)
	}
}

// A save of a server whose env does not open keeps the stored env only when it
// brings no env; entering an env replaces it.
func TestKeepsStoredMCPEnvOnlyWithoutANewEnv(t *testing.T) {
	entered, _, _ := fixtureMCPEnv("entered")
	for name, tc := range map[string]struct {
		m    MCPServer
		want bool
	}{
		"unreadable, no env":      {MCPServer{EnvUnreadable: true}, true},
		"unreadable, null env":    {MCPServer{EnvUnreadable: true, Env: json.RawMessage(`null`)}, true},
		"unreadable, empty env":   {MCPServer{EnvUnreadable: true, Env: json.RawMessage(`{}`)}, true},
		"unreadable, env entered": {MCPServer{EnvUnreadable: true, Env: entered}, false},
		"readable, env":           {MCPServer{Env: entered}, false},
		"readable, empty env":     {MCPServer{Env: json.RawMessage(`{}`)}, false},
	} {
		if got := keepsStoredMCPEnv(&tc.m); got != tc.want {
			t.Errorf("%s: keep the stored env = %v, want %v", name, got, tc.want)
		}
	}
}

// ---- PostgreSQL-backed (skipped without a database; CI runs them) ----

func openMCPSecretsDB(t *testing.T) *DB {
	t.Helper()
	d := notifyTestDB(t)
	d.SetMCPEnvBox(fixtureBoxFor(t, 0, MCPEnvPurpose))
	return d
}

func saveSecretMCP(t *testing.T, d *DB, name string, raw json.RawMessage) int64 {
	t.Helper()
	_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	id, err := d.SaveMCP(&MCPServer{Name: name, Transport: "stdio", Command: "true", Env: raw})
	if err != nil {
		t.Fatalf("SaveMCP(%s): %v", name, err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
	return id
}

func storedMCPRow(t *testing.T, d *DB, id int64) (row, env string) {
	t.Helper()
	if err := d.QueryRow(`SELECT row_to_json(m)::text, m.env::text FROM mcp_servers m WHERE id=$1`, id).Scan(&row, &env); err != nil {
		t.Fatalf("read the stored MCP server: %v", err)
	}
	return row, env
}

func isSealedEnvText(env string) bool {
	_, ok := sealedJSONEnvelope(json.RawMessage(env))
	return ok
}

func listedMCP(t *testing.T, d *DB, id int64) *MCPServer {
	t.Helper()
	all, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("ListMCP did not return server %d", id)
	return nil
}

// No column of the row holds a name or a value of the env, on insert and on
// update, and ListMCP hands back the env itself.
func TestSaveMCPStoresOnlyCiphertext(t *testing.T) {
	d := openMCPSecretsDB(t)
	raw, name, value := fixtureMCPEnv("insert")
	id := saveSecretMCP(t, d, "t-secret-mcp-insert", raw)

	row, env := storedMCPRow(t, d, id)
	if strings.Contains(row, name) || strings.Contains(row, value) {
		t.Fatal("the row contains a name or a value of the env after an insert")
	}
	if !isSealedEnvText(env) {
		t.Fatal("env is not a sealed envelope after an insert")
	}
	got := listedMCP(t, d, id)
	if got.EnvUnreadable || !sameJSON(t, got.Env, raw) {
		t.Fatal("ListMCP did not return the env")
	}

	next, nextName, nextValue := fixtureMCPEnv("update")
	got.Env = next
	if _, err := d.SaveMCP(got); err != nil {
		t.Fatal(err)
	}
	row2, env2 := storedMCPRow(t, d, id)
	if strings.Contains(row2, nextName) || strings.Contains(row2, nextValue) || !isSealedEnvText(env2) || env2 == env {
		t.Fatal("env is not freshly sealed after an update")
	}
	if again := listedMCP(t, d, id); again.EnvUnreadable || !sameJSON(t, again.Env, next) {
		t.Fatal("ListMCP did not return the updated env")
	}
	all, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range all {
		if isSealedEnvText(string(m.Env)) {
			t.Fatalf("ListMCP returned the envelope of server %d", m.ID)
		}
	}
}

// A sealed env pasted into another row does not become that row's env.
func TestMCPEnvCopiedToAnotherRowDoesNotOpen(t *testing.T) {
	d := openMCPSecretsDB(t)
	rawA, _, valueA := fixtureMCPEnv("a")
	rawB, _, _ := fixtureMCPEnv("b")
	a := saveSecretMCP(t, d, "t-secret-mcp-a", rawA)
	b := saveSecretMCP(t, d, "t-secret-mcp-b", rawB)
	if _, err := d.Exec(`UPDATE mcp_servers SET env=(SELECT env FROM mcp_servers WHERE id=$1) WHERE id=$2`, a, b); err != nil {
		t.Fatal(err)
	}
	got := listedMCP(t, d, b)
	if !got.EnvUnreadable || string(got.Env) != `{}` || strings.Contains(string(got.Env), valueA) {
		t.Fatalf("row b read row a's env: unreadable = %v, env = %s; want true, {}", got.EnvUnreadable, got.Env)
	}
	if other := listedMCP(t, d, a); other.EnvUnreadable {
		t.Fatal("row a is reported as unreadable")
	}
	// Entering the env again recovers the row.
	got.Env, got.EnvUnreadable = rawB, false
	if _, err := d.SaveMCP(got); err != nil {
		t.Fatal(err)
	}
	if again := listedMCP(t, d, b); again.EnvUnreadable || !sameJSON(t, again.Env, rawB) {
		t.Fatal("entering the env again did not recover the server")
	}
}

// An update that brings no env (enable, disable, rename) must not replace a stored
// env this server cannot open: putting the old jwt.key back still recovers it.
func TestSaveUnreadableMCPKeepsStoredEnv(t *testing.T) {
	d := openMCPSecretsDB(t)
	raw, _, _ := fixtureMCPEnv("keep")
	id := saveSecretMCP(t, d, "t-secret-mcp-keep", raw)
	_, before := storedMCPRow(t, d, id)

	d.SetMCPEnvBox(fixtureBoxFor(t, 1, MCPEnvPurpose)) // jwt.key was replaced
	got := listedMCP(t, d, id)
	if !got.EnvUnreadable {
		t.Fatal("the server should be unreadable")
	}
	got.Enabled = !got.Enabled
	if _, err := d.SaveMCP(got); err != nil {
		t.Fatal(err)
	}
	if _, after := storedMCPRow(t, d, id); after != before {
		t.Fatal("saving an unreadable server replaced its stored env")
	}
	d.SetMCPEnvBox(fixtureBoxFor(t, 0, MCPEnvPurpose)) // the old jwt.key is back
	if back := listedMCP(t, d, id); back.EnvUnreadable || !sameJSON(t, back.Env, raw) || back.Enabled != got.Enabled {
		t.Fatal("with the old key back the server does not read its env again")
	}
}

func TestEncryptLegacyMCPEnvsMigratesOnceAndSurvivesInterruption(t *testing.T) {
	d := openMCPSecretsDB(t)
	ctx := context.Background()
	plain := &DB{DB: d.DB} // no box: writes the way older versions did
	rawA, nameA, valueA := fixtureMCPEnv("miga")
	rawB, _, _ := fixtureMCPEnv("migb")
	rawC, _, _ := fixtureMCPEnv("migc")
	a := saveSecretMCP(t, plain, "t-secret-mcp-mig-a", rawA)
	b := saveSecretMCP(t, plain, "t-secret-mcp-mig-b", rawB)
	c := saveSecretMCP(t, plain, "t-secret-mcp-mig-c", rawC)
	lost := saveSecretMCP(t, plain, "t-secret-mcp-mig-lost", json.RawMessage(`{}`))
	gone, err := mcpEnvDB(t, 9).sealMCPEnv(lost, rawA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE mcp_servers SET env=$1 WHERE id=$2`, gone, lost); err != nil {
		t.Fatal(err)
	}
	if row, _ := storedMCPRow(t, d, a); !strings.Contains(row, valueA) {
		t.Fatal("the fixture row is not plaintext; the test would prove nothing")
	}
	ids := []int64{a, b, c, lost}
	reads := func(id int64, want json.RawMessage) bool {
		got := listedMCP(t, d, id)
		return !got.EnvUnreadable && sameJSON(t, got.Env, want)
	}

	// Interrupted after the first row.
	stop := errors.New("interrupted")
	res, err := d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{afterWrite: func(int64) error { return stop }})
	if !errors.Is(err, stop) || res.Encrypted != 1 {
		t.Fatalf("interrupted run: encrypted = %d, err = %v; want 1 and the interruption", res.Encrypted, err)
	}
	if !reads(a, rawA) || !reads(b, rawB) || !reads(c, rawC) {
		t.Fatal("after the interruption a server no longer reads its env")
	}
	if _, env := storedMCPRow(t, d, a); !isSealedEnvText(env) {
		t.Fatal("after the interruption the first row should be sealed")
	}
	if _, env := storedMCPRow(t, d, b); isSealedEnvText(env) {
		t.Fatal("after the interruption the second row should still be plaintext")
	}

	// The operator saves row b while the next run works on it: not overwritten.
	entered, _, _ := fixtureMCPEnv("entered")
	res, err = d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{beforeWrite: func(id int64) {
		if id == b {
			if _, err := d.Exec(`UPDATE mcp_servers SET env=$1 WHERE id=$2`, string(entered), b); err != nil {
				t.Errorf("simulate the operator's save: %v", err)
			}
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Encrypted != 1 { // only c
		t.Fatalf("second run: encrypted = %d, want 1", res.Encrypted)
	}
	if !reads(b, entered) {
		t.Fatal("the migration overwrote an env saved while it ran")
	}
	if len(res.Unreadable) != 1 || res.Unreadable[0] != "t-secret-mcp-mig-lost" {
		t.Fatalf("unreadable = %v, want [t-secret-mcp-mig-lost]", res.Unreadable)
	}
	if _, env := storedMCPRow(t, d, lost); !sameJSON(t, []byte(env), []byte(gone)) {
		t.Fatal("the migration touched an env it cannot open")
	}

	// A third run seals what the operator entered; a fourth changes nothing.
	if res, err = d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{}); err != nil || res.Encrypted != 1 {
		t.Fatalf("third run: encrypted = %d, err = %v; want 1, nil", res.Encrypted, err)
	}
	before := map[int64]string{}
	for _, id := range ids {
		_, before[id] = storedMCPRow(t, d, id)
	}
	if res, err = d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{}); err != nil || res.Encrypted != 0 {
		t.Fatalf("fourth run: encrypted = %d, err = %v; want 0, nil", res.Encrypted, err)
	}
	for _, id := range ids {
		if _, env := storedMCPRow(t, d, id); env != before[id] {
			t.Fatalf("a run with nothing to do rewrote server %d", id)
		}
	}
	if !reads(a, rawA) || !reads(b, entered) || !reads(c, rawC) {
		t.Fatal("a server does not read its env back after the migration")
	}
	for _, id := range []int64{a, b, c} {
		if row, env := storedMCPRow(t, d, id); !isSealedEnvText(env) || strings.Contains(row, "fake-") || strings.Contains(row, nameA) {
			t.Fatalf("server %d is not sealed after the migration", id)
		}
	}
}

// Rows older versions wrote with an env that is not a JSON object (an agent's
// create_mcp with env null, a string or an array) do not stop the migration: they
// are left as they are and named, and the rows after them are still sealed.
func TestEncryptLegacyMCPEnvsSkipsEnvsThatAreNotObjects(t *testing.T) {
	d := openMCPSecretsDB(t)
	ctx := context.Background()
	insertRaw := func(name, env string) int64 {
		t.Helper()
		_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
		var id int64
		if err := d.QueryRow(`INSERT INTO mcp_servers(name,transport,command,env,enabled) VALUES ($1,'stdio','true',$2::jsonb,false) RETURNING id`, name, env).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", name, err)
		}
		t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, id) })
		return id
	}
	odd := map[int64]string{
		insertRaw("t-secret-mcp-odd-null", `null`):   "t-secret-mcp-odd-null",
		insertRaw("t-secret-mcp-odd-string", `"x"`):  "t-secret-mcp-odd-string",
		insertRaw("t-secret-mcp-odd-array", `["x"]`): "t-secret-mcp-odd-array",
	}
	raw, name, value := fixtureMCPEnv("after")
	plain := &DB{DB: d.DB}
	after := saveSecretMCP(t, plain, "t-secret-mcp-odd-after", raw)
	ids := []int64{after}
	before := map[int64]string{}
	for id := range odd {
		ids = append(ids, id)
		_, before[id] = storedMCPRow(t, d, id)
		if id > after {
			t.Fatal("the odd rows must come before the plaintext row; the test would prove nothing")
		}
	}

	res, err := d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{})
	if err != nil {
		t.Fatalf("the migration stopped at a row whose env is not an object: %v", err)
	}
	if res.Encrypted != 1 {
		t.Fatalf("encrypted = %d, want 1", res.Encrypted)
	}
	if row, env := storedMCPRow(t, d, after); !isSealedEnvText(env) || strings.Contains(row, value) || strings.Contains(row, name) {
		t.Fatal("the plaintext row after the odd rows was not sealed")
	}
	for id, n := range odd {
		if _, env := storedMCPRow(t, d, id); env != before[id] {
			t.Fatalf("the migration rewrote %s", n)
		}
	}
	skipped := strings.Join(res.Skipped, ",")
	for _, n := range odd {
		if !strings.Contains(skipped, n) {
			t.Fatalf("skipped = %v, want it to name %s", res.Skipped, n)
		}
	}
	if res, err = d.encryptLegacyMCPEnvs(ctx, ids, mcpEnvMigrationHooks{}); err != nil || res.Encrypted != 0 || len(res.Skipped) != len(odd) {
		t.Fatalf("second run: encrypted = %d, skipped = %v, err = %v; want 0, the same names, nil", res.Encrypted, res.Skipped, err)
	}
}
