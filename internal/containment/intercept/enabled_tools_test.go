package intercept

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

type fakeSettingsConnector struct {
	settings map[string]string
}

func (c *fakeSettingsConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeSettingsConn{settings: c.settings}, nil
}

func (c *fakeSettingsConnector) Driver() driver.Driver { return nil }

type fakeSettingsConn struct {
	settings map[string]string
}

func (c *fakeSettingsConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *fakeSettingsConn) Close() error                        { return nil }
func (c *fakeSettingsConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c *fakeSettingsConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM settings") {
		key, _ := args[0].Value.(string)
		val, ok := c.settings[key]
		if !ok {
			return &fakeSettingsRows{cols: []string{"value"}}, nil
		}
		return &fakeSettingsRows{
			cols: []string{"value"},
			rows: [][]driver.Value{{val}},
		}, nil
	}
	if strings.Contains(query, "FROM intercept_rules") {
		return &fakeSettingsRows{
			cols: []string{"id", "name", "match_target", "match_type", "pattern", "action", "message", "priority", "enabled", "timeout_enabled", "timeout_seconds", "timeout_action", "created_at", "updated_at"},
		}, nil
	}
	return nil, driver.ErrSkip
}

type fakeSettingsRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeSettingsRows) Columns() []string { return r.cols }
func (r *fakeSettingsRows) Close() error      { return nil }
func (r *fakeSettingsRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func newFakeInterceptDB(t *testing.T, settings map[string]string) *db.DB {
	t.Helper()
	sqlDB := sql.OpenDB(&fakeSettingsConnector{settings: settings})
	t.Cleanup(func() { sqlDB.Close() })
	return &db.DB{DB: sqlDB}
}

func TestGetEnabledToolsCorruptJSONFallsBackToDefaults(t *testing.T) {
	for _, corrupt := range []string{"{not json", "", "123", `{"tools":["Bash"]}`} {
		t.Run("corrupt="+corrupt, func(t *testing.T) {
			d := newFakeInterceptDB(t, map[string]string{
				"intercept_enabled_tools": corrupt,
			})
			ic := New(d)

			got, err := ic.GetEnabledTools()
			if err != nil {
				t.Fatalf("GetEnabledTools() error = %v", err)
			}
			if !slices.Equal(got, defaultEnabledTools) {
				t.Fatalf("GetEnabledTools() = %v, want %v", got, defaultEnabledTools)
			}

			// Mutating the returned slice must not corrupt defaultEnabledTools.
			got[0] = "MUTATED"
			again, err := ic.GetEnabledTools()
			if err != nil {
				t.Fatalf("second GetEnabledTools() error = %v", err)
			}
			if !slices.Equal(again, defaultEnabledTools) {
				t.Fatalf("mutating returned slice affected defaults: got %v, want %v", again, defaultEnabledTools)
			}

			// Consistency with loadLocked / IsToolEnabled.
			for _, name := range defaultEnabledTools {
				if !ic.IsToolEnabled(name) {
					t.Errorf("IsToolEnabled(%q) = false, want true", name)
				}
			}
			if ic.IsToolEnabled("Read") {
				t.Errorf("IsToolEnabled(%q) = true, want false", "Read")
			}
		})
	}
}

func TestGetEnabledToolsUnsetAndValidJSON(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		ic := New(newFakeInterceptDB(t, map[string]string{}))
		got, err := ic.GetEnabledTools()
		if err != nil {
			t.Fatalf("GetEnabledTools() error = %v", err)
		}
		if !slices.Equal(got, defaultEnabledTools) {
			t.Fatalf("GetEnabledTools() = %v, want %v", got, defaultEnabledTools)
		}
	})

	t.Run("valid list", func(t *testing.T) {
		ic := New(newFakeInterceptDB(t, map[string]string{
			"intercept_enabled_tools": `["Bash","Write"]`,
		}))
		got, err := ic.GetEnabledTools()
		if err != nil {
			t.Fatalf("GetEnabledTools() error = %v", err)
		}
		if !slices.Equal(got, []string{"Bash", "Write"}) {
			t.Fatalf("GetEnabledTools() = %v, want [Bash Write]", got)
		}
	})

	t.Run("valid empty list", func(t *testing.T) {
		ic := New(newFakeInterceptDB(t, map[string]string{
			"intercept_enabled_tools": `[]`,
		}))
		got, err := ic.GetEnabledTools()
		if err != nil {
			t.Fatalf("GetEnabledTools() error = %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("GetEnabledTools() = %v, want empty", got)
		}
	})
}
