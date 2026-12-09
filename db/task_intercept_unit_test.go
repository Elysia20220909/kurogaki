package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
)

type fakeToggleConnector struct {
	rowsAffected int64
}

func (c fakeToggleConnector) Connect(context.Context) (driver.Conn, error) {
	return fakeToggleConn{rowsAffected: c.rowsAffected}, nil
}

func (c fakeToggleConnector) Driver() driver.Driver { return nil }

type fakeToggleConn struct {
	rowsAffected int64
}

func (c fakeToggleConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c fakeToggleConn) Close() error                        { return nil }
func (c fakeToggleConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c fakeToggleConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(c.rowsAffected), nil
}

func TestToggleTaskInterceptRuleRowsAffected(t *testing.T) {
	t.Run("missing rule returns sql.ErrNoRows", func(t *testing.T) {
		sqlDB := sql.OpenDB(fakeToggleConnector{rowsAffected: 0})
		t.Cleanup(func() { sqlDB.Close() })
		d := &DB{DB: sqlDB}

		for _, enabled := range []bool{false, true} {
			err := d.Assets().ToggleTaskInterceptRule(1, 999, enabled)
			if !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("ToggleTaskInterceptRule(1, 999, %v) = %v, want sql.ErrNoRows", enabled, err)
			}
		}
	})

	t.Run("existing rule returns nil", func(t *testing.T) {
		sqlDB := sql.OpenDB(fakeToggleConnector{rowsAffected: 1})
		t.Cleanup(func() { sqlDB.Close() })
		d := &DB{DB: sqlDB}

		for _, enabled := range []bool{false, true} {
			if err := d.Assets().ToggleTaskInterceptRule(1, 10, enabled); err != nil {
				t.Errorf("ToggleTaskInterceptRule(1, 10, %v) = %v, want nil", enabled, err)
			}
		}
	})
}
