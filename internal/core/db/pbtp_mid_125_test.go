package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"math"
	"math/rand/v2"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

func pbtp125HasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

func pbtp125AssertJapaneseUIError(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected non-nil error", label)
	}
	localetest.Assert(t, label, err.Error())
	if !pbtp125HasKana(err.Error()) {
		t.Fatalf("%s: missing kana in UI error: %q", label, err.Error())
	}
}

func pbtp125RandASCII(rng *rand.Rand, n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:"
	b := make([]byte, n)
	for i := range b {
		b[i] = alpha[rng.IntN(len(alpha))]
	}
	return string(b)
}

// Fake sql/driver returning 0 rows affected on every Exec to exercise NotFound UI error paths without PostgreSQL.
type pbtp125ZeroRowsConnector struct{}

func (pbtp125ZeroRowsConnector) Connect(context.Context) (driver.Conn, error) {
	return pbtp125ZeroRowsConn{}, nil
}
func (pbtp125ZeroRowsConnector) Driver() driver.Driver { return pbtp125ZeroRowsDriver{} }

type pbtp125ZeroRowsDriver struct{}

func (pbtp125ZeroRowsDriver) Open(string) (driver.Conn, error) { return nil, io.EOF }

type pbtp125ZeroRowsConn struct{}

func (pbtp125ZeroRowsConn) Prepare(string) (driver.Stmt, error) { return nil, io.EOF }
func (pbtp125ZeroRowsConn) Close() error                        { return nil }
func (pbtp125ZeroRowsConn) Begin() (driver.Tx, error)           { return nil, io.EOF }
func (pbtp125ZeroRowsConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}

// #125: 画面にだけ出る db パッケージの検証エラー・NotFound エラー・定数エラーは、
// どの不正入力で起こしても、かなを含み、ハングルや簡体字だけの字を含まない。
func TestPBTPMid125DBUIErrorsAlwaysLocalized(t *testing.T) {
	rng := rand.New(rand.NewPCG(12501, 12502))
	ctx := context.Background()

	// Sentinel errors.
	for name, err := range map[string]error{
		"ErrInvalidChatMentionCursor":      ErrInvalidChatMentionCursor,
		"ErrInterceptTaskDeleted":          ErrInterceptTaskDeleted,
		"ErrInterceptSessionDeleted":       ErrInterceptSessionDeleted,
		"ErrInterceptExecutionUnavailable": ErrInterceptExecutionUnavailable,
		"ErrNotificationChannelNotFound":   ErrNotificationChannelNotFound,
		"ErrSideBusy":                      ErrSideBusy,
		"ErrSideParentGone":                ErrSideParentGone,
	} {
		pbtp125AssertJapaneseUIError(t, name, err)
	}

	// Pre-DB validation errors with randomized invalid inputs.
	dNoDB := &DB{}
	for trial := range 60 {
		badKind := pbtp125RandASCII(rng, 1+rng.IntN(20))
		if ValidChatMentionKind(badKind) {
			badKind += "_invalid"
		}
		_, err := dNoDB.SearchChatMentionsPage(ctx, badKind, pbtp125RandASCII(rng, rng.IntN(16)), "")
		pbtp125AssertJapaneseUIError(t, "SearchChatMentionsPage(invalid kind)", err)

		// Invalid cursors with empty/valid kind must return localized ErrInvalidChatMentionCursor.
		badCursor := pbtp125RandASCII(rng, 1+rng.IntN(32))
		_, err = dNoDB.SearchChatMentionsPage(ctx, "", "", badCursor)
		pbtp125AssertJapaneseUIError(t, "SearchChatMentionsPage(invalid cursor)", err)

		var negRate int
		switch trial % 4 {
		case 0:
			negRate = -1
		case 1:
			negRate = -(1 + rng.IntN(1_000_000))
		case 2:
			negRate = math.MinInt32
		default:
			negRate = math.MinInt
		}
		_, err = dNoDB.SaveNotificationChannel(ctx, &NotificationChannel{RatePerMin: negRate})
		pbtp125AssertJapaneseUIError(t, "SaveNotificationChannel(negative rate)", err)

		badRole := pbtp125RandASCII(rng, 1+rng.IntN(16))
		if ValidTrafficRole(badRole) {
			badRole += "_x"
		}
		err = dNoDB.EditFindingTraffic(ctx, int64(1+rng.IntN(1000)), int64(1+rng.IntN(1000)), 1, &badRole, nil, false, nil)
		pbtp125AssertJapaneseUIError(t, "EditFindingTraffic(invalid role)", err)
	}

	// NotFound errors exercised via 0-rows-affected fake SQL driver (no PostgreSQL required).
	sqlDB := sql.OpenDB(pbtp125ZeroRowsConnector{})
	t.Cleanup(func() { _ = sqlDB.Close() })
	dFake := &DB{DB: sqlDB}
	es := dFake.Exploration(1)
	for range 30 {
		id := int64(1) + rng.Int64N(1<<50)
		pbtp125AssertJapaneseUIError(t, "UpdateGoalPayload", es.UpdateGoalPayload(id, pbtp125RandASCII(rng, 8), ""))
		pbtp125AssertJapaneseUIError(t, "DeleteGoal", es.DeleteGoal(id))
		pbtp125AssertJapaneseUIError(t, "UpdateConstraint", es.UpdateConstraint(id, "allow", pbtp125RandASCII(rng, 8)))
		pbtp125AssertJapaneseUIError(t, "DeleteConstraint", es.DeleteConstraint(id))
		pbtp125AssertJapaneseUIError(t, "RetryNotificationDelivery", dFake.RetryNotificationDelivery(ctx, id))
	}
}
