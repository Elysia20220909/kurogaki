package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

// pbtp18SettingsStore is an atomic in-memory PostgreSQL settings table stub
// implementing database/sql/driver so concurrent /api/auth/init can be tested
// without an external PostgreSQL server.
type pbtp18SettingsStore struct {
	mu   sync.Mutex
	rows map[string]string
}

func (st *pbtp18SettingsStore) openSQLDB() *sql.DB {
	return sql.OpenDB(&pbtp18Connector{st: st})
}

type pbtp18Connector struct{ st *pbtp18SettingsStore }

func (c *pbtp18Connector) Connect(context.Context) (driver.Conn, error) {
	return &pbtp18Conn{st: c.st}, nil
}
func (c *pbtp18Connector) Driver() driver.Driver { return pbtp18Driver{} }

type pbtp18Driver struct{}

func (pbtp18Driver) Open(string) (driver.Conn, error) { return nil, fmt.Errorf("use OpenDB") }

type pbtp18Conn struct{ st *pbtp18SettingsStore }

func (c *pbtp18Conn) Prepare(string) (driver.Stmt, error) { return nil, fmt.Errorf("unsupported") }
func (c *pbtp18Conn) Close() error                        { return nil }
func (c *pbtp18Conn) Begin() (driver.Tx, error)           { return pbtp18Tx{}, nil }

type pbtp18Tx struct{}

func (pbtp18Tx) Commit() error   { return nil }
func (pbtp18Tx) Rollback() error { return nil }

func (c *pbtp18Conn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "FROM settings") {
		return &pbtp18Rows{}, nil
	}
	key, _ := args[0].Value.(string)
	c.st.mu.Lock()
	val, ok := c.st.rows[key]
	c.st.mu.Unlock()
	if !ok {
		return &pbtp18Rows{}, nil
	}
	return &pbtp18Rows{vals: []string{val}}, nil
}

func (c *pbtp18Conn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if !strings.Contains(query, "INTO settings") {
		return driver.RowsAffected(0), nil
	}
	key, _ := args[0].Value.(string)
	val, _ := args[1].Value.(string)
	conditional := strings.Contains(query, "WHERE settings.value = ''")

	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if conditional {
		if cur, ok := c.st.rows[key]; ok && cur != "" {
			return driver.RowsAffected(0), nil
		}
		c.st.rows[key] = val
		return driver.RowsAffected(1), nil
	}
	c.st.rows[key] = val
	return driver.RowsAffected(1), nil
}

type pbtp18Rows struct {
	vals []string
	idx  int
}

func (r *pbtp18Rows) Columns() []string { return []string{"value"} }
func (r *pbtp18Rows) Close() error      { return nil }
func (r *pbtp18Rows) Next(dest []driver.Value) error {
	if r.idx >= len(r.vals) {
		return io.EOF
	}
	dest[0] = r.vals[r.idx]
	r.idx++
	return nil
}

func pbtp18RandPassword(rng *rand.Rand) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_!@"
	n := 10 + rng.IntN(20)
	var b strings.Builder
	for range n {
		b.WriteByte(alpha[rng.IntN(len(alpha))])
	}
	return b.String()
}

// PR #18 (ccf3863): Sending N concurrent /api/auth/init requests with distinct
// passwords must yield HTTP 200 + valid JWT for exactly one caller, and the
// stored password hash must match that winning password (and reject all losers).
func TestPBTP18AuthInitConcurrentSingleWinner(t *testing.T) {
	rng := rand.New(rand.NewPCG(18001, 18002))
	setupTok := "pbtp18-setup-token-0123456789abcdef"

	for trial := range 10 {
		seedEmpty := trial%2 == 1
		n := 2 + rng.IntN(5) // 2..6 concurrent callers

		st := &pbtp18SettingsStore{rows: map[string]string{}}
		if seedEmpty {
			st.rows[authPassKey] = ""
		}
		sqlDB := st.openSQLDB()
		t.Cleanup(func() { _ = sqlDB.Close() })

		s := &Server{
			m:          &Manager{pg: &db.DB{DB: sqlDB}},
			jwtKey:     []byte(fmt.Sprintf("pbtp18-jwt-key-trial-%02d-0123456789", trial)),
			setupToken: setupTok,
		}
		handler := s.Handler()

		passwords := make([]string, n)
		seen := map[string]bool{}
		for i := range n {
			for {
				p := pbtp18RandPassword(rng)
				if !seen[p] {
					seen[p] = true
					passwords[i] = p
					break
				}
			}
		}

		type outcome struct {
			password string
			code     int
			token    string
			body     string
		}
		results := make(chan outcome, n)
		start := make(chan struct{})
		for _, pw := range passwords {
			go func(password string) {
				<-start
				payload, _ := json.Marshal(map[string]string{
					"password":    password,
					"setup_token": setupTok,
				})
				req := httptest.NewRequest(http.MethodPost, "/api/auth/init", strings.NewReader(string(payload)))
				req.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				var resp struct {
					Token string `json:"token"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &resp)
				results <- outcome{password: password, code: w.Code, token: resp.Token, body: w.Body.String()}
			}(pw)
		}
		close(start)

		var winners []outcome
		var losers []outcome
		for range n {
			res := <-results
			switch res.code {
			case http.StatusOK:
				winners = append(winners, res)
			case http.StatusForbidden:
				losers = append(losers, res)
			default:
				t.Fatalf("trial %d (n=%d, seedEmpty=%v): unexpected init status %d: %s",
					trial, n, seedEmpty, res.code, res.body)
			}
		}

		if len(winners) != 1 {
			t.Fatalf("trial %d (n=%d, seedEmpty=%v): winners=%d, want 1", trial, n, seedEmpty, len(winners))
		}
		winner := winners[0]
		if winner.token == "" {
			t.Fatalf("trial %d: winner received empty JWT", trial)
		}
		if _, ok := parseSessionJWT(winner.token, s.jwtKey); !ok {
			t.Fatalf("trial %d: winner JWT failed verification", trial)
		}

		// Verify the stored hash matches the winner's password via /api/auth/login.
		loginReq := func(pw string, ipIdx int) int {
			body, _ := json.Marshal(map[string]string{"username": "Liminwall", "password": pw})
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(string(body)))
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:12345", ipIdx+1)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			return w.Code
		}
		if code := loginReq(winner.password, 0); code != http.StatusOK {
			t.Fatalf("trial %d: login with winner password got %d, want 200", trial, code)
		}
		for i, loser := range losers {
			if loser.token != "" {
				t.Fatalf("trial %d: loser got non-empty token", trial)
			}
			if code := loginReq(loser.password, i+1); code != http.StatusUnauthorized {
				t.Fatalf("trial %d: login with loser password got %d, want 401", trial, code)
			}
		}
	}
}
