package server

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestAuthInitConcurrent(t *testing.T) {
	dsn := os.Getenv("LIMINWALL_AUTH_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("LIMINWALL_AUTH_TEST_PG_DSN is required for the isolated authentication test")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid authentication test database configuration")
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { admin.Close() })
	schema := "liminwall_auth_test_" + strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("create test schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Error(err)
		}
	})

	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = make(map[string]string)
	}
	cfg.RuntimeParams["search_path"] = schema
	store := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { store.Close() })
	store.SetMaxOpenConns(2)
	if _, err := store.ExecContext(t.Context(), `
CREATE TABLE settings (key text PRIMARY KEY, value text NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: &db.DB{DB: store}}, jwtKey: []byte("auth-init-test-key-only"), setupToken: testSetupToken}
	handler := s.Handler()
	initBody := func(password string) string {
		return `{"password":"` + password + `","setup_token":"` + testSetupToken + `"}`
	}
	request := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	for _, initialValue := range []struct {
		name string
		seed bool
	}{{"missing row", false}, {"empty row", true}} {
		t.Run(initialValue.name, func(t *testing.T) {
			if _, err := store.ExecContext(t.Context(), "DELETE FROM settings"); err != nil {
				t.Fatal(err)
			}
			if initialValue.seed {
				if _, err := store.ExecContext(t.Context(), "INSERT INTO settings(key, value) VALUES ($1, '')", authPassKey); err != nil {
					t.Fatal(err)
				}
			}
			type attempt struct {
				password string
				reply    *httptest.ResponseRecorder
			}
			results := make(chan attempt, 2)
			start := make(chan struct{})
			for _, password := range []string{"test-password-one", "test-password-two"} {
				go func() {
					<-start
					results <- attempt{password, request("POST", "/api/auth/init", initBody(password))}
				}()
			}
			close(start)
			first, second := <-results, <-results
			successes := 0
			for _, result := range []attempt{first, second} {
				var body struct{ Token string }
				if err := json.Unmarshal(result.reply.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				login := request("POST", "/api/auth/login", `{"username":"Liminwall","password":"`+result.password+`"}`)
				switch result.reply.Code {
				case http.StatusOK:
					successes++
					if !verifyJWT(body.Token, s.jwtKey) || login.Code != http.StatusOK {
						t.Fatalf("winning initialization: login status %d", login.Code)
					}
				case http.StatusForbidden:
					if body.Token != "" || login.Code != http.StatusUnauthorized {
						t.Fatalf("losing initialization: login status %d", login.Code)
					}
				default:
					t.Fatalf("unexpected initialization status %d", result.reply.Code)
				}
			}
			if successes != 1 {
				t.Fatalf("successful initializations = %d, want 1", successes)
			}
			if w := request("POST", "/api/auth/init", initBody("test-password-three")); w.Code != http.StatusForbidden {
				t.Fatalf("already initialized: got %d", w.Code)
			}
		})
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*httptest.ResponseRecorder{
		request("GET", "/api/auth/status", ""),
		request("POST", "/api/auth/init", initBody("test-password-four")),
	} {
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), `"token":`) {
			t.Fatalf("closed database: got status %d", w.Code)
		}
	}
}
