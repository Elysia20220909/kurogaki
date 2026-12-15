package server

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func pbtp18SignJWT(t *testing.T, key []byte, exp time.Time) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "Liminwall",
		ExpiresAt: jwt.NewNumericDate(exp),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// PR #18 (05631c5): Across all 4 SSE endpoints and all combinations of token
// placement (Cookie, Authorization: Bearer, ?token= query, missing) and
// validity, authentication succeeds ONLY when a valid token is supplied via
// Cookie or Authorization: Bearer (with Bearer taking precedence when present).
// A token placed only in the URL query string is ALWAYS rejected with 401.
func TestPBTP18EventStreamAuthMatrix(t *testing.T) {
	rng := rand.New(rand.NewPCG(18056, 18057))
	key := []byte("pbtp18-sse-signing-key-0123456789")
	wrongKey := []byte("pbtp18-wrong-signing-key-9876543210")

	validTok := pbtp18SignJWT(t, key, time.Now().Add(time.Hour))
	expiredTok := pbtp18SignJWT(t, key, time.Now().Add(-time.Hour))
	wrongSigTok := pbtp18SignJWT(t, wrongKey, time.Now().Add(time.Hour))
	garbageTok := "not-a-valid-jwt"

	s := &Server{jwtKey: key}
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
	}))

	type tokKind int
	const (
		tokNone tokKind = iota
		tokValid
		tokExpired
		tokWrongSig
		tokGarbage
	)
	tokValue := func(k tokKind) string {
		switch k {
		case tokValid:
			return validTok
		case tokExpired:
			return expiredTok
		case tokWrongSig:
			return wrongSigTok
		case tokGarbage:
			return garbageTok
		default:
			return ""
		}
	}

	allKinds := []tokKind{tokNone, tokValid, tokExpired, tokWrongSig, tokGarbage}

	check := func(label, path string, cookieKind, bearerKind, queryKind tokKind, nonBearerAuth bool) {
		t.Helper()
		q := url.Values{}
		if rng.IntN(2) == 0 {
			q.Set("since", fmt.Sprintf("%d", rng.IntN(500)))
		}
		if queryKind != tokNone {
			q.Set("token", tokValue(queryKind))
		}
		target := path
		if enc := q.Encode(); enc != "" {
			target += "?" + enc
		}

		req := httptest.NewRequest(http.MethodGet, target, nil)
		if cookieKind != tokNone {
			req.AddCookie(&http.Cookie{Name: "liminwall_token", Value: tokValue(cookieKind)})
		}
		if bearerKind != tokNone {
			req.Header.Set("Authorization", "Bearer "+tokValue(bearerKind))
		} else if nonBearerAuth {
			req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		}

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		var wantOK bool
		if bearerKind != tokNone {
			wantOK = bearerKind == tokValid
		} else {
			wantOK = cookieKind == tokValid
		}
		wantStatus := http.StatusUnauthorized
		if wantOK {
			wantStatus = http.StatusOK
		}
		if w.Code != wantStatus {
			t.Fatalf("%s path=%s cookie=%d bearer=%d query=%d nonBearer=%v: got %d, want %d",
				label, path, cookieKind, bearerKind, queryKind, nonBearerAuth, w.Code, wantStatus)
		}
		if cookieKind != tokValid && bearerKind != tokValid && queryKind == tokValid && w.Code != http.StatusUnauthorized {
			t.Fatalf("%s path=%s: query-only valid token was accepted (%d)", label, path, w.Code)
		}
	}

	// Exhaustive 4 paths x 5 x 5 x 5 = 500 combinations.
	for _, path := range []string{
		"/api/logs/stream",
		"/api/update/stream",
		"/api/exploration/activity/stream",
		fmt.Sprintf("/api/side-questions/sq-%x/events", rng.Uint32()),
	} {
		for _, ck := range allKinds {
			for _, bk := range allKinds {
				for _, qk := range allKinds {
					check("matrix", path, ck, bk, qk, false)
				}
			}
		}
	}

	// Additional randomized trials with varied side-question IDs and non-Bearer Authorization headers.
	for trial := range 100 {
		paths := []string{
			"/api/logs/stream",
			"/api/update/stream",
			"/api/exploration/activity/stream",
			fmt.Sprintf("/api/side-questions/sq-%x/events", rng.Uint32()),
		}
		path := paths[rng.IntN(len(paths))]
		ck := allKinds[rng.IntN(len(allKinds))]
		bk := allKinds[rng.IntN(len(allKinds))]
		qk := allKinds[rng.IntN(len(allKinds))]
		check(fmt.Sprintf("rand-%d", trial), path, ck, bk, qk, rng.IntN(2) == 0)
	}
}
