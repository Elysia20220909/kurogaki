package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJudgmentRequiresAuthentication(t *testing.T) {
	s := &Server{}
	handler := s.requireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unauthenticated judgment request reached handler") }))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		r := httptest.NewRequest(method, "/api/llm/profiles/1/judgment", nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s received %d", method, w.Code)
		}
	}
}
