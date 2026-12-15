package server

import (
	"log"
	"net/http"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

func (s *Server) aegisOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.GetAegisOverview(r.Context())
	if err != nil {
		log.Printf("[aegis] overview: %v", err)
		writeErr(w, http.StatusInternalServerError, locale.T("統合状況を読み込めませんでした"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
