//go:build !embedui

package server

import (
	"net/http"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// webuiHandler is the no-embed stub (default build). The frontend is NOT bundled
// into this binary — run it separately with `cd web && npm run dev` during
// development. Build the bundled single-binary with:
//
//	cd web && npm run build:static     # produces web/out
//	cp -r web/out server/webui/dist    # (or use the build script)
//	go build -tags embedui ./cmd/liminwall
func (s *Server) webuiHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, locale.T("このバイナリにはフロントエンドが組み込まれていません(開発時は next dev で実行し、配布用は -tags embedui でビルドしてください)。"), http.StatusNotFound)
	})
}
