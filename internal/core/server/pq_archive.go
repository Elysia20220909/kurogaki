package server

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
)

const archivePQPubKeyVar = "LIMINWALL_ARCHIVE_PQ_PUBKEY"

type pqArchiveExportRequest struct {
	PublicKeyPEM string `json:"public_key_pem"`
}

// resolveArchivePQPublicKey parses a recipient hybrid ML-KEM public key from
// either the explicit request body or the LIMINWALL_ARCHIVE_PQ_PUBKEY env var
// (which may hold a PEM file path or inline PEM text). The server never holds
// any decryption private key (RFC 0008).
func resolveArchivePQPublicKey(reqPEM string) (*pqarchive.PublicKey, error) {
	raw := strings.TrimSpace(reqPEM)
	if raw == "" {
		envVal := strings.TrimSpace(os.Getenv(archivePQPubKeyVar))
		if envVal == "" {
			return nil, fmt.Errorf(locale.T("公開鍵（public_key_pem または環境変数 %s）が指定されていません"), archivePQPubKeyVar)
		}
		if strings.Contains(envVal, "-----BEGIN ") {
			raw = envVal
		} else {
			b, err := os.ReadFile(envVal)
			if err != nil {
				return nil, fmt.Errorf(locale.T("%s の公開鍵ファイルを読めません: %w"), archivePQPubKeyVar, err)
			}
			raw = string(b)
		}
	}
	pub, err := pqarchive.ParsePublicKeyPEM([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf(locale.T("耐量子アーカイブ公開鍵の形式が正しくありません: %w"), err)
	}
	return pub, nil
}

// exportTaskArchivePQ streams an archived task package encrypted on-the-fly
// with the caller's hybrid post-quantum HPKE public key (RFC 0008).
func (s *Server) exportTaskArchivePQ(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, locale.T("アーカイブ id が正しくありません"))
		return
	}
	var req pqArchiveExportRequest
	if err := decode(r, &req); err != nil {
		writeDecodeErr(w, err)
		return
	}
	pub, err := resolveArchivePQPublicKey(req.PublicKeyPEM)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	item, err := pg.GetTaskArchive(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if item == nil {
		writeErr(w, 404, locale.T("アーカイブが見つかりません"))
		return
	}
	if item.State != db.ArchiveReady {
		writeErr(w, http.StatusConflict, locale.T("アーカイブが完了しているパッケージだけエクスポートできます"))
		return
	}
	if err := validateArchivePath(s.m.dir, item.ArchivePath); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f, err := os.Open(item.ArchivePath)
	if err != nil {
		writeErr(w, 404, locale.T("アーカイブファイルが見つかりません"))
		return
	}
	defer f.Close()

	filename := fmt.Sprintf("task-%d-archive-%d.tar.zst.pq", item.TaskID, item.ID)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Liminwall-PQ-Suite", pub.Suite.String())
	w.WriteHeader(http.StatusOK)
	_ = pqarchive.EncryptStream(w, f, pub, 0)
}
