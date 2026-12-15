package server

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// 保存時の秘密の暗号化（RFC 0006）の、起動時の処理。

// EncryptStoredSecrets seals the secrets older versions stored as plaintext. The
// binary calls it once after New. It is not part of New: a test server built on a
// temporary key must not seal the rows of the database it happens to share.
// A failure is logged and the server keeps running; plaintext rows still read,
// and the next start tries again.
func (s *Server) EncryptStoredSecrets(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := s.m.pg.EncryptLegacyProfileKeys(ctx)
	logProfileKeyMigration(res, err, s.jwtKeyCreated)
	s.encryptMoreStoredSecrets(ctx)
}

// logUnreadableActiveProfile は、有効な LLM 設定のキーを復号できないことをログに残す。
// 名前だけを出し、キーもヒントも出さない。
func logUnreadableActiveProfile(p *db.LLMProfile) {
	if p == nil {
		return
	}
	if p.APIKeyUnreadable {
		log.Printf(locale.T("[engine] 有効な LLM 設定 %s の API キーを復号できないため、LLM を適用しませんでした。システム → LLM 設定で API キーを入力し直してください（RFC 0006）"), strconv.Quote(p.Name))
	}
	if p.ProxyUnreadable {
		log.Printf(locale.T("[engine] 有効な LLM 設定 %s のプロキシを復号できないため、直接接続せず LLM を適用しませんでした。システム → LLM 設定でプロキシを入力し直してください（RFC 0006）"), strconv.Quote(p.Name))
	}
}

// sealedLookingKeyError は、暗号化した値の印で始まる API Key を断る文言を返す。問題がなければ空。
// 保存すると、次に読むときに暗号文と見なされて開けなくなる。入力の誤りなので 400 で返す。
func sealedLookingKeyError(key string) string {
	if secretbox.IsSealed(key) {
		return errLLMKeySealedLooking
	}
	return ""
}

// storedKeyBlocksUpdate は、キーを入れ直さない更新が、保存済みのキーを別の宛先へ持ち出すかを返す。
// 保存済みのキーを復号できないとき（jwt.key が違う間）も、キーは行に残っている。その間に宛先だけを
// 変えると、鍵が戻ったときに、保存済みのキーが新しい宛先へ送られる。読めるキーと同じ扱いで断る。
func storedKeyBlocksUpdate(p, stored *db.LLMProfile) bool {
	if stored.APIKeyUnreadable {
		return !sameLLMEndpoint(p.Format, p.BaseURL, stored.Format, stored.BaseURL)
	}
	_, blocked := savedKeyFor(p.Format, p.BaseURL, stored.Format, stored.BaseURL, stored.APIKey)
	return blocked
}

// logProfileKeyMigration reports the run. It names profiles and counts, never a key.
// keyCreated は、jwt.key を今回の起動で新しく作ったことを表す。
func logProfileKeyMigration(res db.ProfileKeyMigration, err error, keyCreated bool) {
	if keyCreated && len(res.Unreadable) > 0 {
		log.Printf(locale.T("[secrets] 警告: 今回の起動で jwt.key を新しく作りましたが、以前の鍵で暗号化された LLM の API キーが %d 件あります。鍵の置き場所が、再起動やコンテナの作り直しで消えていないか確認してください。元の jwt.key があれば戻します。Docker では、環境変数 LIMINWALL_KEY_DIR と永続するボリュームで鍵を残します（RFC 0006）"), len(res.Unreadable))
	}
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた LLM の API キー %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		names := make([]string, 0, len(res.Unreadable))
		for _, n := range res.Unreadable {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] LLM 設定 %s の API キーを復号できません。jwt.key が変わったか、失われた可能性があります。システム → LLM 設定で API キーを入力し直してください（RFC 0006）"), strings.Join(names, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] LLM の API キーの暗号化を完了できませんでした。平文の行は読めるままで、次の起動でやり直します: %v"), err)
	}
}
