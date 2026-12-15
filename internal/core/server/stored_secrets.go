package server

import (
	"context"
	"log"
	"strconv"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/secretbox"
)

// 保存時の秘密の暗号化（RFC 0006）の第 2 段階：検索の API キー（settings）と、
// 通知チャネルの設定（notification_channels.config）。

// secretSettingKeys は、settings に置く秘密の鍵名。起動時の移行は、この鍵名だけを暗号化する。
var secretSettingKeys = []string{settingBraveKey, settingTavilyKey}

// unlockStoredSecrets derives the subkeys of this stage from the master key, hands
// them to the database layer, and reads the search keys and the egress proxies
// again: NewManager ran before the master key was loaded and could only read
// plaintext ones.
func (s *Server) unlockStoredSecrets() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	settings, err := secretbox.New(s.jwtKey, db.SettingSecretPurpose)
	if err != nil {
		log.Fatalf("[auth] secrets key: %v", err)
	}
	channels, err := secretbox.New(s.jwtKey, db.ChannelConfigPurpose)
	if err != nil {
		log.Fatalf("[auth] secrets key: %v", err)
	}
	mcpEnvs, err := secretbox.New(s.jwtKey, db.MCPEnvPurpose)
	if err != nil {
		log.Fatalf("[auth] secrets key: %v", err)
	}
	toolSecrets, err := secretbox.New(s.jwtKey, db.CustomToolSecretPurpose)
	if err != nil {
		log.Fatalf("[auth] secrets key: %v", err)
	}
	s.m.pg.SetSettingSecretBox(settings)
	s.m.pg.SetChannelConfigBox(channels)
	s.m.pg.SetMCPEnvBox(mcpEnvs)
	s.m.pg.SetToolSecretBox(toolSecrets)
	s.m.loadSearchKeys()
	// The egress proxies (third stage, item 5) share the settings key. NewManager blocked a
	// sealed global proxy; now it opens, or stays blocked. The browser MCP follows (NewManager
	// synced it before the key was set, when a sealed env could not be read).
	s.m.loadProxies()
	s.m.syncBrowserMCPProxy()
}

// encryptMoreStoredSecrets is the second stage's part of EncryptStoredSecrets. Like
// the first, a failure is logged and the server keeps running: plaintext rows
// still read, and the next start tries again.
func (s *Server) encryptMoreStoredSecrets(ctx context.Context) {
	logProfileProxyMigration(s.m.pg.EncryptLegacyProfileProxies(ctx))
	logSettingSecretMigration(s.m.pg.EncryptLegacySecretSettings(ctx, secretSettingKeys))
	logProxySettingMigration(s.m.pg.EncryptLegacySecretSettings(ctx, proxySettingKeys))
	logChannelConfigMigration(s.m.pg.EncryptLegacyChannelConfigs(ctx))
	logMCPEnvMigration(s.m.pg.EncryptLegacyMCPEnvs(ctx))
	logToolSecretMigration(s.m.pg.EncryptLegacyToolSecrets(ctx))
}

// logSettingSecretMigration reports the run. It names settings keys and counts, never a value.
func logSettingSecretMigration(res db.SettingSecretMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた検索の API キー %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		log.Printf(locale.T("[secrets] 検索の API キー（%s）を復号できません。jwt.key が変わったか、失われた可能性があります。システム → 設定で API キーを入力し直してください（RFC 0006）"), strings.Join(res.Unreadable, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] 検索の API キーの暗号化を完了できませんでした。平文の値は読めるままで、次の起動でやり直します: %v"), err)
	}
}

// logChannelConfigMigration reports the run. It names channels and counts, never a config.
func logChannelConfigMigration(res db.ChannelConfigMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた通知チャンネルの設定 %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		names := make([]string, 0, len(res.Unreadable))
		for _, n := range res.Unreadable {
			names = append(names, strconv.Quote(n))
		}
		log.Printf(locale.T("[secrets] 通知チャンネル %s の設定を復号できません。jwt.key が変わったか、失われた可能性があります。システム → 通知でチャンネルの設定を入力し直してください（RFC 0006）"), strings.Join(names, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] 通知チャンネルの設定の暗号化を完了できませんでした。平文の行は読めるままで、次の起動でやり直します: %v"), err)
	}
}
