package server

import (
	"errors"
	"log"
	"net/url"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/core/db"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/security/notify"
)

// 出口プロキシの URL のパスワード（RFC 0006 第 3 段階の 5）。settings の web_search_proxy と
// global_proxy は、検索の API キーと同じ SetSecretSetting で URL ごと暗号化して保存する。
// API の応答では、パスワードだけを伏せる（スキーム・ユーザー名・ホスト・ポートは見せる。
// 画面で宛先を確かめ、直せるようにするため）。伏せ字のまま送り返された値は、宛先が同じとき
// だけ保存済みのパスワードを使う。復号できないプロキシは、直結へ落とさずに止める。

// proxySettingKeys は、settings に置く出口プロキシの鍵名。起動時の移行は、この鍵名も暗号化する。
var proxySettingKeys = []string{settingWebSearchProxy, settingGlobalProxy}

var (
	errProxyDestinationChanged = errors.New(locale.T("プロキシの宛先（スキーム・ホスト・ポート・ユーザー名）が変わりました。保存済みのパスワードは以前の宛先にだけ使えます。パスワードも入力し直してください"))
	errProxyUnreadableMasked   = errors.New(locale.T("保存済みのプロキシを復号できません。パスワードを含めて、プロキシの URL を入力し直してください"))
	errProxyMaskedMisplaced    = errors.New(locale.T("プロキシの URL の伏せ字（") + notify.MaskedPrefix + locale.T("）は、パスワードの位置にそのまま送り返したときだけ、保存済みのパスワードを表します"))
	errProxyInvalid            = errors.New(locale.T("プロキシの URL を解析できません。http://、https://、または socks5:// で始まる URL を入力してください"))
	errGlobalProxyUnreadable   = errors.New(locale.T("保存済みのグローバルプロキシを復号できないため、直接接続はせずに止めています。システム → 設定でプロキシを入力し直してください（RFC 0006）"))
)

// isProxyInputError reports the refusals of resolveProxyUpdate and of the proxy
// validation: input errors (400), not server failures.
func isProxyInputError(err error) bool {
	for _, e := range []error{errProxyDestinationChanged, errProxyUnreadableMasked, errProxyMaskedMisplaced, errProxyInvalid} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// maskProxyURL returns raw with its password replaced by notify.MaskedPrefix, for the
// API. Without a password nothing is hidden. A value that does not parse as
// scheme://[user[:password]@]host is hidden whole: where its password is cannot be
// told ("user:pass@host:1" parses as the scheme "user" and an opaque rest). Unlike notify.MaskedValue no tail is
// kept as a hint; the end of a password is part of the password.
func maskProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return notify.MaskedPrefix
	}
	if _, has := u.User.Password(); !has {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), notify.MaskedPrefix)
	return u.String()
}

// resolveProxyUpdate turns the proxy a client sent into the value to store and use.
// A value without the mask is taken as is ("" = direct). A masked password stands
// for the stored one, and only toward the destination it was entered for: another
// scheme, host, port or user name has to come with the password again, so the
// stored password is never sent somewhere new. The errors never carry a value.
func resolveProxyUpdate(stored string, storedUnreadable bool, incoming string) (string, error) {
	incoming = strings.TrimSpace(incoming)
	if !strings.Contains(incoming, notify.MaskedPrefix) {
		return incoming, nil
	}
	if storedUnreadable {
		return "", errProxyUnreadableMasked
	}
	if incoming == notify.MaskedPrefix && stored != "" {
		return stored, nil // the whole value was hidden (it does not parse) and comes back unchanged
	}
	in, err := url.Parse(incoming)
	if err != nil {
		return "", errProxyMaskedMisplaced
	}
	if pw, has := in.User.Password(); !has || pw != notify.MaskedPrefix {
		return "", errProxyMaskedMisplaced
	}
	rest := *in
	rest.User = url.User(in.User.Username())
	if strings.Contains(rest.String(), notify.MaskedPrefix) {
		return "", errProxyMaskedMisplaced
	}
	st, err := url.Parse(strings.TrimSpace(stored))
	if err != nil {
		return "", errProxyMaskedMisplaced
	}
	storedPW, has := st.User.Password()
	if !has {
		return "", errProxyMaskedMisplaced // nothing stored to keep
	}
	if !sameProxyDestination(in, st) {
		return "", errProxyDestinationChanged
	}
	in.User = url.UserPassword(in.User.Username(), storedPW)
	return in.String(), nil
}

// sameProxyDestination reports whether two proxy URLs name the same account at the
// same place. Host names compare without case; ports compare as written, so adding
// the default port counts as a change and asks for the password once more.
func sameProxyDestination(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		a.Port() == b.Port() &&
		a.User.Username() == b.User.Username()
}

// logProxySettingMigration reports the startup run over the proxies. It names settings
// keys and counts, never a value.
func logProxySettingMigration(res db.SettingSecretMigration, err error) {
	if res.Encrypted > 0 {
		log.Printf(locale.T("[secrets] 平文で保存されていた出口プロキシ %d 件を暗号化しました（RFC 0006）"), res.Encrypted)
	}
	if len(res.Unreadable) > 0 {
		log.Printf(locale.T("[secrets] 出口プロキシ（%s）を復号できません。jwt.key が変わったか、失われた可能性があります。そのプロキシは使わず、直接接続もしません。システム → 設定でプロキシを入力し直してください（RFC 0006）"), strings.Join(res.Unreadable, ", "))
	}
	if err != nil {
		log.Printf(locale.T("[secrets] 出口プロキシの暗号化を完了できませんでした。平文の値は読めるままで、次の起動でやり直します: %v"), err)
	}
}
