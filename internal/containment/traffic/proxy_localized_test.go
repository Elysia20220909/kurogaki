package traffic

import (
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// proxyHasKana は、ひらがなかカタカナがあるかを返す。共通の判定（localetest）は、日本語と共通の
// 漢字だけで書かれた中国語（「目标不存在」など）を見分けられないので、かなも確かめる。
func proxyHasKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}

// 全体のプロキシの設定（システム設定の画面）で、アドレスが正しくないときに出るエラーが、
// 日本語であることを守る。この検証のエラーは、設定の保存の応答にだけ出る。
func TestValidateProxyURLErrorsLocalized(t *testing.T) {
	for name, raw := range map[string]string{
		"解析できない":       "http://[::1",
		"プロトコルがない":     "proxy.example.test",
		"対応していないプロトコル": "ftp://127.0.0.1:21",
		"ホストがない":       "http://",
	} {
		_, err := ValidateProxyURL(raw)
		if err == nil {
			t.Fatalf("%s: %q はエラーになるはずです", name, raw)
		}
		localetest.Assert(t, name, err.Error())
		if !proxyHasKana(err.Error()) {
			t.Errorf("%s: かながありません: %q", name, err.Error())
		}
	}
	if _, err := ValidateProxyURL("socks5://127.0.0.1:1080"); err != nil {
		t.Fatalf("正しいアドレスが断られました: %v", err)
	}
}
