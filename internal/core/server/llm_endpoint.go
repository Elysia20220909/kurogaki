package server

import (
	"github.com/Elysia20220909/liminwall/internal/ai/agent"
	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// 保存済みの API Key は、保存したときと同じ宛先にだけ使う。
//
// 画面は保存済みのキーを返さないので、接続テスト・モデル一覧・設定の保存は、キーが空の
// リクエストに保存済みのキーを補う。宛先（プロバイダーと Base URL）を確かめずに補うと、
// ログイン済みのセッションから、キーを任意のホストへ送らせることができる。
// 宛先が違うときは補わず、キーを入力し直してもらう。

// errLLMKeyEndpointChanged は、宛先が違うので保存済みのキーを使わなかったときの文言である。
// errLLMKeySealedLooking は、暗号化した値の印（"enc:v1:"）で始まる API Key を断るときの文言である（RFC 0006）。
var errLLMKeySealedLooking = locale.T("API Key は「enc:v1:」で始められません。プロバイダーが発行した API Key を入力してください")

var errLLMKeyEndpointChanged = locale.T("宛先（プロバイダーまたは Base URL）が、API Key を保存したときと違います。API Key を入力し直してください")

// sameLLMEndpoint は、二組の「プロバイダーと Base URL」が同じ宛先を指すかを返す。
// 比べる前に agent.ConfigFrom と同じ規則で整える（前後の空白、末尾の「/」、
// 「/chat/completions」などのエンドポイントの接尾辞）。ホスト名の大文字小文字のような、
// それ以外の書き方の違いは、別の宛先として扱う。迷ったら入力し直してもらう側に倒す。
func sameLLMEndpoint(providerA, baseURLA, providerB, baseURLB string) bool {
	a := agent.ConfigFrom(providerA, "", baseURLA, "", "")
	b := agent.ConfigFrom(providerB, "", baseURLB, "", "")
	return a.Format == b.Format && a.BaseURL == b.BaseURL
}

// savedKeyFor は、保存済みのキーを、リクエストの宛先に使ってよいときだけ返す。
// blocked は、保存済みのキーはあるが、宛先が違うので使わなかったことを表す。
func savedKeyFor(reqProvider, reqBaseURL, savedProvider, savedBaseURL, savedKey string) (key string, blocked bool) {
	if savedKey == "" {
		return "", false
	}
	if !sameLLMEndpoint(reqProvider, reqBaseURL, savedProvider, savedBaseURL) {
		return "", true
	}
	return savedKey, false
}
