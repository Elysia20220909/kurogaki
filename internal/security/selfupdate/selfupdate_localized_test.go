package selfupdate

// セルフアップデート経路のユーザー向け進捗・エラー文言が日本語になることを固定する
// 回帰テスト（F20）。update.go の updateHub が Stage の進捗コールバックメッセージを SSE
// progress.message に、Stage/FetchLatest/Rollback の戻りエラーを progress.error・
// writeErr 本文・boot_notice にそのままフロントエンド（update-card）へ出すので、この文言が
// 中国語に戻るとユーザー画面が日本語と中国語で混ざる。ログ（log.Printf）とコメントは Z2 なので
// 範囲外であり、ここでは「日本語の文字があり、ハングルと簡体字だけの字がない」だけを断定する。

import (
	"context"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
	"io"
	"net/http"
	"strings"
	"testing"
)

// assertJapaneseError はエラーが存在し、日本語の文字を含み、ハングルと簡体字だけの字がないことを断定する。
// %w で包んだ下位 stdlib エラーの英語は許す（漢字だけを禁じる）。
func assertJapaneseError(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: エラーを期待しましたが nil でした", label)
	}
	localetest.Assert(t, label, err.Error())
}

// rtFunc で http.Client に偽の応答を注入する。GitHub には実際には接続しない。
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubClient(status int, body string) *http.Client {
	return &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})}
}

// TestCheckURLErrorsLocalized: 既存の TestCheckURLRejectsNonGitHub は拒否の有無だけを見て
// 文言の言語は見ない。ここでは二つの拒否経路のエラーが日本語かを確認する。
func TestCheckURLErrorsLocalized(t *testing.T) {
	nonHTTPS := checkURL(mustParse(t, "http://api.github.com/x"))
	assertJapaneseError(t, "non-https", nonHTTPS)
	if !strings.Contains(nonHTTPS.Error(), "HTTPS") {
		t.Errorf("non-https のエラーに HTTPS の表記がありません: %q", nonHTTPS.Error())
	}

	nonGitHub := checkURL(mustParse(t, "https://evil.example.com/x"))
	assertJapaneseError(t, "non-github-host", nonGitHub)
	if !strings.Contains(nonGitHub.Error(), "GitHub") {
		t.Errorf("non-github のエラーに GitHub の表記がありません: %q", nonGitHub.Error())
	}
}

// TestFetchLatestErrorsLocalized: バージョン確認経路のエラー（リクエスト制限・未発行・その他の
// 状態・解釈失敗・tag 欠落）が日本語かを確認する。偽の transport でネットワークは使わない。
func TestFetchLatestErrorsLocalized(t *testing.T) {
	ctx := context.Background()

	_, errRate := FetchLatest(ctx, stubClient(http.StatusForbidden, ""))
	assertJapaneseError(t, "rate-limited", errRate)
	if !strings.Contains(errRate.Error(), "60") {
		t.Errorf("レート制限のエラーに 60 の表記がありません: %q", errRate.Error())
	}

	_, errNF := FetchLatest(ctx, stubClient(http.StatusNotFound, ""))
	assertJapaneseError(t, "not-found", errNF)
	if Classify(errNF) != KindNoRelease {
		t.Errorf("404 は正式リリースなしであり、種別が %q です", Classify(errNF))
	}
	if strings.Contains(errNF.Error(), "プロキシ") {
		t.Errorf("正式リリースなしの文面にプロキシ案内があります: %q", errNF.Error())
	}
	if !strings.Contains(errNF.Error(), Repo) || !strings.Contains(errNF.Error(), "正式なリリース") {
		t.Errorf("正式リリースなしの文面が期待と違います: %q", errNF.Error())
	}

	_, errStatus := FetchLatest(ctx, stubClient(http.StatusInternalServerError, ""))
	assertJapaneseError(t, "bad-status", errStatus)
	if !strings.Contains(errStatus.Error(), "GitHub") {
		t.Errorf("ステータスエラーに GitHub の表記がありません: %q", errStatus.Error())
	}

	_, errJSON := FetchLatest(ctx, stubClient(http.StatusOK, "{not json"))
	assertJapaneseError(t, "bad-json", errJSON)

	_, errTag := FetchLatest(ctx, stubClient(http.StatusOK, "{}"))
	assertJapaneseError(t, "missing-tag", errTag)
	if !strings.Contains(errTag.Error(), "tag") {
		t.Errorf("tag 欠落のエラーに tag の表記がありません: %q", errTag.Error())
	}
}

// TestStageMissingAssetLocalized: リリースに現在のプラットフォーム向けパッケージがなければ Stage は
// ダウンロードの前に日本語のエラーで止まる（FindAsset 失敗 → ネットワークアクセスなし）。実行環境に
// よっては checkWritable が先に止めることもあるが、そのエラーも日本語なので言語だけを断定する。
func TestStageMissingAssetLocalized(t *testing.T) {
	rel := &Release{TagName: "v9.9.9"} // Assets は空
	err := Stage(context.Background(), &http.Client{}, rel, "0.0.1", nil)
	assertJapaneseError(t, "stage-missing-asset", err)
}
