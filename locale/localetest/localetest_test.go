package localetest

import "testing"

func TestLeakJapanese(t *testing.T) {
	for s, want := range map[string]string{
		"リクエスト本文が大きすぎます": "",
		"再検証":           "",
		"요청 본문이 너무 큽니다": "ハングルが残っています",
		"请求体过大":         "簡体字(中国語)が残っています",
		"too large":     "日本語の文字がありません",
		"タスク数は1〜100にしてください": "",
	} {
		if got := Leak(s); got != want {
			t.Errorf("Leak(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestChineseLeak(t *testing.T) {
	if ChineseLeak("再検証") || !ChineseLeak("请求体过大") {
		t.Error("kanji ok, simplified-only must be a leak")
	}
	if ChineseLeak("한글 only") {
		t.Error("Hangul is not a simplified-Chinese leak")
	}
}
