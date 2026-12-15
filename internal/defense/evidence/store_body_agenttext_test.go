package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/locale/localetest"
)

// 証跡の本文の保存・読み出しのエラーは、HTTP の応答（evidenceError）とエージェントの道具の結果
// （report_finding・bind_finding_traffic・get_finding_traffic）の両方に返る。Error() は原文のまま、
// 画面の文言だけを日本語にする。DB は使わない。
func TestBodyErrorsSplitAgentAndDisplayText(t *testing.T) {
	dir := t.TempDir()
	store := &Store{Dir: dir}

	_, shortErr := store.writeBody(strings.NewReader("abc"), 5, "")
	_, hashErr := store.writeBody(strings.NewReader("abc"), 3, strings.Repeat("0", 64))

	path := filepath.Join(dir, "body.bin")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	wrongHash := strings.Repeat("a", 64)
	verifyErr := verifyFile(path, wrongHash, 3)

	for _, c := range []struct {
		name  string
		err   error
		agent string
	}{
		{"body_incomplete", shortErr, "正文不完整: 预期 5 字节，读取 3 字节"},
		{"body_hash_mismatch", hashErr, "原始流量正文哈希不匹配"},
		{"body_verify_failed", verifyErr, "证据正文校验失败: " + wrongHash},
	} {
		if c.err == nil {
			t.Errorf("%s: エラーを期待しましたが nil でした", c.name)
			continue
		}
		if got := c.err.Error(); got != c.agent {
			t.Errorf("%s: Error() = %q, エージェント向けの原文 %q から変わっています", c.name, got, c.agent)
		}
		shown := locale.Display(c.err)
		localetest.Assert(t, c.name, shown)
		if !containsKana(shown) {
			t.Errorf("%s: 画面の文言にかながありません: %q", c.name, shown)
		}
	}
}

// アーカイブの復元で見つかったスナップショットのハッシュの不一致は、アーカイブの処理の失敗として
// 画面とログにだけ出る（エージェントの道具からは呼ばれない）。日本語で書く。
func TestArchivedSnapshotHashMismatchIsJapanese(t *testing.T) {
	localetest.Assert(t, "archived_snapshot_hash_mismatch", errArchivedSnapshotHashMismatch.Error())
	if !containsKana(errArchivedSnapshotHashMismatch.Error()) {
		t.Errorf("かながありません: %q", errArchivedSnapshotHashMismatch.Error())
	}
}

func containsKana(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return true
		}
	}
	return false
}
