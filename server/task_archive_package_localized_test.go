package server

import (
	"os"
	"path/filepath"
	"testing"
)

// task_archive_package.go のアーカイブパッケージ削除準備のエラー文言を日本語のまま維持する回帰防御
// テストである。日本語判定は F3a が作った assertJapaneseError（日本語の文字を含み、ハングルと簡体字だけの字は 0）を再利用する。
// 誰かがこのリテラルを中国語に戻すと、このテストは失敗する。
//
// 呼び出しグラフの判定（errArchiveStagedAndOriginalCoexist 定数のコメントを参照）: このエラーはバックグラウンドの
// アーカイブワーカー runOneTaskArchiveJob（task_archives.go:102）が FailTaskArchiveJob で
// task_archives.error カラムに保存し、tasks/page.tsx の TaskArchivesPanel が {archive.error}
// で画面に直接表示する、ユーザー露出専用である（actool・planner のフィードバックは 0）。同じ伝播経路の
// 兄弟エラー（archiveTask・validateArchivePath）もすでに日本語なので、この翻訳はそれと整合する。
//
// stageTaskArchivePackageDelete は DB に触れない純粋なファイル関数なので、DB のないこのホストで
// 元のファイルと削除用一時ファイル（.deleting-N）を同時に作り、実際の矛盾分岐を駆動できる。
func TestTaskArchiveStagedAndOriginalCoexistErrorLocalized(t *testing.T) {
	dataDir := t.TempDir()
	archivePath := taskArchivePath(dataDir, 21, "42")
	if err := os.MkdirAll(filepath.Dir(archivePath), archiveDirMode); err != nil {
		t.Fatal(err)
	}
	// 元のアーカイブパッケージと削除用一時ファイルがどちらも存在する矛盾状態を作る。
	if err := os.WriteFile(archivePath, []byte("original"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	staged := archivePath + ".deleting-21"
	if err := os.WriteFile(staged, []byte("archive"), archiveFileMode); err != nil {
		t.Fatal(err)
	}
	_, moved, err := stageTaskArchivePackageDelete(archivePath, 21)
	if err == nil {
		t.Fatalf("原本と削除用一時ファイルが共存するときはエラーを返すべきです (moved=%v)", moved)
	}
	if moved {
		t.Fatal("共存という矛盾した状態では moved が true になってはいけません")
	}
	assertJapaneseError(t, "staged_and_original_coexist", err.Error())
}
