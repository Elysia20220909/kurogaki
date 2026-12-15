"""check-doc-links.py を、使い捨ての Git リポジトリに対して外から動かして確かめる。

標準ライブラリと git だけを使い、ネットワークには接続しない。
実行: `python3 -m unittest discover -s scripts/tests -p test_check_doc_links.py -v`
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci" / "check-doc-links.py"
PR_TEMPLATE = ".github/PULL_REQUEST_TEMPLATE.md"


class CheckDocLinksTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="liminwall-doc-links-")
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)

    def write(self, path, text):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def check(self, isolated=True, **env):
        """追跡対象にしてから検査を動かし、終了コードと出力（バイト列）を返す。"""
        subprocess.run(["git", "add", "-A"], cwd=self.repo, check=True)
        command = [sys.executable] + (["-I"] if isolated else []) + [str(SCRIPT)]
        result = subprocess.run(
            command,
            cwd=self.repo,
            env={**os.environ, **env},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        return result.returncode, result.stdout

    def test_relative_link_to_existing_file_passes(self):
        self.write("docs/a.md", "[b](b.md)\n")
        self.write("docs/b.md", "# b\n")
        code, out = self.check()
        self.assertEqual(code, 0, out.decode("utf-8", "replace"))

    def test_relative_link_to_missing_file_fails(self):
        self.write("docs/a.md", "[gone](gone.md)\n")
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("docs/a.md:1 -> gone.md", out.decode("utf-8"))

    def test_pr_template_blob_link_to_existing_file_passes(self):
        # PR の本文のリンクは `…/pull/<番号>` から解決されるので、テンプレートは
        # リポジトリ内のファイルを `../blob/<ブランチ>/<パス>` と書く。
        self.write(PR_TEMPLATE, "[変更履歴](../blob/main/CHANGELOG.md)\n")
        self.write("CHANGELOG.md", "# 変更履歴\n")
        code, out = self.check()
        self.assertEqual(code, 0, out.decode("utf-8", "replace"))

    def test_pr_template_blob_link_to_missing_file_fails(self):
        self.write(PR_TEMPLATE, "[変更履歴](../blob/main/CHANGELOG.md)\n")
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn(
            f"{PR_TEMPLATE}:1 -> ../blob/main/CHANGELOG.md", out.decode("utf-8")
        )

    def test_pr_template_blob_link_checks_the_anchor(self):
        self.write(PR_TEMPLATE, "[範囲](../blob/main/CONTRIBUTING.md#no-such-heading)\n")
        self.write("CONTRIBUTING.md", "# 使用の範囲\n")
        code, out = self.check()
        self.assertEqual(code, 1)
        # ファイルは見つかり、見出しだけが無い。ファイルが無い扱いなら、アンカーは見ていない。
        report = out.decode("utf-8")
        self.assertIn("壊れたアンカー参照 1 件", report)
        self.assertNotIn("壊れたファイル参照", report)

    def test_blob_link_outside_the_pr_template_is_an_ordinary_path(self):
        # ふつうの文書は、置かれた場所から相対パスを解決する。`../blob/main/` を特別扱いしない。
        self.write("docs/a.md", "[変更履歴](../blob/main/CHANGELOG.md)\n")
        self.write("CHANGELOG.md", "# 変更履歴\n")
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("docs/a.md:1 -> ../blob/main/CHANGELOG.md", out.decode("utf-8"))

    def test_report_is_utf8_whatever_the_console_encoding(self):
        # Windows の日本語環境（cp932）は、出力をパイプへつなぐと「·」を表せずに落ちていた。
        # `-I` は PYTHONIOENCODING を無視するので、ここだけ付けずに動かして cp932 を再現する。
        self.write("docs/a.md", "# a\n")
        code, out = self.check(isolated=False, PYTHONIOENCODING="cp932")
        self.assertEqual(code, 0, out.decode("utf-8", "replace"))
        self.assertIn("壊れた参照 0", out.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
