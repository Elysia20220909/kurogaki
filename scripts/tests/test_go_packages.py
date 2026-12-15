"""scripts/go-packages.sh が、`go list ./...` と同じパッケージを並べることを確かめる。

決まった種の乱数で、node_modules・testdata・vendor・. と _ で始まるディレクトリ・入れ子の go.mod・
ビルドの条件で外れるファイル・テストだけのパッケージを混ぜた小さなモジュールを作り、
本物の go で `go list ./...` とこのスクリプトの出力を比べる（既定のタグと -tags offensive）。
このリポジトリの go.mod が求める版の go が要るので、LIMINWALL_GO_TESTS=1 のとき（CI の go ジョブ）だけ動く。
標準ライブラリと sh と go だけを使い、ネットワークには接続しない（GOPROXY=off）。
実行: `python3 -m unittest discover -s scripts/tests -p test_go_packages.py -v`
"""
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "go-packages.sh"
MODULE = "example.com/m"

SEGMENTS = ["a", "b", "server", "web", "src", "node_modules", "testdata", "vendor", "_hidden", ".dot", "sub"]
FILES = {
    "lib": ("p.go", "package p\n"),
    "test": ("p_test.go", 'package p\n\nimport "testing"\n\nfunc TestP(t *testing.T) {}\n'),
    "ignore": ("gen.go", "//go:build ignore\n\npackage p\n"),
    "offensive": ("off.go", "//go:build offensive\n\npackage p\n"),
    "module": ("go.mod", "module example.com/other\n\ngo 1.22\n"),
    "text": ("README.md", "not go\n"),
}


def go_env():
    return {**os.environ, "GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"}


def build_tree(base, rng):
    (base / "go.mod").write_text(f"module {MODULE}\n\ngo 1.22\n", encoding="utf-8", newline="\n")
    (base / "scripts" / "ci").mkdir(parents=True)
    shutil.copy(SCRIPT, base / "scripts" / "ci" / "go-packages.sh")
    layout = {}
    for _ in range(rng.randint(1, 8)):
        parts = [rng.choice(SEGMENTS) for _ in range(rng.randint(1, 3))]
        rel = "/".join(parts)
        # node_modules は JS 依存だけで .go を含まない前提（スクリプトの説明）に合わせる。
        if "node_modules" in parts:
            kinds = ["text"]
        else:
            kinds = rng.sample(sorted(FILES), rng.randint(1, 3))
        layout[rel] = kinds
        d = base / rel
        d.mkdir(parents=True, exist_ok=True)
        for kind in kinds:
            name, body = FILES[kind]
            (d / name).write_text(body, encoding="utf-8", newline="\n")
    return layout


def go_list_all(base, tags):
    args = ["go", "list"] + (["-tags", tags] if tags else []) + ["./..."]
    result = subprocess.run(args, cwd=base, env=go_env(), capture_output=True, timeout=120)
    return result.returncode, sorted(result.stdout.decode().split())


def script_list(base, tags):
    args = [shutil.which("sh"), str(base / "scripts" / "ci" / "go-packages.sh")] + (["-tags", tags] if tags else [])
    result = subprocess.run(args, cwd=base / "scripts" / "ci", env=go_env(), capture_output=True, timeout=120)
    return result.returncode, sorted(result.stdout.decode().split()), result.stderr.decode("utf-8", "replace")


@unittest.skipUnless(os.environ.get("LIMINWALL_GO_TESTS") == "1", "CI の go ジョブ（LIMINWALL_GO_TESTS=1）で動かす")
class GoPackagesTests(unittest.TestCase):
    def test_random_trees_match_go_list(self):
        cases = int(os.environ.get("LIMINWALL_TEST_PROPERTY_CASES", "30"))
        for seed in range(cases):
            rng = random.Random(seed)
            with tempfile.TemporaryDirectory(prefix="liminwall-go-packages-") as temp:
                base = Path(temp)
                layout = build_tree(base, rng)
                for tags in (None, "offensive"):
                    with self.subTest(seed=seed, tags=tags, layout=layout):
                        want_code, want = go_list_all(base, tags)
                        self.assertEqual(want_code, 0, "go list ./... が失敗した（木の作り方の誤り）")
                        code, got, err = script_list(base, tags)
                        self.assertEqual(code, 0, err)
                        self.assertEqual(got, want, err)

    def test_matches_go_list_in_this_repository(self):
        # CI のビルドと検査が使う 3 つのタグの組で、このリポジトリの ./... と比べる。
        for tags in ([], ["-tags", "offensive"], ["-tags", "offensive,hostexec"]):
            with self.subTest(tags=tags):
                want = subprocess.run(["go", "list", *tags, "./..."], cwd=ROOT, env=go_env(), capture_output=True, timeout=1800)
                self.assertEqual(want.returncode, 0, want.stderr.decode("utf-8", "replace"))
                got = subprocess.run([shutil.which("sh"), str(SCRIPT), *tags], cwd=ROOT, env=go_env(), capture_output=True, timeout=600)
                self.assertEqual(got.returncode, 0, got.stderr.decode("utf-8", "replace"))
                self.assertEqual(sorted(got.stdout.decode().split()), sorted(want.stdout.decode().split()))
                self.assertGreater(len(got.stdout.decode().split()), 10)

    def test_syntax_error_package_is_kept(self):
        # 構文の誤りがあるパッケージは一覧から消さない（受け取った go test が誤りを出す）。
        with tempfile.TemporaryDirectory(prefix="liminwall-go-packages-") as temp:
            base = Path(temp)
            build_tree(base, random.Random(0))
            (base / "broken").mkdir()
            (base / "broken" / "b.go").write_text("package broken\n\nfunc (\n", encoding="utf-8", newline="\n")
            code, got, err = script_list(base, None)
            self.assertEqual(code, 0, err)
            self.assertIn(f"{MODULE}/broken", got)


if __name__ == "__main__":
    unittest.main()
