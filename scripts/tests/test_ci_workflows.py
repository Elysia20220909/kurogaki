"""CI のワークフローが、待ち時間を縮める設定を保ったまま、検査を落としていないことを確かめる。

- web：ビルドの中の型検査を飛ばす（LIMINWALL_SKIP_BUILD_TYPECHECK=1）なら、同じジョブで先に
  `next typegen` と `tsc --noEmit` を動かしていること。飛ばしたまま tsc の段だけを消すと落ちる。
- web：Next.js のビルドのキャッシュ（web/.next/cache）を持ち越していること。
- go：パッケージごとの DB のテストを、並べて動かす手順（scripts/ci/ci-go-test-packages.sh）で動かすこと。
YAML は標準ライブラリで読めないので、行単位で読む。ワークフローのファイルが分かれても通るよう、
.github/workflows/ のすべてのファイルから探す。
実行: `python3 -m unittest discover -s scripts/tests -p test_ci_workflows.py -v`
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SKIP = "LIMINWALL_SKIP_BUILD_TYPECHECK"


def jobs(path):
    """ワークフローのジョブごとに (名前, 行の一覧) を返す。`jobs:` の直下の字下げ 2 のキーをジョブとみなす。"""
    lines = path.read_text(encoding="utf-8").splitlines()
    out, name, body, inside = [], None, [], False
    for line in lines:
        if re.match(r"^jobs:\s*$", line):
            inside = True
            continue
        if not inside:
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            if name:
                out.append((name, body))
            name, body = m.group(1), []
        elif re.match(r"^\S", line):
            break
        elif name:
            body.append(line)
    if name:
        out.append((name, body))
    return out


def all_jobs():
    return [(path.name, name, body) for path in WORKFLOWS for name, body in jobs(path)]


def index_of(body, pattern):
    for i, line in enumerate(body):
        if re.search(pattern, line) and not line.lstrip().startswith("#"):
            return i
    return None


class WebTypeCheckTests(unittest.TestCase):
    def test_next_config_skips_only_with_the_variable(self):
        config = (ROOT / "web" / "next.config.mjs").read_text(encoding="utf-8")
        self.assertRegex(config, r'ignoreBuildErrors:\s*process\.env\.' + SKIP + r'\s*===\s*"1"')

    def test_skipping_the_build_type_check_keeps_tsc_before_it(self):
        found = [(f, n, b) for f, n, b in all_jobs() if index_of(b, SKIP + r':\s*"?1"?') is not None]
        self.assertTrue(found, f"{SKIP} を設定するジョブが見つからない")
        for file, name, body in found:
            with self.subTest(job=f"{file}:{name}"):
                skip = index_of(body, SKIP + r':\s*"?1"?')
                typegen = index_of(body, r"\bnext typegen\b")
                tsc = index_of(body, r"\btsc --noEmit\b")
                self.assertIsNotNone(typegen, "next typegen がない（経路の型を検査できない）")
                self.assertIsNotNone(tsc, "tsc --noEmit がない（型検査がどこにもない）")
                self.assertLess(typegen, tsc, "next typegen は tsc より先に動かす")
                self.assertLess(tsc, skip, "tsc はビルドより先に動かす")

    def test_next_build_cache_is_restored_before_the_build(self):
        builds = [(f, n, b) for f, n, b in all_jobs() if index_of(b, r"npm run build:static") is not None]
        self.assertTrue(builds)
        for file, name, body in builds:
            with self.subTest(job=f"{file}:{name}"):
                cache = index_of(body, r"uses:\s*actions/cache@[0-9a-f]{40}\b")
                path = index_of(body, r"path:\s*web/\.next/cache\s*$")
                self.assertIsNotNone(cache, "actions/cache（SHA で固定）がない")
                self.assertIsNotNone(path, "web/.next/cache を持ち越していない")
                self.assertLess(cache, index_of(body, r"npm run build:static"))


class GoTestTests(unittest.TestCase):
    def test_packages_are_tested_with_the_parallel_script(self):
        steps = [(f, n) for f, n, b in all_jobs() if index_of(b, r"run:\s*\./scripts/ci/ci-go-test-packages\.sh\s*$") is not None]
        self.assertTrue(steps, "パッケージごとの DB のテストを scripts/ci/ci-go-test-packages.sh で動かしていない")


if __name__ == "__main__":
    unittest.main()
