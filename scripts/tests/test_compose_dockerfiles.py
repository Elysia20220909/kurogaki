"""docker-compose.yml と deploy/compose/*.yml が参照する Dockerfile が、リポジトリにあるかを確かめる。

標準ライブラリだけを使い、docker もネットワークも使わない。YAML は、build の下の
context と dockerfile だけを行単位で読む。
実行: `python3 -m unittest discover -s scripts/tests -p test_compose_dockerfiles.py -v`
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]

# 実行のときに取得するフォルダー。リポジトリには含まれない（scripts/lab/attack-range.sh が用意する）。
RUNTIME_CONTEXT = ".local-runtime/"

# 参照先がリポジトリに無いと分かっていて、そのことをファイルの冒頭に書いているもの。
# docker-compose.bench.yml は、上流から取り込んだときから Dockerfile.bench が無い（#189）。
# 派生元の上流（Autumn-27/artex）は 37bb386 で bench 一式を足し、1029c4a で版管理から外した。
# 語句は、冒頭の日本語の注意書き（UPSTREAM_MARKER の行より前）だけから探す。
KNOWN_MISSING = {
    ("deploy/compose/bench.yml", "Dockerfile.bench"): (
        "このままでは使えません",
        "Dockerfile.bench",
        "bench/.env.example",
        "1029c4a",
        "37bb386",
    ),
}

# 注意書きと、その下に残した上流の原文のコメントとの境目。
UPSTREAM_MARKER = "以下の中国語のコメントは"


def scalar(text):
    """`key: value  # comment` の value を、引用符を外して返す。"""
    value = re.sub(r"\s+#.*$", "", text).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def build_references(path):
    """compose ファイルの build ごとに (context, dockerfile) を返す。"""
    lines = path.read_text(encoding="utf-8").splitlines()
    refs = []
    for i, line in enumerate(lines):
        inline = re.match(r"^\s*build:\s*([^#\s].*)$", line)
        if inline:  # `build: ./dir` の短い書き方
            refs.append((scalar(inline.group(1)), "Dockerfile"))
            continue
        m = re.match(r"^(\s*)build:\s*(#.*)?$", line)
        if not m:
            continue
        indent = len(m.group(1))
        fields = {}
        for child in lines[i + 1:]:
            if not child.strip() or child.lstrip().startswith("#"):
                continue
            if len(child) - len(child.lstrip()) <= indent:
                break
            key, sep, rest = child.strip().partition(":")
            if sep and key in ("context", "dockerfile"):
                fields[key] = scalar(rest)
        if fields:
            # args などだけを上書きするオーバーレイ（例: deploy/compose/runner.yml）は
            # 基底の compose の context / dockerfile を引き継ぐため、単独の参照先を持たない。
            refs.append((fields.get("context", "."), fields.get("dockerfile", "Dockerfile")))
    return refs


def header_note(path):
    """最初の設定行より前のコメントのうち、UPSTREAM_MARKER の行より前を返す。

    境目の行が無ければ None を返す。上流の原文のコメントにある語句
    （たとえば `cp bench/.env.example bench/.env`）で、確認が満たされないようにする。
    """
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            break
        if UPSTREAM_MARKER in line:
            return "\n".join(out)
        out.append(line)
    return None


class ComposeDockerfileTests(unittest.TestCase):
    def compose_files(self):
        files = ([ROOT / "docker-compose.yml"] if (ROOT / "docker-compose.yml").is_file() else []) + sorted((ROOT / "deploy" / "compose").glob("*.yml"))
        self.assertTrue(files, "docker-compose*.yml が見つかりません")
        return files

    def test_parser_reads_build_blocks(self):
        refs = build_references(ROOT / "deploy" / "compose" / "local.yml")
        self.assertIn(("../..", "deploy/docker/Dockerfile.local"), refs)

    def test_referenced_dockerfiles_exist(self):
        for compose in self.compose_files():
            for context, dockerfile in build_references(compose):
                with self.subTest(compose=compose.name, dockerfile=dockerfile):
                    if RUNTIME_CONTEXT in Path(context).as_posix():
                        continue
                    if (compose.relative_to(ROOT).as_posix(), dockerfile) in KNOWN_MISSING:
                        continue
                    target = (compose.parent / context / dockerfile).resolve()
                    self.assertTrue(target.is_file(), f"{compose.name} の {dockerfile} がありません")

    def test_known_missing_dockerfiles_are_stated_in_the_file(self):
        for (name, dockerfile), phrases in KNOWN_MISSING.items():
            with self.subTest(compose=name):
                compose = ROOT / name
                refs = build_references(compose)
                self.assertTrue(any(d == dockerfile for _, d in refs), f"{name} は {dockerfile} を参照していません")
                if any((compose.parent / c / d).is_file() for c, d in refs if d == dockerfile):
                    self.fail(f"{dockerfile} があります。KNOWN_MISSING と {name} の注意書きを見直してください")
                note = header_note(compose)
                self.assertIsNotNone(note, f"{name} の冒頭に「{UPSTREAM_MARKER}」の行がありません")
                for phrase in phrases:
                    self.assertIn(phrase, note)


if __name__ == "__main__":
    unittest.main()
