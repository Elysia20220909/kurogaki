"""#110 check-doc-links.py の property-based tests。

固定シードの乱数でブランチ名・階層パス・見出し/アンカー・PR テンプレート外の文書・
コンソール文字コードを生成し、check-doc-links.py を外部プロセスとして動かして検証する。
"""
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "ci" / "check-doc-links.py"
PR_TEMPLATE = ".github/PULL_REQUEST_TEMPLATE.md"


def _pbtp110_rand_ident(rng: random.Random, length: int) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _pbtp110_run(repo: Path, isolated: bool = True, **extra_env: str):
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    cmd = [sys.executable] + (["-I"] if isolated else []) + [str(SCRIPT)]
    env = {**os.environ, **extra_env}
    proc = subprocess.run(
        cmd,
        cwd=repo,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return proc.returncode, proc.stdout


class PBTPMid110CheckDocLinksTests(unittest.TestCase):
    def _new_repo(self) -> Path:
        tmp = tempfile.TemporaryDirectory(prefix="pbtp-mid-110-")
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        return repo

    def _write(self, repo: Path, rel: str, text: str) -> None:
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def test_pr_template_blob_links_random_branches_paths_and_anchors(self):
        """PR テンプレートの ../blob/<任意ブランチ>/<パス>[#anchor] は、
        <パス> が実在し（.md かつアンカー付きなら見出し slug に存在するとき）だけ合格する。"""
        rng = random.Random(11001)
        repo = self._new_repo()

        # Populate random target files (markdown + non-markdown) with known headings (incl. duplicates & Japanese).
        targets = []
        for idx in range(12):
            depth = rng.choice([0, 1, 2])
            parts = [f"dir{idx}_{_pbtp110_rand_ident(rng, 3)}" for _ in range(depth)]
            is_md = idx % 4 != 3
            fname = f"doc_{idx}_{_pbtp110_rand_ident(rng, 4)}" + (".md" if is_md else ".txt")
            rel = "/".join(parts + [fname])
            if is_md:
                slug_base = f"sec-{idx}-{_pbtp110_rand_ident(rng, 4)}"
                jp_heading = f"見出し {idx}"
                jp_slug = f"見出し-{idx}"
                content = (
                    f"# {slug_base}\n\n"
                    f"## {slug_base}\n\n"
                    f"## {jp_heading}\n\n"
                    "```\n"
                    "# fenced-not-a-heading\n"
                    "```\n"
                )
                self._write(repo, rel, content)
                targets.append((rel, True, [slug_base, f"{slug_base}-1", jp_slug]))
            else:
                self._write(repo, rel, "plain text\n")
                targets.append((rel, False, []))

        # Case A: 24 valid randomized links in PR template -> must pass (exit 0).
        valid_lines = []
        for trial in range(24):
            branch = rng.choice([
                "main",
                f"release-{rng.randint(1, 99)}.{rng.randint(0, 9)}",
                f"feat_{_pbtp110_rand_ident(rng, 6)}",
                f"v{rng.randint(1, 5)}-{_pbtp110_rand_ident(rng, 4)}",
            ])
            rel, is_md, slugs = rng.choice(targets)
            if is_md and rng.random() < 0.7:
                anchor = rng.choice(slugs)
                href = f"../blob/{branch}/{rel}#{anchor}"
            elif not is_md and rng.random() < 0.5:
                # Non-md fragment (e.g. line number) is ignored; file existence suffices.
                href = f"../blob/{branch}/{rel}#L{rng.randint(1, 99)}"
            else:
                href = f"../blob/{branch}/{rel}"
            valid_lines.append(f"- [link {trial}]({href})\n")

        self._write(repo, PR_TEMPLATE, "".join(valid_lines))
        code, raw = _pbtp110_run(repo)
        out = raw.decode("utf-8")
        self.assertEqual(code, 0, f"expected all valid PR template blob links to pass:\n{out}")

        # Case B: mix valid links with random missing-file and missing-anchor blob links -> exact broken counts.
        expected_missing_files = []
        expected_missing_anchors = []
        mixed_lines = list(valid_lines[:6])
        for trial in range(10):
            branch = f"br-{_pbtp110_rand_ident(rng, 5)}"
            if trial % 2 == 0:
                missing_rel = f"missing_{trial}/{_pbtp110_rand_ident(rng, 5)}.md"
                href = f"../blob/{branch}/{missing_rel}"
                expected_missing_files.append(href)
            else:
                md_targets = [t for t in targets if t[1]]
                rel, _, _ = rng.choice(md_targets)
                bad_anchor = f"no-such-anchor-{trial}-{_pbtp110_rand_ident(rng, 4)}"
                href = f"../blob/{branch}/{rel}#{bad_anchor}"
                expected_missing_anchors.append(href)
            mixed_lines.append(f"- [bad {trial}]({href})\n")

        self._write(repo, PR_TEMPLATE, "".join(mixed_lines))
        code, raw = _pbtp110_run(repo)
        out = raw.decode("utf-8")
        self.assertEqual(code, 1, f"expected broken PR template blob links to fail:\n{out}")
        self.assertIn(f"壊れたファイル参照 {len(expected_missing_files)} 件", out)
        self.assertIn(f"壊れたアンカー参照 {len(expected_missing_anchors)} 件", out)
        for href in expected_missing_files + expected_missing_anchors:
            self.assertIn(href, out)

    def test_blob_link_outside_pr_template_stays_ordinary_relative_path(self):
        """PR テンプレート以外の文書では ../blob/<branch>/<path> を特別扱いせず、
        通常の相対パスとして解決する。"""
        rng = random.Random(11002)
        non_template_docs = [
            "docs/guide.md",
            "docs/nested/page.md",
            ".github/CONTRIBUTING.md",
            "PULL_REQUEST_TEMPLATE.md",
            "notes/sub/readme.md",
        ]

        # Root target exists, but relative ../blob/<branch>/<target> does NOT -> every doc must fail.
        repo = self._new_repo()
        self._write(repo, "TARGET.md", "# target\n")
        expected_broken = []
        for idx, doc in enumerate(non_template_docs):
            branch = f"b{idx}_{_pbtp110_rand_ident(rng, 4)}"
            href = f"../blob/{branch}/TARGET.md"
            self._write(repo, doc, f"[ref]({href})\n")
            expected_broken.append((doc, href))

        code, raw = _pbtp110_run(repo)
        out = raw.decode("utf-8")
        self.assertEqual(code, 1, f"non-template ../blob links must fail when relative file absent:\n{out}")
        self.assertIn(f"壊れたファイル参照 {len(expected_broken)} 件", out)
        for doc, href in expected_broken:
            self.assertIn(f"{doc}:1 -> {href}", out)

        # When the literal relative file actually exists at <dir>/../blob/<branch>/file.md, it must pass.
        repo2 = self._new_repo()
        branch = f"rel_{_pbtp110_rand_ident(rng, 5)}"
        self._write(repo2, "docs/sub/page.md", f"[literal](../blob/{branch}/real.md#sec)\n")
        self._write(repo2, f"docs/blob/{branch}/real.md", "# sec\n")
        code2, raw2 = _pbtp110_run(repo2)
        self.assertEqual(code2, 0, raw2.decode("utf-8", "replace"))

    def test_utf8_output_under_various_console_encodings(self):
        """PYTHONIOENCODING が cp932・ascii・latin-1・cp1252 等でも、
        例外で落ちず UTF-8 として読める出力を返す。"""
        rng = random.Random(11003)
        encodings = ["cp932", "ascii", "latin-1", "cp1252"]

        for idx, enc in enumerate(encodings):
            repo = self._new_repo()
            should_fail = idx % 2 == 1
            name = f"doc_{_pbtp110_rand_ident(rng, 4)}.md"
            if should_fail:
                self._write(repo, f"docs/{name}", "[broken](no_such_file.md)\n")
            else:
                self._write(repo, f"docs/{name}", "# 見出し\n[ok](#見出し)\n")

            code, raw = _pbtp110_run(repo, isolated=False, PYTHONIOENCODING=enc)
            text = raw.decode("utf-8")  # Must decode strictly as UTF-8 without replacement.
            self.assertNotIn("Traceback", text, f"encoding={enc} crashed:\n{text}")
            self.assertNotIn("UnicodeEncodeError", text, f"encoding={enc} failed to encode:\n{text}")
            expected_code = 1 if should_fail else 0
            self.assertEqual(code, expected_code, f"encoding={enc} exit={code}:\n{text}")
            self.assertIn("·", text, f"encoding={enc} lost UTF-8 middle dot:\n{text}")


if __name__ == "__main__":
    unittest.main()
