#!/usr/bin/env python3
"""リポジトリ内マークダウン文書の内部リンク・画像・アンカー参照の整合性を検査する。

追跡されるすべての `.md` 文書を走査し、次の二つを確認する。

1. リポジトリ内の別ファイルを指す相対パスリンク（`[text](path)`）と画像
   参照（`![alt](path)`・`<img src="path">`）が、実在するファイルを指しているか。
2. 文書アンカーリンク（`[text](#heading)`・`[text](other.md#heading)`）が、対象 `.md`
   文書に実際にある見出しを指しているか。アンカー slug は GitHub の規則
   （小文字化 → `\\p{Word}`・ハイフン・空白以外を除く → 空白をハイフンにし、
   同じ slug が重なれば出現順に `-1`・`-2` を付ける）を標準ライブラリで
   再現して作る。

壊れた参照が一つでもあれば終了コード 1 で終わるので、CI のマージゲート
（`.github/workflows/ci.yml` の `docs-and-scripts` ジョブ）と貢献者のローカル検証にそのまま使える。

PR テンプレート（`.github/PULL_REQUEST_TEMPLATE.md`）だけは、相対リンクの読み方が違う。
テンプレートは PR の本文になり、GitHub は本文のリンクを `…/pull/<番号>` から解決する。
そのためリポジトリ内のファイルを `../blob/<ブランチ>/<パス>` と書くので、この形のリンクは
`<パス>` をリポジトリのルートから探す。

検査対象でないもの:
- 外部 URL（`http://`・`https://`・`mailto:`・`tel:`・`data:`）: ネットワークに依存して
  flaky なので、この決定的なゲートでは扱わない。外部リンクの状態は別に点検する。
- `.md` でないファイルを指すリンクの `#` 以降の断片（例: ソースコードの行番号）: 見出し
  アンカーではないので、ファイルの実在だけを確認し、アンカーは検査しない。
- 画像参照の `#` 断片: 画像に見出しアンカーは意味がない。
- fenced code block（``` または ~~~ で囲んだブロック）の中の例示リンク・見出し形の注釈:
  実際の参照・見出しではなくコード例なので飛ばす。

標準ライブラリだけを使い、ネットワークには接続しない。実行: `python3 -I scripts/ci/check-doc-links.py`
"""
import os
import re
import subprocess
import sys
import unicodedata
from collections import defaultdict

# [text](path) のうち画像（`![...]`）でないリンク。パスは空白の前まで（タイトル "..." を除く）。
MD_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)")
# ![alt](path) の画像リンク。
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")
# <img ... src="path" ...> の HTML 画像。
HTML_IMAGE = re.compile(r"<img[^>]*\bsrc=[\"']([^\"']+)[\"']", re.IGNORECASE)

# ネットワーク・非ファイルスキーム。アンカー（`#`）は同一文書参照なのでここには入れない。
EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "tel:", "data:")

ATX_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
# 見出しテキストの中のインラインマークダウンを除き、純粋なテキストだけを残す。
MD_INLINE_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")


# PR の本文になる文書。GitHub は本文の相対リンクを `…/pull/<番号>` から解決するので、
# リポジトリ内のファイルを `../blob/<ブランチ>/<パス>` と書く。
PR_BODY_DOC = ".github/PULL_REQUEST_TEMPLATE.md"
PR_BODY_BLOB = re.compile(r"\.\./blob/[^/]+/(.+)")


def is_external(target: str) -> bool:
    return target.startswith(EXTERNAL_PREFIXES)


def repo_path(md: str, file_part: str) -> str:
    """文書 `md` の中のリンク `file_part` が指す、リポジトリのルートからのパスを返す。"""
    if md == PR_BODY_DOC:
        blob = PR_BODY_BLOB.fullmatch(file_part)
        if blob:
            return os.path.normpath(blob.group(1))
    return os.path.normpath(os.path.join(os.path.dirname(md), file_part))


def _is_word_char(ch: str) -> bool:
    """GitHub のアンカー slug 規則が残す `\\p{Word}` 文字かどうかを判定する。

    Ruby 正規表現 `\\p{Word}` = Letter(L*) + Mark(M*) + Decimal_Number(Nd)
    + Connector_Punctuation(Pc) + Join_Control(U+200C・U+200D)。ハングル・漢字・
    アンダースコア・絵文字の variation selector（Mn）などは、そのまま残る。
    """
    if ch == "_":
        return True
    if ch in ("‌", "‍"):
        return True
    category = unicodedata.category(ch)
    if category[0] in ("L", "M"):
        return True
    return category in ("Nd", "Pc")


def slugify(text: str) -> str:
    """見出しテキストを GitHub のアンカー slug に変換する（重複接尾の処理は除く）。"""
    text = text.strip().lower()
    out = []
    for ch in text:
        if ch == " ":
            out.append("-")
        elif ch == "-" or _is_word_char(ch):
            out.append(ch)
    return "".join(out)


def heading_slugs(root: str, md: str) -> set:
    """ファイルのすべての ATX 見出しから GitHub アンカー slug の集合を作る。

    同じ slug が重なれば、GitHub と同じく出現順に `-1`・`-2` を付ける。
    """
    slugs = set()
    counts = defaultdict(int)
    in_fence = False
    with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            match = ATX_HEADING.match(line.rstrip("\n"))
            if not match:
                continue
            raw = match.group(2)
            raw = MD_INLINE_LINK.sub(r"\1", raw)
            raw = raw.replace("`", "").replace("*", "").replace("_", "")
            base = slugify(raw)
            seen = counts[base]
            counts[base] += 1
            slugs.add(base if seen == 0 else f"{base}-{seen}")
    return slugs


def main() -> int:
    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    tracked = subprocess.check_output(
        ["git", "ls-files"], cwd=root, text=True
    ).splitlines()
    md_files = [f for f in tracked if f.endswith(".md")]

    slug_cache: dict = {}

    def slugs_of(md_path: str) -> set:
        if md_path not in slug_cache:
            slug_cache[md_path] = heading_slugs(root, md_path)
        return slug_cache[md_path]

    checked_files = 0
    checked_anchors = 0
    broken_files = []
    broken_anchors = []
    for md in md_files:
        with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        in_fence = False
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for pattern in (MD_LINK, MD_IMAGE, HTML_IMAGE):
                for match in pattern.finditer(line):
                    target = match.group(1).strip()
                    if is_external(target):
                        continue

                    if target.startswith("#"):
                        file_part, anchor = "", target[1:]
                    elif "#" in target:
                        file_part, anchor = target.split("#", 1)
                    else:
                        file_part, anchor = target, ""
                    file_part = file_part.split("?", 1)[0]
                    anchor = anchor.strip()

                    # 指している .md 文書（アンカー検査の対象）。別ファイルへのリンクならそのファイル、
                    # ファイル断片のない `#アンカー` なら自分の文書。
                    target_md = None
                    if file_part:
                        checked_files += 1
                        linked = repo_path(md, file_part)
                        if not os.path.exists(os.path.join(root, linked)):
                            broken_files.append((md, lineno, target))
                            continue
                        if file_part.endswith(".md"):
                            target_md = linked
                    else:
                        target_md = md

                    # アンカーは本文リンク（MD_LINK）にだけ意味がある。画像参照の
                    # `#` 断片は飛ばす。
                    if anchor and target_md is not None and pattern is MD_LINK:
                        checked_anchors += 1
                        if anchor not in slugs_of(target_md):
                            broken_anchors.append((md, lineno, target, target_md))

    print(
        f"追跡マークダウン {len(md_files)} 件 · ファイル参照 {checked_files} 件 · "
        f"アンカー参照 {checked_anchors} 件を検査"
    )
    if broken_files:
        print(f"壊れたファイル参照 {len(broken_files)} 件 — 指しているファイルがリポジトリにありません:")
        for md, lineno, target in broken_files:
            print(f"  {md}:{lineno} -> {target}")
    if broken_anchors:
        print(f"壊れたアンカー参照 {len(broken_anchors)} 件 — 対象文書にその見出しがありません:")
        for md, lineno, target, target_md in broken_anchors:
            print(f"  {md}:{lineno} -> {target}  (対象: {target_md})")
    if broken_files or broken_anchors:
        return 1
    print("壊れた参照 0 — すべての内部リンク・画像・アンカーが実在する対象を指しています。")
    return 0


if __name__ == "__main__":
    # 結果は UTF-8 で出す。Windows の既定（cp932 など）は「·」を表せず、出力をパイプへ
    # つないだとき（pre-commit・リダイレクト）に、結果の表示で落ちていた。
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
