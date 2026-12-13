#!/usr/bin/env python3
"""静的エクスポートしたウェブ UI（`web/out`）の HTML に、ロケールに応じた文字漏れがないか検査する。

このリポジトリの UI は日本語である。検査は常に **ハングル** の漏れを探す
（ロケール未指定、`--locale ja`、廃止した `--locale ko` を含む）。
韓国語ビルド用の漢字検査は行わない。日本語の漢字を漏れと誤認しないためである。

韓国語版の中核は「ユーザーに見える画面に中国語がない」ことだった
（バックログ B4 が定めた `out` HTML の漢字 0）。日本語版では、既定の画面に韓国語が
残ってはならない。その性質を目視だけに任せると、文字列のハードコードや訳漏れの退行が
次の人が見つけるまで静かに壊れたまま残る。このスクリプトはその退行をマージゲートで止める。

検査方法
---------
`web/out` 以下のすべての `.html` の **生の内容**（描画済みマークアップだけでなく、
インラインスクリプトと React Server Components のフライトデータまで）を走査する。
対象文字が一つでもあれば終了コード 1 で終わる。生の内容をそのまま見るのは、
ユーザーに見えるテキストがフライトデータ（JSON 状の文字列）に載って HTML と
一緒に届くからである。タグだけ剥がすとその経路の漏れを見逃す。

検査範囲の外（正直な限界）
-----------------------
このゲートは静的エクスポートの成果物だけを見る。そのため **MOCK モード
（`NEXT_PUBLIC_MOCK=1`、公開デモが使うモード）でブラウザが実行中に描く内容**
までは検査できない。`web/src/lib/mock/data.ts`・`handler.ts` と各ページの
ハードコードされたサンプルは、ハイドレーション後に `useEffect` が `mockHandle()`
で取得して React 状態として描画するので、`out` HTML ではなく実行時 JS バンドルに
だけ載る。この経路で入った対象文字は、このゲートを通過する
（過去の公開デモでは `/system/logs` のサンプルログに中国語が静かに残っており、
バックログ G114 で韓国語に直した）。

その表面はソースレビューで守る。描画対象ファイル（`web/src` の `.tsx`・クライアントデータ）に
残る中国語は、次のいずれかである: コードコメント、`t.has(...)` で塞がれて実際には
使われない i18n フォールバック、バックエンドのワイヤ形式トークン（チャットメンションの
分類ラベル・`[模型]` 決定出典センチネル）、locale が `zh` のときだけ見える分岐リテラル、
または性能を保つために訳さないエージェントの頭脳（段 [A]）プロンプトをそのまま映すミラー。
どれにも当てはまらず画面に見える中国語は韓国語へ訳す（バックログ G115 がこの分類を全件確認した）。
日本語ビルドで画面に残ったハングルは、日本語へ訳す。

許容・検出範囲
-------------
- **既定（空または `ja`）はハングルを検出する。** 字母（U+1100–U+11FF）、互換字母
  （U+3130–U+318F）、音節（U+AC00–U+D7A3）。日本語 UI の漢字はこの経路の対象外である。
- **`--locale ko` は漢字（CJK 漢字）だけを検出する。** 統合漢字と拡張 A（`㐀`–`鿿`）、
  互換漢字（U+F900–U+FAFF = `豈`–`﫿`）、補助平面の拡張 B 以降（`𠀀`–）。
  ハングルのブロックと漢字のブロックは Unicode で重ならないので、漢字だけを見れば
  ハングルは通る。仮名・全角句読点は漢字ではないので、このゲートの対象ではない
  （原文保存のコードブロックや証拠引用に混ざって偽陽性になるのを避けるため、範囲を漢字に絞る）。

上流保存が必要な意図的な漢字
-----------------------------
韓国語ビルド（`--locale ko`）では `ALLOWED_HAN` に入れた漢字だけを通す。いま `out` HTML に
意図して残す漢字はなく、許可一覧は空である。今後、性能保存のために原文（中国語）を
画面に残す場合（例: 言語スイッチャーの `中文` ラベル）は、その文字を下の `ALLOWED_HAN` に
追加し、残す理由をコメントに書く。ゲートを厳しく保ったまま、意図した例外だけを狭く通せる。
日本語ビルド（空または `ja`）では `ALLOWED_HAN` は使わず、ハングルは例外なく漏れとして扱う。

標準ライブラリだけを使い、ネットワークには接続しない。
実行: `python3 -I scripts/ci/check-web-cjk.py [out ディレクトリ] [--locale ja]`
（パスを省略するとリポジトリルートの `web/out`。CI は `web` 作業ディレクトリから
`python3 -I ../scripts/ci/check-web-cjk.py` で呼ぶ。廃止した `--locale ko` を渡しても、
ハングル検査のまま動く。）
"""
import os
import re
import subprocess
import sys

# CJK 漢字ブロックだけ。ハングル（U+AC00–U+D7A3）・仮名・全角句読点は含まれない。
# 範囲: 拡張 A + 統合漢字（U+3400–U+9FFF = 㐀–鿿）、互換漢字（U+F900–U+FAFF = 豈–﫿）、
#       補助平面の拡張 B 以降（U+20000–U+2FFFF）。
# `--locale ko` の韓国語ビルドで使う。既定（空または ja）は下の HANGUL を使う。
HAN = re.compile(r"[㐀-鿿豈-﫿\U00020000-\U0002ffff]")

# 日本語版の検査で検出するハングル: 字母（U+1100–U+11FF）、互換字母（U+3130–U+318F）、音節（U+AC00–U+D7A3）。
HANGUL = re.compile(r"[\u1100-\u11ff\u3130-\u318f\uac00-\ud7a3]")

# 画面にわざと残す漢字（例: 言語スイッチャー `中文`）。いまは空。
# 空だと、韓国語ビルドではどの漢字もゲートに掛かる。例外を足すときは文字と理由を一緒に書く。
# 日本語ビルド（空または ja）では使わない。
# 例) ALLOWED_HAN = {"中", "文"}  # 言語スイッチャーの「中文」ラベル（上流対照用）
ALLOWED_HAN: set = set()


def parse_args():
    """(out ディレクトリ引数または None, locale) を返す。"""
    # 未指定は既定の日本語ビルド。ko だけ韓国語 UI の漢字漏れ検査。
    locale = os.environ.get("NEXT_PUBLIC_LOCALE", "")
    paths = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--locale" and i + 1 < len(args):
            locale = args[i + 1]
            i += 2
            continue
        paths.append(args[i])
        i += 1
    return (paths[0] if paths else None), locale


def find_out_dir(arg) -> str:
    """検査する `out` ディレクトリを決める。

    引数でパスを渡せばそれを使い、なければ git リポジトリルートの `web/out` を使う。
    """
    if arg:
        return os.path.abspath(arg)
    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    return os.path.join(root, "web", "out")


def main() -> int:
    arg, locale = parse_args()
    # 日本語版のゲートはハングル検出だけ。ko は廃止したので、漢字検査へ切り替えない
    # （日本語の漢字を漏れとして落とさない）。検出正規表現 HANGUL 自体は残す。
    if locale not in ("", "ja", "ko"):
        print(f"警告: 未知のロケール {locale!r} です。日本語版としてハングルを検査します。")
    elif locale == "ko":
        print("注意: 韓国語ロケールは廃止しました。ハングルの漏れを検査します。")
    leak = HANGUL
    kind_name = "ハングル"
    out_dir = find_out_dir(arg)
    if not os.path.isdir(out_dir):
        print(
            f"エラー: 検査するディレクトリがありません — {out_dir}\n"
            "先に `npm run build:static` で静的エクスポートを作ってから実行してください。"
        )
        return 2

    checked = 0
    offenders = []  # (相対パス, 漏れ文字数, 種類のプレビュー)
    for dirpath, _dirnames, filenames in os.walk(out_dir):
        for name in filenames:
            if not name.endswith(".html"):
                continue
            checked += 1
            path = os.path.join(dirpath, name)
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
            found = leak.findall(text)
            if found:
                rel = os.path.relpath(path, out_dir)
                kinds = "".join(sorted(set(found)))
                offenders.append((rel, len(found), kinds))

    print(f"検査した HTML {checked} 件（対象: {out_dir}）")
    if offenders:
        print(f"{kind_name}の漏れ {len(offenders)} ファイル — ユーザーに見える HTML に{kind_name}があります:")
        for rel, count, kinds in offenders:
            preview = kinds if len(kinds) <= 30 else kinds[:30] + "…"
            print(f"  out/{rel}: {kind_name} {count} 件 · 種類 {preview}")
        print("\n日本語に訳してください。日本語ビルドの HTML に韓国語が残っていてはいけません。")
        return 1
    if checked == 0:
        print("警告: 検査した HTML がありません — ビルドが完了しているか確認してください。")
        return 2
    print("ハングルの漏れ 0 — ユーザーに見える HTML に韓国語は残っていません。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
