#!/usr/bin/env python3
"""web/messages の日本語カタログ（ja.json）を検査する。

画面の言語は日本語だけなので、比べる相手のカタログはない。見るのは次の 1 点である。

- ハングル: `ja.json` の値にハングルが残っていてはならない。

ほかのロケールを足すときは、TARGETS に名前を入れると、キー集合を ja.json と比べる。

標準ライブラリだけを使い、ネットワークには接続しない。
実行: `python3 -I scripts/ci/check-i18n-parity.py [メッセージディレクトリ]`
（既定はリポジトリルートの `web/messages`。）
"""
import json
import os
import re
import sys

# 基準（ja.json）とキー集合を比べるカタログ。いまは日本語だけなので空。
TARGETS = ()
# 字母・互換字母・音節。検出そのものは残し、日本語カタログに韓国語が戻る退行を止める。
HANGUL = re.compile(r"[\u1100-\u11ff\u3130-\u318f\uac00-\ud7a3]")
# `{name` までだけ取る。入れ子の ICU 本文の文言は訳されるので、引数名だけを比較する。
PLACEHOLDER = re.compile(r"\{\s*([A-Za-z0-9_]+)")
TAG = re.compile(r"</?([A-Za-z][A-Za-z0-9]*)\s*/?>")


def flatten(obj, prefix=()):
    for key, value in obj.items():
        path = prefix + (key,)
        if isinstance(value, dict):
            yield from flatten(value, path)
        else:
            yield ".".join(path), value


def load(path):
    with open(path, encoding="utf-8") as fh:
        return dict(flatten(json.load(fh)))


def main() -> int:
    if len(sys.argv) > 1:
        base = os.path.abspath(sys.argv[1])
    else:
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        base = os.path.join(root, "web", "messages")

    ja_path = os.path.join(base, "ja.json")
    if not os.path.exists(ja_path):
        print(f"基準の ja.json がありません: {ja_path}")
        return 1
    ja = load(ja_path)
    problems = 0
    for key, value in ja.items():
        if isinstance(value, str) and HANGUL.search(value):
            print(f"[ja] ハングル残存: {key}")
            problems += 1

    for name in TARGETS:
        path = os.path.join(base, f"{name}.json")
        if not os.path.exists(path):
            print(f"[{name}] ファイルがありません: {path}")
            problems += 1
            continue
        other = load(path)
        missing = sorted(set(ja) - set(other))
        extra = sorted(set(other) - set(ja))
        for key in missing:
            print(f"[{name}] 欠落: {key}")
        for key in extra:
            print(f"[{name}] 余分: {key}")
        problems += len(missing) + len(extra)
        print(f"[{name}] キー {len(other)} 件（基準 {len(ja)} 件）")

    if problems:
        print(f"\n問題 {problems} 件")
        return 1
    print(f"ja.json（キー {len(ja)} 件）にハングルは残っていません。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
