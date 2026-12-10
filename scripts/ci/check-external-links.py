#!/usr/bin/env python3
"""追跡されるマークダウン文書が指す外部リンク（http・https）がまだ生きているか点検する。

姉妹スクリプト `check-doc-links.py` はリポジトリ内の内部リンク・アンカーだけを見て、外部 URL は
設計上飛ばす（ネットワークに依存して flaky なので、マージゲートでは扱わない）。この
スクリプトがその別点検を担う。README 最上部・防御ガイド・detections README が
訪問者と防御者に辿る先として案内する外部リンク（注意喚起と報告の窓口 ipa.go.jp・
jpcert.or.jp・jvn.jp・ppc.go.jp、CISA KEV、OWASP・SigmaHQ・Suricata・MITRE・MISP、
GitHub バッジなど）が変質・移動・閉鎖されると、静かに壊れた
まま残る。それを定期的に、また手動で拾う。

点検対象 URL を選ぶ規則
- 追跡されるすべての `.md` を走査するが、fenced code block（``` または ~~~）とインラインコードスパン
  （`` `...` ``）の中の URL は飛ばす。中の URL はコマンド例・設定値・引用された外部
  資産（例: ちょっと質問の検証文書にある `id.redhaze.top`）であり、読者が辿る参照リンクではない。
- マークダウンのリンク・画像（`[text](url)`・`![alt](url)`）、自動リンク（`<url>`）、そして残った
  本文中の裸の URL から http・https アドレスを集める。
- 予約・プレースホルダのホストは除く: localhost・私設／ループバック IP（127.・10.・192.168.・
  169.254.・172.16〜31.・0.0.0.0・::1）、RFC 2606/6761 の予約（example.com/org/net/edu・
  `*.example.*`・`.test`・`.invalid`・`.local`・`.tld`）、点がなく FQDN でない名前（例: `target`）。

生きているかを確認する方法（MAINTAINING.md 8.2 の教訓をコードに移したもの）
公開サイトのなかには、HEAD リクエストや既定の User-Agent を拒否したり、リダイレクトしたり
するものがある。単純な確認は、生きているリンクを壊れたものと誤解しうる。そのためこのスクリプトは
**ブラウザ User-Agent で、GET で、リダイレクトを辿りながら** 確認する。状態は三つに分ける。
- OK: 最終状態が 2xx・3xx。リンクは有効。
- RESTRICTED: 401・403・405・429。ホストは生きているが、確認方法がサーバのアクセス方針（ボット遮断・
  メソッド拒否・速度制限）に阻まれただけで、壊れたリンクではない。報告はするが失敗には数えない。
- DOWN: 404・410・5xx（再試行後も）・DNS／接続／タイムアウト／SSL エラー（再試行後も）。実際に
  壊れている可能性が高い。

ネットワークエラー・5xx・429 は短い遅延を置いて再試し、一時的なちらつきと本当の障害を分ける。
標準ライブラリだけを使う。このスクリプトはリポジトリの **公開文書がすでに指している** 参照 URL にだけ
GET を送り生存を確認するだけで、どの対象もスキャン・探査しない。

既知の例外（allowlist）
`scripts/ci/external-links-allowlist.txt` に書いた URL が DOWN になると "ALLOWED" に分けて分類し、
strict の終了コードには入れない。所有していないため直せない既知の死んだ外部リンクを透明に記録し、定期の strict 点検が
その一つのために永久に赤くならず、**新しく壊れたリンクができたときだけ** 赤くなるようにする。

実行
- 既定（報告・終了コード 0）: `python3 -I scripts/ci/check-external-links.py`
- マージゲートではない定期／リリース点検（新しく壊れたリンクがあれば赤くする）: `--strict`（allowlist に
  ない DOWN が一つでもあれば終了コード 1）。RESTRICTED・ALLOWED は strict でも失敗に数えない。
- ネットワークなしで抽出集合だけをプレビュー: `--list`（呼び出しなしで点検対象 URL と出典を出力）。
"""
import argparse
import http.client
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from urllib.parse import urlsplit

# [text](url) 本文リンク（画像ではない）と ![alt](url) 画像。パスは空白・閉じ括弧の前まで。
MD_LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)")
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)")
# <https://...> 自動リンク。
AUTOLINK = re.compile(r"<(https?://[^>\s]+)>")
# 本文中の裸の URL。後続の句読点は後で剥がす。
BARE_URL = re.compile(r"https?://[^\s)>\]\"'`]+")
# インラインコードスパン `...`（単一バッククォート）。抽出の前に空白で消す。
INLINE_CODE = re.compile(r"`[^`]*`")
# 本文 URL の末尾につきやすい句読点。
TRAILING_PUNCT = ".,;:!?\"'»)]}>"

# IPv4 の私設／ループバック／リンクローカル帯（172.16〜31. は別パターン）。
PRIVATE_IPV4 = re.compile(r"^(127\.|10\.|192\.168\.|169\.254\.|0\.0\.0\.0$)")
PRIVATE_IPV4_172 = re.compile(r"^172\.(1[6-9]|2\d|3[01])\.")

BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36"
)

# ホストは生きているが、確認方法がサーバ方針に阻まれた状態コード（壊れではない）。
RESTRICTED_CODES = {401, 403, 405, 429}

ALLOWLIST_PATH = os.path.join("scripts", "external-links-allowlist.txt")


def load_allowlist(root: str) -> set:
    """直せない既知の DOWN URL 集合を読む（なければ空集合）。

    一行に URL 一つ。`#` 以降はコメント。空行とコメントだけの行は無視する。
    """
    path = os.path.join(root, ALLOWLIST_PATH)
    allow = set()
    if not os.path.exists(path):
        return allow
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split("#", 1)[0].strip()
            if line:
                allow.add(line)
    return allow


def strip_code(line: str) -> str:
    """fence の外の一行からインラインコードスパンを消す（中の URL は参照ではない）。"""
    return INLINE_CODE.sub(" ", line)


def is_checkable(url: str) -> bool:
    """予約・プレースホルダのホストを除き、実際に点検する価値のある外部 URL だけを残す。"""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    host = parts.hostname
    if not host:
        return False
    host = host.lower()
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if host == "::1":
        return False
    if PRIVATE_IPV4.match(host) or PRIVATE_IPV4_172.match(host):
        return False
    if host in ("example.com", "example.org", "example.net", "example.edu"):
        return False
    if host.endswith((".example.com", ".example.org", ".example.net", ".example")):
        return False
    if host.endswith((".test", ".invalid", ".local", ".localdomain", ".tld")):
        return False
    if "." not in host:  # FQDN でない裸の名前（例: target）
        return False
    return True


def extract(root: str, md_files: list) -> dict:
    """追跡 .md から、点検する外部 URL → [(ファイル, 行番号), ...] の辞書を作る。"""
    found = defaultdict(list)
    for md in md_files:
        with open(os.path.join(root, md), encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        in_fence = False
        for lineno, raw in enumerate(lines, 1):
            stripped = raw.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            line = strip_code(raw)
            candidates = []
            for pattern in (MD_LINK, MD_IMAGE, AUTOLINK):
                candidates.extend(m.group(1) for m in pattern.finditer(line))
            for m in BARE_URL.finditer(line):
                candidates.append(m.group(0).rstrip(TRAILING_PUNCT))
            for url in candidates:
                url = url.strip().rstrip(TRAILING_PUNCT)
                if is_checkable(url):
                    where = (md, lineno)
                    if where not in found[url]:
                        found[url].append(where)
    return found


def probe(url: str, timeout: float, retries: int, delay: float):
    """URL にブラウザ UA で GET を送り、(分類, 詳細) を返す。

    分類は "OK"・"RESTRICTED"・"DOWN"。ネットワークエラー・5xx・429 は再試行する。
    """
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": BROWSER_UA,
            "Accept": "*/*",
            "Accept-Language": "ko,en;q=0.8",
        },
    )
    last = ""
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = resp.getcode()
                if code in RESTRICTED_CODES:
                    return "RESTRICTED", f"HTTP {code}"
                return "OK", f"HTTP {code}"
        except urllib.error.HTTPError as exc:
            code = exc.code
            if code in RESTRICTED_CODES:
                return "RESTRICTED", f"HTTP {code}"
            if code >= 500 or code == 408:
                last = f"HTTP {code}"  # 一時的なことがあるので再試行
            else:
                return "DOWN", f"HTTP {code}"  # 404・410 などは確定。再試行不要
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            ssl.SSLError,
            socket.timeout,
            ConnectionError,
            TimeoutError,
            OSError,
        ) as exc:
            reason = getattr(exc, "reason", exc)
            last = f"{type(exc).__name__}: {reason}"
        if attempt < retries:
            time.sleep(delay * (attempt + 1))
    return "DOWN", last


def main() -> int:
    ap = argparse.ArgumentParser(description="追跡マークダウンの外部リンク生存点検")
    ap.add_argument("--strict", action="store_true",
                    help="DOWN が一つでもあれば終了コード 1（定期／リリース点検用）")
    ap.add_argument("--list", action="store_true",
                    help="ネットワーク呼び出しなしで、点検対象 URL と出典だけを出力")
    ap.add_argument("--timeout", type=float, default=15.0, help="リクエストのタイムアウト（秒）")
    ap.add_argument("--retries", type=int, default=2, help="ネットワークエラー・5xx・429 の再試行回数")
    ap.add_argument("--delay", type=float, default=0.5, help="呼び出し間・再試行間の基本遅延（秒）")
    args = ap.parse_args()

    root = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"], text=True
    ).strip()
    tracked = subprocess.check_output(["git", "ls-files"], cwd=root, text=True).splitlines()
    md_files = [f for f in tracked if f.endswith(".md")]

    allow = load_allowlist(root)
    found = extract(root, md_files)
    urls = sorted(found)
    print(f"追跡マークダウン {len(md_files)} 件から、点検対象の外部 URL {len(urls)} 件を収集")

    if args.list:
        for url in urls:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            tag = " [allowlist]" if url in allow else ""
            print(f"  {url}{tag}  ({where})")
        return 0

    results = {"OK": [], "RESTRICTED": [], "ALLOWED": [], "DOWN": []}
    for i, url in enumerate(urls):
        if i:
            time.sleep(args.delay)  # 呼び出し間の短い遅延（サンドボックスの速度制限を避ける）
        verdict, detail = probe(url, args.timeout, args.retries, args.delay)
        if verdict == "DOWN" and url in allow:
            verdict = "ALLOWED"  # 直せない既知の上流継承 DOWN
        results[verdict].append((url, detail))
        print(f"  [{verdict:10}] {url} — {detail}")

    print(
        f"\n要約: OK {len(results['OK'])} · RESTRICTED {len(results['RESTRICTED'])} · "
        f"ALLOWED {len(results['ALLOWED'])} · DOWN {len(results['DOWN'])}"
    )
    if results["RESTRICTED"]:
        print("RESTRICTED（ホストは生存、確認方法が拒否された。壊れたリンクではない）:")
        for url, detail in results["RESTRICTED"]:
            print(f"  {url} — {detail}")
    if results["ALLOWED"]:
        print("ALLOWED（allowlist に記した既知の DOWN。直せないため strict から除外）:")
        for url, detail in results["ALLOWED"]:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            print(f"  {url} — {detail}  (参照: {where})")
    if results["DOWN"]:
        print("DOWN（壊れている可能性が高い。確認が必要）:")
        for url, detail in results["DOWN"]:
            where = ", ".join(f"{f}:{ln}" for f, ln in found[url])
            print(f"  {url} — {detail}  (参照: {where})")

    if args.strict and results["DOWN"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
