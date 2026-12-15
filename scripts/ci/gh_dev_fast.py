#!/usr/bin/env python3
"""GitHub GraphQL/REST API を直接使って PR 作成・署名付き差分 push・トリアージ・
失敗ジョブログ抽出・失敗ジョブ再実行を高速化する開発用 CLI。

特徴:
- Python 3 標準ライブラリのみ（外部パッケージ依存ゼロ）
- 永続 TLS (HTTP/1.1 Keep-Alive) 接続 + 単一 GraphQL クエリで通信往復を最小化
- 既存ブランチへの再 push 時は直前コミットのマニフェストと照合し、差分ファイルのみを
  `createCommitOnBranch`（GitHub Verified 署名）でアップロード
- 認証トークンは `GH_TOKEN` / `GITHUB_TOKEN` または `gh auth token` からメモリ上のみで取得し、
  ファイル・標準出力・例外メッセージ・リダイレクト先外部ホストへ一切送出しない

使い方:
  python3 scripts/ci/gh_dev_fast.py status
  python3 scripts/ci/gh_dev_fast.py triage 322
  python3 scripts/ci/gh_dev_fast.py push-pr --worktree <dir> --branch <name> --message <msg> --title <t> --body <b> --draft
  python3 scripts/ci/gh_dev_fast.py push-batch --manifest <path.json>
  python3 scripts/ci/gh_dev_fast.py rerun-failed 322

push-pr の前提と限界:
- 変更したファイルは、作業ツリーの中身で丸ごと置き換える（git のようなマージはしない）。
  手元が古いと、リモートの変更を黙って巻き戻すので、次のどれかのときだけ送る。
    - 新しいブランチ：作業ツリーの HEAD が、リモートのベースの先頭と同じ。
    - 既存のブランチ：作業ツリーの HEAD が、リモートのブランチの先頭と同じ。
    - 既存のブランチ：この作業ツリーの前回の push の記録が、リモートのブランチの今の先頭を
      指していて、その push が上の検査を通っていて、HEAD がそのときから動いていない。
  断られたら、変更を退避して作業ツリーをリモートに合わせ、変更を戻してからやり直す
  （例：git stash → git fetch → git switch --detach origin/<ブランチ> → git stash pop。
  新しいブランチなら、合わせる先は origin/<ベース>）。戻すときに競合したら、手で解く。
- `--allow-stale-base` は、検査に落ちても送る。巻き戻しが起きないと分かっているときだけ使う。
  検査に落ちたのを指定で通した push の記録は、あとの push を通す根拠にならない
  （次も指定が要る）。
- 送る中身は、`git add -A` のあとのインデックスから読む（git がコミットする中身と同じ。
  改行の変換や .gitattributes を通したあとのもの）。パスはリポジトリの根から数えるので、
  `--worktree` に下のフォルダーを渡しても同じ。一覧にある拡張子のテキストは、さらに
  CRLF を LF にそろえる。
- `--base` のブランチがリモートに無ければ断る（既定のブランチへは切り替えない）。
- 検査が見るのは HEAD だけ。`git reset --soft` などで HEAD だけを動かすと、検査は通っても
  古い中身を送る。
- 記録は作業ツリーごとに持つ（git の作業ツリー別のフォルダーの gh-dev-fast/）。記録を
  失うと、HEAD がリモートのブランチの先頭と同じでない限り断る。
- 作業ツリーで `git add -A` を実行する（.gitignore に無い未追跡のファイルも送る対象になる）。
- コミットの署名は GitHub の側の鍵で付く（Verified）。手元の GPG 鍵の署名ではない。
- 新しいファイルに実行ビットは付けられず、リンクをリンクとして送ることもできない
  （リンクは、先のパスを書いた通常のファイルになる）。どちらかが要る変更は、git で push する。
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

API_HOST = "api.github.com"
USER_AGENT = "liminwall-gh-dev-fast/1.0"
TEXT_EXTS = {
    ".go", ".ts", ".tsx", ".mjs", ".cjs", ".js", ".json", ".md",
    ".yml", ".yaml", ".sh", ".py", ".sql", ".css", ".txt", ".ps1",
}
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
TS_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+")
CONFLICT_MARKER_RE = re.compile(rb"(?m)^<<<<<<< ")
JOB_URL_RE = re.compile(r"/actions/runs/(\d+)/job/(\d+)")
FAILURE_LINE_RE = re.compile(
    r"(^--- FAIL:|^\s*FAIL\b|^Error:|error\[|Process completed with exit code [1-9]|"
    r"AssertionError|Traceback \(most recent call last\)|panic:|✖|not ok \d+|テストが失敗したパッケージ:)",
    re.IGNORECASE,
)

STATUS_QUERY = """
query($owner: String!, $repo: String!, $limit: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequests(states: OPEN, first: $limit, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        number
        title
        url
        isDraft
        headRefName
        baseRefName
        mergeStateStatus
        reviewDecision
        updatedAt
        reviewThreads(first: 50) {
          nodes { isResolved }
        }
        commits(last: 1) {
          nodes {
            commit {
              oid
              signature { isValid state }
              statusCheckRollup {
                state
                contexts(first: 50) {
                  nodes {
                    __typename
                    ... on CheckRun { name status conclusion startedAt completedAt detailsUrl }
                    ... on StatusContext { context state targetUrl }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""

TRIAGE_QUERY = """
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      number
      title
      url
      state
      isDraft
      headRefName
      baseRefName
      mergeStateStatus
      reviewDecision
      commits(last: 1) {
        nodes {
          commit {
            oid
            messageHeadline
            signature { isValid state }
            statusCheckRollup {
              state
              contexts(first: 100) {
                nodes {
                  __typename
                  ... on CheckRun { name status conclusion startedAt completedAt detailsUrl }
                  ... on StatusContext { context state targetUrl }
                }
              }
            }
          }
        }
      }
      reviewThreads(first: 100) {
        nodes {
          isResolved
          isOutdated
          path
          line
          comments(first: 5) {
            nodes {
              author { login }
              body
              url
            }
          }
        }
      }
    }
  }
}
"""

PREFLIGHT_QUERY = """
query($owner: String!, $repo: String!, $baseRef: String!, $headRef: String!, $headName: String!) {
  repository(owner: $owner, name: $repo) {
    id
    defaultBranchRef { name target { oid } }
    baseRefObj: ref(qualifiedName: $baseRef) { target { oid } }
    headRefObj: ref(qualifiedName: $headRef) { target { oid } }
    pullRequests(headRefName: $headName, states: OPEN, first: 1) {
      nodes { number url isDraft baseRefName }
    }
  }
}
"""

CREATE_COMMIT_MUTATION = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) {
    commit {
      oid
      signature { isValid state }
    }
  }
}
"""

CREATE_PR_MUTATION = """
mutation($input: CreatePullRequestInput!) {
  createPullRequest(input: $input) {
    pullRequest { number url isDraft }
  }
}
"""


class GitHubAPIError(RuntimeError):
    """Sanitized GitHub API failure (never carries raw auth tokens)."""


def _redact(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "[REDACTED]")
    return text


def resolve_token() -> str:
    for env_key in ("GH_TOKEN", "GITHUB_TOKEN", "GITHUB_API_KEY"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    proc = subprocess.run(
        ["gh", "auth", "token"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise GitHubAPIError("GitHub API キー/トークンを取得できませんでした（GH_TOKEN / GITHUB_TOKEN 設定または gh auth login を確認してください）")
    return proc.stdout.strip()


def detect_repo(cwd: Path | None = None) -> tuple[str, str]:
    proc = subprocess.run(
        ["git", "config", "--get", "remote.origin.url"],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    raw = proc.stdout.strip()
    m = re.search(r"github\.com[:/]([^/]+)/([^/\s]+?)(?:\.git)?$", raw)
    if not m:
        raise GitHubAPIError("remote.origin.url から owner/repo を特定できません。--repo owner/name を指定してください")
    return m.group(1), m.group(2)


def parse_repo(spec: str | None, cwd: Path | None = None) -> tuple[str, str]:
    if not spec:
        return detect_repo(cwd)
    parts = spec.strip().split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise GitHubAPIError(f"不正な --repo 指定です: {spec!r}（owner/repo 形式で指定してください）")
    return parts[0], parts[1]


class GitHubClient:
    """Thread-local keep-alive HTTP/HTTPS GitHub API client using stdlib only."""

    def __init__(
        self,
        token: str,
        *,
        host: str = API_HOST,
        port: int | None = None,
        use_https: bool = True,
        timeout: float = 30.0,
        allow_insecure_redirects: bool = False,
    ) -> None:
        self._token = token
        self.host = host
        self.port = port
        self.use_https = use_https
        self.timeout = timeout
        self.allow_insecure_redirects = allow_insecure_redirects
        self._ssl_ctx = ssl.create_default_context() if use_https else None
        self._local = threading.local()
        self._all_conns: list[http.client.HTTPConnection] = []
        self._conn_lock = threading.Lock()
        self.request_count = 0
        self._count_lock = threading.Lock()

    def _conn(self) -> http.client.HTTPConnection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            if self.use_https:
                conn = http.client.HTTPSConnection(
                    self.host, self.port or 443, timeout=self.timeout, context=self._ssl_ctx
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port or 80, timeout=self.timeout)
            self._local.conn = conn
            with self._conn_lock:
                self._all_conns.append(conn)
        return conn

    def _reset_conn(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            with self._conn_lock:
                if conn in self._all_conns:
                    self._all_conns.remove(conn)
            self._local.conn = None

    def close(self) -> None:
        self._reset_conn()
        with self._conn_lock:
            conns = list(self._all_conns)
            self._all_conns.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass

    def _raw_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        *,
        accept: str = "application/vnd.github+json",
    ) -> tuple[int, dict[str, str], bytes]:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": accept,
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
            "Connection": "keep-alive",
        }
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"

        last_err: Exception | None = None
        for attempt in range(2):
            try:
                conn = self._conn()
                conn.request(method, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                with self._count_lock:
                    self.request_count += 1
                return resp.status, resp_headers, data
            except (http.client.HTTPException, OSError) as exc:
                last_err = exc
                self._reset_conn()
                if attempt == 0 and method in ("GET", "HEAD"):
                    continue
                raise GitHubAPIError(_redact(f"GitHub API 通信失敗 ({method} {path}): {exc}", self._token)) from None
        raise GitHubAPIError(_redact(f"GitHub API 通信失敗: {last_err}", self._token))

    def rest_json(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict | list | None]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        status, _, data = self._raw_request(method, path, body=body)
        if status >= 400:
            msg = _redact(data.decode("utf-8", "replace")[:400], self._token)
            raise GitHubAPIError(f"GitHub REST {method} {path} failed ({status}): {msg}")
        if not data:
            return status, None
        return status, json.loads(data.decode("utf-8"))

    def graphql(self, query: str, variables: dict) -> dict:
        body = json.dumps({"query": query, "variables": variables}, separators=(",", ":")).encode("utf-8")
        status, _, data = self._raw_request("POST", "/graphql", body=body)
        if status >= 400:
            msg = _redact(data.decode("utf-8", "replace")[:400], self._token)
            raise GitHubAPIError(f"GitHub GraphQL failed ({status}): {msg}")
        parsed = json.loads(data.decode("utf-8"))
        if parsed.get("errors"):
            err_txt = _redact(json.dumps(parsed["errors"], ensure_ascii=False)[:500], self._token)
            raise GitHubAPIError(f"GitHub GraphQL errors: {err_txt}")
        return parsed.get("data") or {}

    def fetch_job_log(self, owner: str, repo: str, job_id: int) -> str:
        """Fetch raw Actions job log, stripping Authorization on cross-origin redirects."""
        path = f"/repos/{owner}/{repo}/actions/jobs/{job_id}/logs"
        status, headers, data = self._raw_request("GET", path, accept="application/vnd.github+json")
        if status in (301, 302, 303, 307, 308):
            loc = headers.get("location", "")
            if not loc:
                raise GitHubAPIError(f"job {job_id} log redirect missing Location")
            parsed = urllib.parse.urlparse(loc)
            if parsed.scheme != "https" and not self.allow_insecure_redirects:
                raise GitHubAPIError(f"非 HTTPS リダイレクト先へのログ取得を拒否しました: {parsed.scheme}")
            if not parsed.hostname:
                raise GitHubAPIError("リダイレクト先ホストが空です")
            # SECURITY: Do NOT send GitHub Bearer token to pre-signed redirect targets.
            r_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            r_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            if parsed.scheme == "https":
                rconn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    parsed.hostname, r_port, timeout=self.timeout, context=ssl.create_default_context()
                )
            else:
                rconn = http.client.HTTPConnection(parsed.hostname, r_port, timeout=self.timeout)
            try:
                rconn.request("GET", r_path, headers={"User-Agent": USER_AGENT})
                rresp = rconn.getresponse()
                rdata = rresp.read()
                if rresp.status >= 400:
                    raise GitHubAPIError(f"job {job_id} redirected log fetch failed ({rresp.status})")
                return rdata.decode("utf-8", "replace")
            finally:
                rconn.close()
        if status >= 400:
            raise GitHubAPIError(f"job {job_id} log fetch failed ({status})")
        return data.decode("utf-8", "replace")


def duration_sec(started: str | None, completed: str | None) -> int | None:
    if not started or not completed:
        return None
    try:
        t0 = datetime.fromisoformat(started.replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(completed.replace("Z", "+00:00"))
        return max(0, int(round((t1 - t0).total_seconds())))
    except ValueError:
        return None


def summarize_checks(contexts: list[dict]) -> dict:
    passed = failed = pending = neutral = 0
    items = []
    for ctx in contexts:
        if ctx.get("__typename") == "CheckRun":
            name = ctx.get("name", "")
            status = ctx.get("status", "")
            concl = ctx.get("conclusion") or ""
            url = ctx.get("detailsUrl") or ""
            dur = duration_sec(ctx.get("startedAt"), ctx.get("completedAt"))
            if status != "COMPLETED":
                pending += 1
                state = "PENDING"
            elif concl in ("SUCCESS", "SKIPPED"):
                passed += 1
                state = concl
            elif concl == "NEUTRAL":
                neutral += 1
                state = "NEUTRAL"
            else:
                failed += 1
                state = concl or "FAILURE"
            run_id = job_id = None
            m = JOB_URL_RE.search(url)
            if m:
                run_id, job_id = int(m.group(1)), int(m.group(2))
            items.append({
                "name": name,
                "state": state,
                "duration_sec": dur,
                "run_id": run_id,
                "job_id": job_id,
                "url": url,
            })
        else:
            name = ctx.get("context", "")
            st = (ctx.get("state") or "").upper()
            if st == "SUCCESS":
                passed += 1
            elif st in ("PENDING", "EXPECTED"):
                pending += 1
            else:
                failed += 1
            items.append({
                "name": name,
                "state": st,
                "duration_sec": None,
                "run_id": None,
                "job_id": None,
                "url": ctx.get("targetUrl") or "",
            })
    return {
        "passed": passed,
        "failed": failed,
        "pending": pending,
        "neutral": neutral,
        "items": items,
    }


def extract_log_excerpt(raw_log: str, max_lines: int = 35) -> list[str]:
    clean_lines = [ANSI_RE.sub("", line).rstrip("\r") for line in raw_log.splitlines()]
    matched_idx = [
        i for i, ln in enumerate(clean_lines)
        if FAILURE_LINE_RE.search(TS_PREFIX_RE.sub("", ln))
    ]
    if not matched_idx:
        return clean_lines[-min(max_lines, len(clean_lines)):]
    picked: list[str] = []
    seen: set[int] = set()
    for idx in matched_idx:
        start = max(0, idx - 1)
        end = min(len(clean_lines), idx + 3)
        for j in range(start, end):
            if j not in seen:
                seen.add(j)
                picked.append(clean_lines[j])
                if len(picked) >= max_lines:
                    return picked
    return picked


def _is_text_path(rel_path: str) -> bool:
    p = Path(rel_path)
    return p.suffix.lower() in TEXT_EXTS or "Dockerfile" in p.name


def _normalize_staged(rel_path: str, data: bytes) -> bytes:
    if _is_text_path(rel_path):
        if CONFLICT_MARKER_RE.search(data):
            raise GitHubAPIError(f"コンフリクトマーカーが残っています: {rel_path}")
        data = data.replace(b"\r\n", b"\n")
    return data


def _read_staged_many(worktree: Path, rel_paths: list[str]) -> dict[str, bytes | None]:
    """インデックス（git add -A のあと）から、送る中身をまとめて読む。インデックスに無いパスは None。

    作業ツリーのファイルではなくインデックスを読むのは、git がコミットする中身と同じものを送るため。
    作業ツリーをそのまま読むと、core.autocrlf で CRLF になったテキストを、CRLF のまま送ってしまう。
    `:<path>` は、どのフォルダーで実行しても、リポジトリの根から数える。
    """
    if not rel_paths:
        return {}
    for rel in rel_paths:
        if "\n" in rel:
            raise GitHubAPIError(f"改行を含むパスは送れません: {rel!r}")
    proc = subprocess.run(
        ["git", "-C", str(worktree), "cat-file", "--batch"],
        input="".join(f":{rel}\n" for rel in rel_paths).encode("utf-8"),
        capture_output=True,
        timeout=120,
        check=True,
    )
    out = proc.stdout
    pos = 0
    result: dict[str, bytes | None] = {}
    for rel in rel_paths:
        end = out.find(b"\n", pos)
        if end < 0:
            raise GitHubAPIError(f"git cat-file の出力を読めません: {rel}")
        header = out[pos:end].decode("utf-8", "replace")
        pos = end + 1
        # 見つかれば「<oid> <種類> <大きさ>」、無ければ「<名前> missing」。
        parts = header.rsplit(" ", 2)
        if len(parts) != 3 or not parts[2].isdigit():
            result[rel] = None
            continue
        size = int(parts[2])
        result[rel] = _normalize_staged(rel, out[pos:pos + size]) if parts[1] == "blob" else None
        pos += size + 1
    return result


def _read_staged(worktree: Path, rel_path: str) -> bytes | None:
    return _read_staged_many(worktree, [rel_path])[rel_path]


def _file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest_path(worktree: Path, branch: str) -> Path | None:
    proc = subprocess.run(
        ["git", "-C", str(worktree), "rev-parse", "--absolute-git-dir"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    git_dir = Path(proc.stdout.strip())
    # 作業ツリー別のフォルダー（--absolute-git-dir）に置く。同じクローンの別の作業ツリーの記録を、
    # 検査を通す根拠にも、差分の計算にも使わないため。名前のハッシュは、feat/x と feat_x を分ける。
    safe_branch = re.sub(r"[^A-Za-z0-9._-]", "_", branch)
    digest = hashlib.sha256(branch.encode("utf-8")).hexdigest()[:12]
    return git_dir / "gh-dev-fast" / f"{safe_branch}-{digest}.json"


def _load_manifest_record(path: Path | None, expected_oid: str) -> dict | None:
    """リモートの先頭 expected_oid を指す記録を返す。無い・壊れている・別の先頭を指すなら None。"""
    if path is None or not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict) or obj.get("head_oid") != expected_oid or not isinstance(obj.get("files"), dict):
        return None
    return obj


def _load_manifest(path: Path | None, expected_oid: str) -> tuple[dict[str, str], set[str]] | None:
    obj = _load_manifest_record(path, expected_oid)
    if obj is None:
        return None
    files = {str(k): str(v) for k, v in obj["files"].items()}
    dels = {str(x) for x in (obj.get("deletions") or [])}
    return files, dels


def _save_manifest(
    path: Path | None,
    head_oid: str,
    files: dict[str, str],
    deletions: set[str],
    *,
    local_head: str,
    checked: bool,
) -> None:
    """push した中身を記録する。

    local_head は push したときの作業ツリーの HEAD、checked はその push が
    ensure_worktree_matches_remote を通ったか（--allow-stale-base で飛ばしたなら False）。
    """
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "head_oid": head_oid,
                    "files": files,
                    "deletions": sorted(deletions),
                    "local_head": local_head,
                    "checked": checked,
                },
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
    except Exception as exc:
        # push そのものは済んでいる。記録が無いと、次の push は差分で送れず、検査で断られることがある。
        print(f"WARNING: push の記録を保存できませんでした（{path}）: {exc}", file=sys.stderr)


def _local_head_oid(worktree: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(worktree), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    oid = proc.stdout.strip()
    if proc.returncode != 0 or not oid:
        raise GitHubAPIError(f"作業ツリーの HEAD を取得できません: {worktree}")
    return oid


def ensure_worktree_matches_remote(
    worktree: Path,
    *,
    local_head: str,
    branch: str,
    base: str,
    base_oid: str,
    remote_head_oid: str | None,
) -> None:
    """push-pr はファイルを丸ごと置き換えるので、手元が古いと、リモートの変更を黙って巻き戻す。

    送ってよいのは、次のどれかのときだけ。
    - 新しいブランチ：作業ツリーの HEAD が、リモートのベースの先頭と同じ。
    - 既存のブランチ：作業ツリーの HEAD が、リモートのブランチの先頭と同じ。
    - 既存のブランチ：この作業ツリーの前回の push の記録が、リモートのブランチの今の先頭を指し、
      その push がこの検査を通っていて、HEAD がそのときから動いていない。
    """
    if remote_head_oid is None:
        if local_head != base_oid:
            raise GitHubAPIError(
                f"作業ツリーの HEAD ({local_head[:7]}) が、リモートの {base} の先頭 ({base_oid[:7]}) と違います。"
                "このまま送ると、そのあいだに入った変更を巻き戻すおそれがあります。"
                "作業ツリーを最新のベースに合わせてから、やり直してください。"
            )
        return
    if local_head == remote_head_oid:
        return
    record = _load_manifest_record(_manifest_path(worktree, branch), remote_head_oid)
    if record is not None and record.get("checked") is True and record.get("local_head") == local_head:
        return
    raise GitHubAPIError(
        f"作業ツリーの HEAD ({local_head[:7]}) が、リモートの {branch} の先頭 ({remote_head_oid[:7]}) と違い、"
        "この作業ツリーから検査を通って push した記録も、いまの HEAD と先頭に合いません。"
        "考えられる原因：ほかの人や別の作業ツリーがブランチを進めた、HEAD を動かした、"
        "記録を失った、前回 --allow-stale-base で送った。"
        "変更を退避して作業ツリーをリモートのブランチに合わせ、変更を戻してから、やり直してください。"
    )


def collect_worktree_changes(
    worktree: Path,
    *,
    remote_head_oid: str | None = None,
    branch: str = "",
) -> tuple[list[dict[str, str]], list[dict[str, str]], dict[str, str], set[str], bool]:
    """Collect additions/deletions for createCommitOnBranch.

    Returns (additions, deletions, current_hashes, head_deletions, used_delta_cache).
    When `remote_head_oid` matches our local last-pushed manifest for `branch`,
    only files whose content actually changed since `remote_head_oid` are uploaded.
    """
    subprocess.run(
        ["git", "-C", str(worktree), "add", "-A"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    diff = subprocess.run(
        ["git", "-c", "core.quotepath=false", "-C", str(worktree), "diff", "--cached", "--name-status", "-z", "HEAD"],
        capture_output=True,
        timeout=30,
        check=True,
    )
    current_files: dict[str, bytes] = {}
    current_hashes: dict[str, str] = {}
    head_deletions: set[str] = set()

    tokens = [t.decode("utf-8") for t in diff.stdout.split(b"\x00") if t]
    changed: list[str] = []
    i = 0
    while i < len(tokens):
        st = tokens[i]
        if (st.startswith("R") or st.startswith("C")) and i + 2 < len(tokens):
            old_rel, new_rel = tokens[i + 1], tokens[i + 2]
            if st.startswith("R"):
                head_deletions.add(old_rel)
            changed.append(new_rel)
            i += 3
        elif st == "D" and i + 1 < len(tokens):
            head_deletions.add(tokens[i + 1])
            i += 2
        elif i + 1 < len(tokens):
            changed.append(tokens[i + 1])
            i += 2
        else:
            break

    for rel, raw in _read_staged_many(worktree, changed).items():
        if raw is None:
            raise GitHubAPIError(f"インデックスから中身を読めません（サブモジュールなどは送れません）: {rel}")
        current_files[rel] = raw
        current_hashes[rel] = _file_sha256(raw)

    if not current_files and not head_deletions:
        raise GitHubAPIError(f"コミット対象の変更がありません: {worktree}")

    prev_manifest = _load_manifest(_manifest_path(worktree, branch), remote_head_oid) if (remote_head_oid and branch) else None
    used_delta = prev_manifest is not None

    additions: list[dict[str, str]] = []
    deletions: list[dict[str, str]] = []

    if prev_manifest is not None:
        prev_hashes, prev_deletions = prev_manifest
        # True delta vs the exact remote head commit!
        for rel, raw in sorted(current_files.items()):
            if prev_hashes.get(rel) != current_hashes[rel]:
                additions.append({"path": rel, "contents": base64.b64encode(raw).decode("ascii")})
        for prev_rel in sorted(prev_hashes):
            if prev_rel not in current_hashes:
                if prev_rel in head_deletions:
                    if prev_rel not in prev_deletions:
                        deletions.append({"path": prev_rel})
                else:
                    raw = _read_staged(worktree, prev_rel)
                    if raw is not None:
                        additions.append({"path": prev_rel, "contents": base64.b64encode(raw).decode("ascii")})
                    elif prev_rel not in prev_deletions:
                        deletions.append({"path": prev_rel})
        for del_rel in sorted(head_deletions):
            if del_rel not in prev_deletions and not any(d["path"] == del_rel for d in deletions):
                deletions.append({"path": del_rel})
        for restored_rel in sorted(prev_deletions - head_deletions):
            if restored_rel not in current_hashes and not any(a["path"] == restored_rel for a in additions):
                raw = _read_staged(worktree, restored_rel)
                if raw is not None:
                    additions.append({"path": restored_rel, "contents": base64.b64encode(raw).decode("ascii")})
    else:
        for rel, raw in sorted(current_files.items()):
            additions.append({"path": rel, "contents": base64.b64encode(raw).decode("ascii")})
        for del_rel in sorted(head_deletions):
            deletions.append({"path": del_rel})

    if not additions and not deletions:
        raise GitHubAPIError(f"リモート {branch} ({remote_head_oid[:7] if remote_head_oid else '?'}) から差分がありません")

    return additions, deletions, current_hashes, head_deletions, used_delta


def cmd_status(client: GitHubClient, owner: str, repo: str, limit: int = 20) -> dict:
    t0 = time.perf_counter()
    data = client.graphql(STATUS_QUERY, {"owner": owner, "repo": repo, "limit": limit})
    nodes = (((data.get("repository") or {}).get("pullRequests") or {}).get("nodes")) or []
    prs = []
    for pr in nodes:
        commits = ((pr.get("commits") or {}).get("nodes")) or []
        commit = (commits[-1].get("commit") if commits else {}) or {}
        rollup = commit.get("statusCheckRollup") or {}
        ctxs = ((rollup.get("contexts") or {}).get("nodes")) or []
        checks = summarize_checks(ctxs)
        threads = ((pr.get("reviewThreads") or {}).get("nodes")) or []
        unresolved = sum(1 for th in threads if not th.get("isResolved"))
        sig = commit.get("signature") or {}
        prs.append({
            "number": pr["number"],
            "title": pr["title"],
            "url": pr["url"],
            "draft": bool(pr.get("isDraft")),
            "head_branch": pr["headRefName"],
            "base_branch": pr["baseRefName"],
            "merge_state": pr.get("mergeStateStatus", ""),
            "review_decision": pr.get("reviewDecision") or "",
            "head_oid": (commit.get("oid") or "")[:7],
            "verified": bool(sig.get("isValid")),
            "unresolved_threads": unresolved,
            "checks": {k: checks[k] for k in ("passed", "failed", "pending", "neutral")},
        })
    return {
        "repo": f"{owner}/{repo}",
        "elapsed_ms": int(round((time.perf_counter() - t0) * 1000)),
        "api_requests": client.request_count,
        "pull_requests": prs,
    }


def cmd_triage(
    client: GitHubClient,
    owner: str,
    repo: str,
    number: int,
    *,
    fetch_logs: bool = True,
    max_log_workers: int = 4,
) -> dict:
    t0 = time.perf_counter()
    data = client.graphql(TRIAGE_QUERY, {"owner": owner, "repo": repo, "number": number})
    pr = (data.get("repository") or {}).get("pullRequest")
    if not pr:
        raise GitHubAPIError(f"PR #{number} が見つかりません ({owner}/{repo})")

    commits = ((pr.get("commits") or {}).get("nodes")) or []
    commit = (commits[-1].get("commit") if commits else {}) or {}
    rollup = commit.get("statusCheckRollup") or {}
    ctxs = ((rollup.get("contexts") or {}).get("nodes")) or []
    checks = summarize_checks(ctxs)

    threads_raw = ((pr.get("reviewThreads") or {}).get("nodes")) or []
    unresolved = []
    for th in threads_raw:
        if th.get("isResolved"):
            continue
        comments = ((th.get("comments") or {}).get("nodes")) or []
        first = comments[0] if comments else {}
        body = (first.get("body") or "").strip()
        headline = body.splitlines()[0] if body else ""
        unresolved.append({
            "path": th.get("path") or "",
            "line": th.get("line"),
            "outdated": bool(th.get("isOutdated")),
            "author": ((first.get("author") or {}).get("login")) or "",
            "headline": headline,
            "url": first.get("url") or "",
        })

    failed_logs: list[dict] = []
    if fetch_logs:
        failed_jobs = [
            it for it in checks["items"]
            if it["state"] not in ("SUCCESS", "SKIPPED", "PENDING", "NEUTRAL") and it["job_id"]
        ]
        if failed_jobs:
            with ThreadPoolExecutor(max_workers=min(max_log_workers, len(failed_jobs))) as pool:
                futs = {
                    pool.submit(client.fetch_job_log, owner, repo, int(job["job_id"])): job
                    for job in failed_jobs
                }
                for fut in as_completed(futs):
                    job = futs[fut]
                    try:
                        raw = fut.result()
                        failed_logs.append({
                            "name": job["name"],
                            "job_id": job["job_id"],
                            "run_id": job["run_id"],
                            "excerpt": extract_log_excerpt(raw),
                        })
                    except Exception as exc:
                        failed_logs.append({
                            "name": job["name"],
                            "job_id": job["job_id"],
                            "run_id": job["run_id"],
                            "error": str(exc),
                        })

    sig = commit.get("signature") or {}
    return {
        "repo": f"{owner}/{repo}",
        "number": pr["number"],
        "title": pr["title"],
        "url": pr["url"],
        "state": pr["state"],
        "draft": bool(pr.get("isDraft")),
        "head_branch": pr["headRefName"],
        "base_branch": pr["baseRefName"],
        "merge_state": pr.get("mergeStateStatus", ""),
        "head_oid": commit.get("oid") or "",
        "signature_valid": bool(sig.get("isValid")),
        "signature_state": sig.get("state") or "",
        "checks": checks,
        "unresolved_threads": unresolved,
        "failed_logs": failed_logs,
        "elapsed_ms": int(round((time.perf_counter() - t0) * 1000)),
        "api_requests": client.request_count,
    }


def cmd_push_pr(
    client: GitHubClient,
    owner: str,
    repo: str,
    *,
    worktree: Path,
    branch: str,
    message: str,
    base: str = "main",
    title: str = "",
    body: str = "",
    draft: bool = True,
    allow_stale_base: bool = False,
) -> dict:
    t0 = time.perf_counter()
    pre = client.graphql(
        PREFLIGHT_QUERY,
        {
            "owner": owner,
            "repo": repo,
            "baseRef": f"refs/heads/{base}",
            "headRef": f"refs/heads/{branch}",
            "headName": branch,
        },
    )
    repo_obj = pre.get("repository") or {}
    repo_id = repo_obj.get("id")
    if not repo_id:
        raise GitHubAPIError(f"リポジトリが見つかりません: {owner}/{repo}")

    # 無いベースを既定のブランチに読み替えない。読み替えると、ブランチは既定のブランチから作るのに、
    # PR は無いベースへ向けて作ろうとして失敗し、ブランチとコミットだけが残る。
    base_oid = ((repo_obj.get("baseRefObj") or {}).get("target") or {}).get("oid")
    if not base_oid:
        raise GitHubAPIError(f"ベースブランチ {base} がリモートにありません")

    head_oid = ((repo_obj.get("headRefObj") or {}).get("target") or {}).get("oid")
    branch_created = not head_oid

    local_head = _local_head_oid(worktree)
    checked = True
    try:
        ensure_worktree_matches_remote(
            worktree,
            local_head=local_head,
            branch=branch,
            base=base,
            base_oid=base_oid,
            remote_head_oid=None if branch_created else head_oid,
        )
    except GitHubAPIError:
        if not allow_stale_base:
            raise
        # 検査を飛ばした push の記録は、あとの push を通す根拠にしない。
        checked = False

    # 中身を先に集める。ここで止まったら（競合の印など）、リモートに空のブランチを残さない。
    additions, deletions, current_hashes, head_deletions, used_delta = collect_worktree_changes(
        worktree,
        remote_head_oid=None if branch_created else head_oid,
        branch=branch,
    )

    if branch_created:
        client.rest_json(
            "POST",
            f"/repos/{owner}/{repo}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": base_oid},
        )
        head_oid = base_oid

    file_changes: dict = {}
    if additions:
        file_changes["additions"] = additions
    if deletions:
        file_changes["deletions"] = deletions

    commit_resp = client.graphql(
        CREATE_COMMIT_MUTATION,
        {
            "input": {
                "branch": {"repositoryNameWithOwner": f"{owner}/{repo}", "branchName": branch},
                "expectedHeadOid": head_oid,
                "message": {"headline": message},
                "fileChanges": file_changes,
            }
        },
    )
    commit_obj = ((commit_resp.get("createCommitOnBranch") or {}).get("commit")) or {}
    new_oid = commit_obj.get("oid") or ""
    sig = commit_obj.get("signature") or {}
    if not new_oid or not sig.get("isValid"):
        raise GitHubAPIError(f"GitHub 署名検証が有効ではありません: oid={new_oid} sig={sig}")

    _save_manifest(
        _manifest_path(worktree, branch),
        new_oid,
        current_hashes,
        head_deletions,
        local_head=local_head,
        checked=checked,
    )

    existing_prs = ((repo_obj.get("pullRequests") or {}).get("nodes")) or []
    pr_created = False
    if existing_prs:
        pr_info = existing_prs[0]
    else:
        pr_title = title or message
        pr_resp = client.graphql(
            CREATE_PR_MUTATION,
            {
                "input": {
                    "repositoryId": repo_id,
                    "baseRefName": base,
                    "headRefName": branch,
                    "title": pr_title,
                    "body": body,
                    "draft": draft,
                }
            },
        )
        pr_info = ((pr_resp.get("createPullRequest") or {}).get("pullRequest")) or {}
        pr_created = True

    return {
        "repo": f"{owner}/{repo}",
        "branch": branch,
        "commit_oid": new_oid,
        "verified": bool(sig.get("isValid")),
        "signature_state": sig.get("state") or "",
        "branch_created": branch_created,
        "pr_created": pr_created,
        "pr_number": pr_info.get("number"),
        "pr_url": pr_info.get("url") or "",
        "draft": bool(pr_info.get("isDraft")),
        "additions": len(additions),
        "deletions": len(deletions),
        "used_delta_cache": used_delta,
        "elapsed_ms": int(round((time.perf_counter() - t0) * 1000)),
        "api_requests": client.request_count,
    }


def cmd_rerun_failed(client: GitHubClient, owner: str, repo: str, number: int) -> dict:
    t0 = time.perf_counter()
    tri = cmd_triage(client, owner, repo, number, fetch_logs=False)
    run_ids = sorted({
        int(it["run_id"])
        for it in tri["checks"]["items"]
        if it["state"] not in ("SUCCESS", "SKIPPED", "PENDING", "NEUTRAL") and it["run_id"]
    })
    rerun: list[dict] = []
    if run_ids:
        with ThreadPoolExecutor(max_workers=min(4, len(run_ids))) as pool:
            futs = {
                pool.submit(
                    client.rest_json,
                    "POST",
                    f"/repos/{owner}/{repo}/actions/runs/{rid}/rerun-failed-jobs",
                ): rid
                for rid in run_ids
            }
            for fut in as_completed(futs):
                rid = futs[fut]
                status, _ = fut.result()
                rerun.append({"run_id": rid, "http_status": status})
    return {
        "repo": f"{owner}/{repo}",
        "number": number,
        "rerun_runs": sorted(rerun, key=lambda x: x["run_id"]),
        "elapsed_ms": int(round((time.perf_counter() - t0) * 1000)),
        "api_requests": client.request_count,
    }


def cmd_push_batch(client: GitHubClient, owner: str, repo: str, tasks: list[dict], max_workers: int = 4) -> dict:
    t0 = time.perf_counter()
    results: list[dict] = []
    errors: list[dict] = []

    def _run_one(item: dict) -> dict:
        body = item.get("body", "")
        if not body and item.get("body_file"):
            body = Path(item["body_file"]).read_text(encoding="utf-8")
        return cmd_push_pr(
            client,
            owner,
            repo,
            worktree=Path(item["worktree"]),
            branch=item["branch"],
            message=item["message"],
            base=item.get("base", "main"),
            title=item.get("title", ""),
            body=body,
            draft=bool(item.get("draft", True)),
            allow_stale_base=item.get("allow_stale_base") is True,
        )

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(tasks)))) as pool:
        futs = {pool.submit(_run_one, item): item for item in tasks}
        for fut in as_completed(futs):
            item = futs[fut]
            try:
                results.append(fut.result())
            except Exception as exc:
                errors.append({"branch": item.get("branch", ""), "error": str(exc)})

    return {
        "repo": f"{owner}/{repo}",
        "succeeded": results,
        "failed": errors,
        "elapsed_ms": int(round((time.perf_counter() - t0) * 1000)),
        "api_requests": client.request_count,
    }


def _print_status_human(res: dict) -> None:
    print(f"[{res['repo']}] Open PRs: {len(res['pull_requests'])} ({res['elapsed_ms']}ms, {res['api_requests']} API req)")
    for pr in res["pull_requests"]:
        c = pr["checks"]
        tag = "DRAFT" if pr["draft"] else "READY"
        sig = "VERIFIED" if pr["verified"] else "UNVERIFIED"
        print(
            f"  #{pr['number']:<4} [{tag}] {pr['merge_state']:<8} "
            f"ok={c['passed']} fail={c['failed']} pend={c['pending']} "
            f"threads={pr['unresolved_threads']} {sig} {pr['head_oid']} | {pr['title']}"
        )


def _print_triage_human(res: dict) -> None:
    sig = "VERIFIED" if res["signature_valid"] else f"INVALID({res['signature_state']})"
    print(
        f"PR #{res['number']} [{res['state']}{' DRAFT' if res['draft'] else ''}] "
        f"{res['merge_state']} | head={res['head_oid'][:7]} ({sig}) | "
        f"{res['elapsed_ms']}ms ({res['api_requests']} API req)"
    )
    print(f"URL: {res['url']}")
    print("Checks:")
    for it in res["checks"]["items"]:
        dur = f"{it['duration_sec']}s" if it["duration_sec"] is not None else "-"
        print(f"  - {it['state']:<10} {dur:>5} | {it['name']}")
    if res["unresolved_threads"]:
        print(f"Unresolved review threads ({len(res['unresolved_threads'])}):")
        for th in res["unresolved_threads"]:
            loc = f"{th['path']}:{th['line']}" if th["line"] else th["path"]
            print(f"  - [{th['author']}] {loc} | {th['headline']}")
    if res["failed_logs"]:
        print("Failed job excerpts:")
        for fl in res["failed_logs"]:
            print(f"  === {fl['name']} (job {fl['job_id']}) ===")
            if fl.get("error"):
                print(f"    ERROR: {fl['error']}")
            else:
                for ln in fl["excerpt"]:
                    print(f"    {ln}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="GitHub GraphQL/REST API を使った高速開発ワークフロー CLI")
    p.add_argument("--repo", help="対象リポジトリ (owner/repo)。省略時は remote.origin.url から自動判定")
    p.add_argument("--json", action="store_true", help="JSON 形式で出力")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("status", help="全オープン PR の状態・チェック・未解決レビューを GraphQL 1 回で取得")
    ps.add_argument("--limit", type=int, default=20)

    pt = sub.add_parser("triage", help="単一 PR の状態・全チェック・未解決指摘・失敗ログを一括取得")
    pt.add_argument("number", type=int)
    pt.add_argument("--no-logs", action="store_true", help="失敗ジョブのログ取得を省略")

    pp = sub.add_parser("push-pr", help="署名付き差分コミットを GraphQL で push し、未作成なら PR を作成")
    pp.add_argument("--worktree", required=True)
    pp.add_argument("--branch", required=True)
    pp.add_argument("--message", required=True)
    pp.add_argument("--base", default="main")
    pp.add_argument("--title", default="")
    pp.add_argument("--body", default="")
    pp.add_argument("--body-file", default="")
    pp.add_argument("--draft", action="store_true", default=False)
    pp.add_argument(
        "--allow-stale-base",
        action="store_true",
        default=False,
        help="作業ツリーの HEAD がリモートと違っても送る（リモートの変更を巻き戻すおそれがある）",
    )

    pb = sub.add_parser("push-batch", help="複数ブランチ・PR を並列に署名付き push")
    pb.add_argument("--manifest", required=True, help="タスク配列の JSON ファイル")
    pb.add_argument("--workers", type=int, default=4)

    pr = sub.add_parser("rerun-failed", help="失敗した Actions ワークフローだけ rerun-failed-jobs で再実行")
    pr.add_argument("number", type=int)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    worktree_cwd = Path(args.worktree) if getattr(args, "worktree", None) else None
    try:
        owner, repo = parse_repo(args.repo, cwd=worktree_cwd)
        token = resolve_token()
        client = GitHubClient(token)
        try:
            if args.cmd == "status":
                res = cmd_status(client, owner, repo, limit=args.limit)
                if args.json:
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                else:
                    _print_status_human(res)
            elif args.cmd == "triage":
                res = cmd_triage(client, owner, repo, args.number, fetch_logs=not args.no_logs)
                if args.json:
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                else:
                    _print_triage_human(res)
            elif args.cmd == "push-pr":
                body = args.body
                if not body and args.body_file:
                    body = Path(args.body_file).read_text(encoding="utf-8")
                res = cmd_push_pr(
                    client,
                    owner,
                    repo,
                    worktree=Path(args.worktree),
                    branch=args.branch,
                    message=args.message,
                    base=args.base,
                    title=args.title,
                    body=body,
                    draft=args.draft,
                    allow_stale_base=args.allow_stale_base,
                )
                if args.json:
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                else:
                    delta_tag = "delta" if res["used_delta_cache"] else "full"
                    print(
                        f"PUSHED | {res['branch']} | {res['commit_oid'][:7]} | "
                        f"verified={res['verified']} state={res['signature_state']} | "
                        f"adds={res['additions']} dels={res['deletions']} ({delta_tag}) | "
                        f"{res['elapsed_ms']}ms ({res['api_requests']} API req)"
                    )
                    print(f"PR={res['pr_url']} (created={res['pr_created']} draft={res['draft']})")
            elif args.cmd == "push-batch":
                tasks = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
                res = cmd_push_batch(client, owner, repo, tasks, max_workers=args.workers)
                print(json.dumps(res, ensure_ascii=False, indent=2))
                return 1 if res["failed"] else 0
            elif args.cmd == "rerun-failed":
                res = cmd_rerun_failed(client, owner, repo, args.number)
                print(json.dumps(res, ensure_ascii=False, indent=2))
        finally:
            client.close()
    except GitHubAPIError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
