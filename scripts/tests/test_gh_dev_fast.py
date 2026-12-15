"""scripts/gh_dev_fast.py の単体テスト（ローカルモック HTTP サーバーのみ・外部通信なし）。

検証対象:
- 単一 GraphQL リクエストでの status / triage 集約
- 失敗ジョブログの 302 リダイレクト時に Authorization ヘッダーを絶対送信しないセキュリティ不変条件
- 既存ブランチへの 2 回目 push 時に変更ファイルのみ送信するデルタ最適化と CRLF->LF 正規化
- コンフリクトマーカー検出・未署名コミット拒否・エラー時のトークン秘匿
- 失敗ジョブのみ rerun-failed-jobs 呼び出し
"""
from __future__ import annotations

import base64
import contextlib
import http.server
import io
import json
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
import gh_dev_fast as mod  # noqa: E402


class _MockGitHubServer:
    """In-process mock GitHub GraphQL/REST + external log-redirect server on 127.0.0.1."""

    def __init__(self, *, signature_valid: bool = True) -> None:
        self.signature_valid = signature_valid
        self.api_requests: list[dict] = []
        self.redirect_headers: list[dict[str, str]] = []
        self.refs: dict[str, str] = {"refs/heads/main": "1111111111111111111111111111111111111111"}
        self.open_prs: dict[str, dict] = {}
        self.commit_seq = 0
        self.rerun_calls: list[int] = []
        self._lock = threading.Lock()

        parent = self

        class LogRedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                with parent._lock:
                    parent.redirect_headers.append({k.lower(): v for k, v in self.headers.items()})
                body = (
                    "2026-12-08T00:00:01Z \x1b[32mok\x1b[0m pkg/a\n"
                    "2026-12-08T00:00:02Z --- FAIL: TestBroken (0.01s)\n"
                    "2026-12-08T00:00:02Z     broken_test.go:12: expected 1 got 2\n"
                    "2026-12-08T00:00:02Z FAIL\tgithub.com/example/pkg\t0.02s\n"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

        class APIHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send_json(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                with parent._lock:
                    parent.api_requests.append({"method": "GET", "path": self.path})
                if self.path.endswith("/actions/jobs/9001/logs"):
                    loc = f"http://127.0.0.1:{parent.log_port}/signed-log/9001?sig=ok"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(404, {"message": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                payload = json.loads(raw.decode("utf-8")) if raw else {}
                with parent._lock:
                    parent.api_requests.append({"method": "POST", "path": self.path, "payload": payload})

                if self.path.endswith("/git/refs"):
                    with parent._lock:
                        parent.refs[payload["ref"]] = payload["sha"]
                    self._send_json(201, {"ref": payload["ref"], "object": {"sha": payload["sha"]}})
                    return

                if self.path.endswith("/rerun-failed-jobs"):
                    run_id = int(self.path.split("/runs/")[1].split("/")[0])
                    with parent._lock:
                        parent.rerun_calls.append(run_id)
                    self._send_json(201, {})
                    return

                if self.path == "/graphql":
                    q = payload.get("query", "")
                    v = payload.get("variables", {})
                    if "pullRequests(states: OPEN" in q:
                        self._send_json(200, {
                            "data": {
                                "repository": {
                                    "pullRequests": {
                                        "nodes": [
                                            {
                                                "number": 322,
                                                "title": "feat(game): phase1",
                                                "url": "https://github.com/o/r/pull/322",
                                                "isDraft": False,
                                                "headRefName": "feat/game",
                                                "baseRefName": "main",
                                                "mergeStateStatus": "CLEAN",
                                                "reviewDecision": "",
                                                "updatedAt": "2026-12-08T00:00:00Z",
                                                "reviewThreads": {"nodes": [{"isResolved": True}, {"isResolved": False}]},
                                                "commits": {"nodes": [{"commit": {
                                                    "oid": "abcdef1234567890",
                                                    "signature": {"isValid": True, "state": "VALID"},
                                                    "statusCheckRollup": {
                                                        "state": "SUCCESS",
                                                        "contexts": {"nodes": [{
                                                            "__typename": "CheckRun",
                                                            "name": "go",
                                                            "status": "COMPLETED",
                                                            "conclusion": "SUCCESS",
                                                            "startedAt": "2026-12-08T00:00:00Z",
                                                            "completedAt": "2026-12-08T00:01:00Z",
                                                            "detailsUrl": "https://github.com/o/r/actions/runs/500/job/9000",
                                                        }]},
                                                    },
                                                }}]},
                                            }
                                        ]
                                    }
                                }
                            }
                        })
                        return

                    if "pullRequest(number: $number)" in q:
                        self._send_json(200, {
                            "data": {
                                "repository": {
                                    "pullRequest": {
                                        "number": v["number"],
                                        "title": "test pr",
                                        "url": f"https://github.com/o/r/pull/{v['number']}",
                                        "state": "OPEN",
                                        "isDraft": True,
                                        "headRefName": "feat/x",
                                        "baseRefName": "main",
                                        "mergeStateStatus": "UNSTABLE",
                                        "reviewDecision": "",
                                        "commits": {"nodes": [{"commit": {
                                            "oid": "deadbeef1234",
                                            "messageHeadline": "test",
                                            "signature": {"isValid": True, "state": "VALID"},
                                            "statusCheckRollup": {
                                                "state": "FAILURE",
                                                "contexts": {"nodes": [
                                                    {
                                                        "__typename": "CheckRun",
                                                        "name": "go",
                                                        "status": "COMPLETED",
                                                        "conclusion": "FAILURE",
                                                        "startedAt": "2026-12-08T00:00:00Z",
                                                        "completedAt": "2026-12-08T00:00:45Z",
                                                        "detailsUrl": "https://github.com/o/r/actions/runs/777/job/9001",
                                                    },
                                                    {
                                                        "__typename": "CheckRun",
                                                        "name": "web",
                                                        "status": "COMPLETED",
                                                        "conclusion": "SUCCESS",
                                                        "startedAt": "2026-12-08T00:00:00Z",
                                                        "completedAt": "2026-12-08T00:00:30Z",
                                                        "detailsUrl": "https://github.com/o/r/actions/runs/778/job/9002",
                                                    },
                                                ]},
                                            },
                                        }}]},
                                        "reviewThreads": {"nodes": [
                                            {
                                                "isResolved": False,
                                                "isOutdated": False,
                                                "path": "game/engine.go",
                                                "line": 42,
                                                "comments": {"nodes": [{
                                                    "author": {"login": "cursor"},
                                                    "body": "### Bug title\ndetails",
                                                    "url": "https://github.com/o/r/pull/1#r1",
                                                }]},
                                            },
                                            {
                                                "isResolved": True,
                                                "isOutdated": False,
                                                "path": "a.go",
                                                "line": 1,
                                                "comments": {"nodes": []},
                                            },
                                        ]},
                                    }
                                }
                            }
                        })
                        return

                    if "baseRefObj: ref" in q:
                        with parent._lock:
                            base_oid = parent.refs.get(v["baseRef"])
                            head_oid = parent.refs.get(v["headRef"])
                            pr = parent.open_prs.get(v["headName"])
                        self._send_json(200, {
                            "data": {
                                "repository": {
                                    "id": "REPO_ID_1",
                                    "defaultBranchRef": {"name": "main", "target": {"oid": parent.refs["refs/heads/main"]}},
                                    "baseRefObj": {"target": {"oid": base_oid}} if base_oid else None,
                                    "headRefObj": {"target": {"oid": head_oid}} if head_oid else None,
                                    "pullRequests": {"nodes": [pr] if pr else []},
                                }
                            }
                        })
                        return

                    if "createCommitOnBranch" in q:
                        inp = v["input"]
                        br = inp["branch"]["branchName"]
                        with parent._lock:
                            parent.commit_seq += 1
                            oid = f"{parent.commit_seq:040x}"
                            parent.refs[f"refs/heads/{br}"] = oid
                            valid = parent.signature_valid
                        self._send_json(200, {
                            "data": {
                                "createCommitOnBranch": {
                                    "commit": {
                                        "oid": oid,
                                        "signature": {"isValid": valid, "state": "VALID" if valid else "UNSIGNED"},
                                    }
                                }
                            }
                        })
                        return

                    if "createPullRequest" in q:
                        inp = v["input"]
                        pr = {
                            "number": 401,
                            "url": "https://github.com/o/r/pull/401",
                            "isDraft": inp["draft"],
                            "baseRefName": inp["baseRefName"],
                        }
                        with parent._lock:
                            parent.open_prs[inp["headRefName"]] = pr
                        self._send_json(200, {"data": {"createPullRequest": {"pullRequest": pr}}})
                        return

                self._send_json(400, {"message": "unhandled"})

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

        self.api_server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), APIHandler)
        self.log_server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), LogRedirectHandler)
        self.api_port = self.api_server.server_address[1]
        self.log_port = self.log_server.server_address[1]
        threading.Thread(target=self.api_server.serve_forever, daemon=True).start()
        threading.Thread(target=self.log_server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.api_server.shutdown()
        self.api_server.server_close()
        self.log_server.shutdown()
        self.log_server.server_close()


def _init_temp_git_repo(base: Path) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=base, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=base, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=base, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=base, check=True)
    (base / "a.go").write_text("package a\n", encoding="utf-8", newline="\n")
    (base / "b.go").write_text("package a\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "-A"], cwd=base, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=base, check=True)
    return base


def _local_head(wt: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
    ).stdout.strip()


def _calls(srv: _MockGitHubServer, needle: str) -> list[dict]:
    """REST はパス、GraphQL は query の中身で、モックが受けた要求を数える。"""
    return [
        req for req in srv.api_requests
        if needle in req["path"] or needle in req.get("payload", {}).get("query", "")
    ]


class GhDevFastTests(unittest.TestCase):
    def test_status_uses_single_graphql_request(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok_123", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        res = mod.cmd_status(client, "o", "r")
        self.assertEqual(res["api_requests"], 1)
        self.assertEqual(len(res["pull_requests"]), 1)
        pr = res["pull_requests"][0]
        self.assertEqual(pr["number"], 322)
        self.assertEqual(pr["unresolved_threads"], 1)
        self.assertTrue(pr["verified"])
        self.assertEqual(pr["checks"]["passed"], 1)

    def test_triage_strips_auth_on_redirect_and_extracts_failure_excerpt(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient(
            "ghp_super_secret_token",
            host="127.0.0.1",
            port=srv.api_port,
            use_https=False,
            allow_insecure_redirects=True,
        )
        self.addCleanup(client.close)

        res = mod.cmd_triage(client, "o", "r", 322, fetch_logs=True)
        self.assertEqual(res["checks"]["failed"], 1)
        self.assertEqual(res["checks"]["passed"], 1)
        self.assertEqual(len(res["unresolved_threads"]), 1)
        self.assertEqual(res["unresolved_threads"][0]["headline"], "### Bug title")
        self.assertEqual(len(res["failed_logs"]), 1)
        excerpt = "\n".join(res["failed_logs"][0]["excerpt"])
        self.assertIn("TestBroken", excerpt)
        self.assertIn("expected 1 got 2", excerpt)
        self.assertNotIn("\x1b[", excerpt)
        # Ensure timestamp-prefixed Actions log lines are matched directly (not just tail fallback).
        ts_excerpt = mod.extract_log_excerpt(
            "2026-12-08T00:00:01Z --- FAIL: TestPollETag (0.25s)\n"
            "2026-12-08T00:00:01Z     poll_etag.go:249: status=200 want 304\n"
            + "\n".join(f"2026-12-08T00:00:02Z info line {k}" for k in range(60))
        )
        self.assertTrue(any("TestPollETag" in ln for ln in ts_excerpt))
        # SECURITY INVARIANT: Bearer token MUST NOT be sent to pre-signed log redirect URL.
        self.assertEqual(len(srv.redirect_headers), 1)
        self.assertNotIn("authorization", srv.redirect_headers[0])

    def test_redirect_refuses_non_https_by_default(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        with self.assertRaisesRegex(mod.GitHubAPIError, "非 HTTPS"):
            client.fetch_job_log("o", "r", 9001)

    def test_push_pr_uses_delta_upload_on_followup_and_normalizes_crlf(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            srv.refs["refs/heads/main"] = _local_head(wt)
            (wt / "a.go").write_bytes(b"package a\r\n// v1\r\n")
            (wt / "b.go").write_bytes(b"package a\r\n// b1\r\n")

            r1 = mod.cmd_push_pr(
                client, "o", "r",
                worktree=wt, branch="feat/fast", message="first", title="PR title", body="body", draft=True,
            )
            self.assertTrue(r1["branch_created"])
            self.assertTrue(r1["pr_created"])
            self.assertTrue(r1["verified"])
            self.assertFalse(r1["used_delta_cache"])
            self.assertEqual(r1["additions"], 2)

            # Verify CRLF was normalized to LF in uploaded payload.
            commit_calls = [
                req for req in srv.api_requests
                if req["path"] == "/graphql" and "createCommitOnBranch" in req["payload"].get("query", "")
            ]
            self.assertEqual(
                commit_calls[0]["payload"]["variables"]["input"]["expectedHeadOid"], _local_head(wt)
            )
            a_entry = [x for x in commit_calls[0]["payload"]["variables"]["input"]["fileChanges"]["additions"] if x["path"] == "a.go"][0]
            self.assertEqual(base64.b64decode(a_entry["contents"]), b"package a\n// v1\n")

            # Modify ONLY a.go and delete b.go -> 2nd push uploads a.go + deletes b.go.
            (wt / "a.go").write_bytes(b"package a\n// v2\n")
            (wt / "b.go").unlink()
            r2 = mod.cmd_push_pr(
                client, "o", "r",
                worktree=wt, branch="feat/fast", message="second",
            )
            self.assertFalse(r2["branch_created"])
            self.assertFalse(r2["pr_created"])
            self.assertTrue(r2["used_delta_cache"])
            self.assertEqual(r2["additions"], 1)
            self.assertEqual(r2["deletions"], 1)
            self.assertEqual(r2["pr_number"], 401)
            second = _calls(srv, "createCommitOnBranch")[1]["payload"]["variables"]["input"]
            self.assertEqual(second["expectedHeadOid"], r1["commit_oid"])

            # 3rd push modifying ONLY a.go must NOT re-send deletion for already-deleted b.go!
            (wt / "a.go").write_bytes(b"package a\n// v3\n")
            r3 = mod.cmd_push_pr(
                client, "o", "r",
                worktree=wt, branch="feat/fast", message="third",
            )
            self.assertTrue(r3["used_delta_cache"])
            self.assertEqual(r3["additions"], 1)
            self.assertEqual(r3["deletions"], 0)

    def test_push_pr_rejects_conflict_markers_and_unsigned_commit(self) -> None:
        srv = _MockGitHubServer(signature_valid=False)
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            srv.refs["refs/heads/main"] = _local_head(wt)
            (wt / "a.go").write_text("<<<<<<< HEAD\nfoo\n=======\nbar\n>>>>>>> other\n", encoding="utf-8")
            with self.assertRaisesRegex(mod.GitHubAPIError, "コンフリクトマーカー"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/bad", message="bad")
            # 送る中身を集める段で止まったら、リモートに空のブランチを残さない。
            self.assertEqual(_calls(srv, "/git/refs"), [])

            (wt / "a.go").write_text("package a\n// clean\n", encoding="utf-8")
            with self.assertRaisesRegex(mod.GitHubAPIError, "署名検証"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/unsigned", message="unsigned")

    def test_push_pr_refuses_new_branch_when_local_head_is_not_the_remote_base(self) -> None:
        """ファイルは丸ごと置き換えるので、古い HEAD からの push は、ベースに入った変更を黙って巻き戻す。"""
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            # モックの main（1111…）は、作業ツリーの HEAD より先へ進んでいる。
            self.assertNotEqual(srv.refs["refs/heads/main"], _local_head(wt))
            (wt / "a.go").write_text("package a\n// stale edit\n", encoding="utf-8")

            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/stale", message="stale")
            self.assertEqual(_calls(srv, "/git/refs"), [])
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])
            self.assertEqual(_calls(srv, "createPullRequest"), [])

            # はっきり指定したときだけ通す。
            res = mod.cmd_push_pr(
                client, "o", "r", worktree=wt, branch="feat/stale", message="stale", allow_stale_base=True,
            )
            self.assertTrue(res["branch_created"])
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), 1)

    def test_push_pr_refuses_existing_branch_without_manifest_unless_head_matches(self) -> None:
        """前回の記録がないのに、リモートのブランチの先頭と手元の HEAD が違えば、他人のコミットを上書きしうる。"""
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            srv.refs["refs/heads/main"] = _local_head(wt)
            # ほかの人が、同じブランチへ別のコミットを積んでいる。
            srv.refs["refs/heads/feat/shared"] = "2222222222222222222222222222222222222222"
            (wt / "a.go").write_text("package a\n// mine\n", encoding="utf-8")

            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/shared", message="mine")
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])

            # 手元の HEAD がリモートのブランチの先頭と同じなら、記録がなくても送ってよい。
            srv.refs["refs/heads/feat/shared"] = _local_head(wt)
            res = mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/shared", message="mine")
            self.assertFalse(res["branch_created"])
            self.assertFalse(res["used_delta_cache"])
            self.assertEqual(res["additions"], 1)

            # 自分の前回の push の記録があれば、HEAD が元のベースのままでも差分で送れる。
            (wt / "a.go").write_text("package a\n// mine 2\n", encoding="utf-8")
            res2 = mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/shared", message="mine 2")
            self.assertTrue(res2["used_delta_cache"])

            # 記録を取ったあとに、ほかの人がブランチを進めたら、また断る。
            srv.refs["refs/heads/feat/shared"] = "3333333333333333333333333333333333333333"
            (wt / "a.go").write_text("package a\n// mine 3\n", encoding="utf-8")
            before = len(_calls(srv, "createCommitOnBranch"))
            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/shared", message="mine 3")
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), before)

    def _stale_repo(self, tmp: str, srv: _MockGitHubServer) -> tuple[Path, str, str]:
        """A（古いコミット）と B（リモートの main の先頭。b.go に上流の修正が入る）を作る。HEAD は B。"""
        wt = _init_temp_git_repo(Path(tmp))
        old = _local_head(wt)
        (wt / "b.go").write_text("package a\n// upstream fix\n", encoding="utf-8", newline="\n")
        subprocess.run(["git", "commit", "-q", "-am", "upstream"], cwd=wt, check=True)
        new = _local_head(wt)
        srv.refs["refs/heads/main"] = new
        return wt, old, new

    def _client(self, srv: _MockGitHubServer) -> "mod.GitHubClient":
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)
        return client

    def test_push_pr_record_made_with_allow_stale_base_does_not_unlock_later_pushes(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt, old, _new = self._stale_repo(tmp, srv)
            subprocess.run(["git", "checkout", "-q", "--detach", old], cwd=wt, check=True)
            (wt / "a.go").write_text("package a\n// one\n", encoding="utf-8")
            mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/s1", message="one", allow_stale_base=True)

            # 上流の修正を含まない b.go を、指定なしで送らせない。
            (wt / "b.go").write_text("package a\n// stale b\n", encoding="utf-8")
            before = len(_calls(srv, "createCommitOnBranch"))
            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/s1", message="two")
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), before)

    def test_push_pr_record_without_head_and_check_fields_does_not_unlock(self) -> None:
        """前の版が残した記録（手元の HEAD も、検査を通ったかも書いていない）は、通す根拠にしない。"""
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt, old, _new = self._stale_repo(tmp, srv)
            subprocess.run(["git", "checkout", "-q", "--detach", old], cwd=wt, check=True)
            remote_head = "4444444444444444444444444444444444444444"
            srv.refs["refs/heads/feat/s2"] = remote_head
            legacy = {"head_oid": remote_head, "files": {}, "deletions": []}
            for path in (mod._manifest_path(wt, "feat/s2"), wt / ".git" / "gh-dev-fast" / "feat_s2.json"):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(legacy), encoding="utf-8")

            (wt / "b.go").write_text("package a\n// stale b\n", encoding="utf-8")
            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/s2", message="x")
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])

    def test_push_pr_record_of_another_worktree_does_not_unlock_or_drive_the_delta(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            w1 = Path(tmp) / "w1"
            w1.mkdir()
            _init_temp_git_repo(w1)
            srv.refs["refs/heads/main"] = _local_head(w1)
            w2 = Path(tmp) / "w2"
            subprocess.run(["git", "worktree", "add", "-q", "--detach", str(w2)], cwd=w1, check=True)

            (w1 / "a.go").write_text("package a\n// w1 change\n", encoding="utf-8")
            mod.cmd_push_pr(client, "o", "r", worktree=w1, branch="feat/s3", message="w1")

            # W2 は a.go に触れていない。W1 の記録で通すと、a.go がベースの中身で送られて W1 の変更が消える。
            (w2 / "c.go").write_text("package a\n// w2 new file\n", encoding="utf-8")
            before = len(_calls(srv, "createCommitOnBranch"))
            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=w2, branch="feat/s3", message="w2")
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), before)

            # はっきり指定して送るときも、ほかの作業ツリーの記録を差分の計算に使わない（a.go を送らない）。
            mod.cmd_push_pr(client, "o", "r", worktree=w2, branch="feat/s3", message="w2", allow_stale_base=True)
            sent = _calls(srv, "createCommitOnBranch")[-1]["payload"]["variables"]["input"]["fileChanges"]
            self.assertEqual([x["path"] for x in sent.get("additions", [])], ["c.go"])
            self.assertEqual(sent.get("deletions", []), [])

    def test_push_pr_record_is_tied_to_the_local_head_it_was_made_from(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt, old, _new = self._stale_repo(tmp, srv)
            (wt / "a.go").write_text("package a\n// one\n", encoding="utf-8")
            mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/s4", message="one")

            # HEAD を古いコミットへ動かすと、記録は通す根拠にならない。
            subprocess.run(["git", "stash", "-q"], cwd=wt, check=True)
            subprocess.run(["git", "checkout", "-q", "--detach", old], cwd=wt, check=True)
            (wt / "b.go").write_text("package a\n// stale b\n", encoding="utf-8")
            before = len(_calls(srv, "createCommitOnBranch"))
            with self.assertRaisesRegex(mod.GitHubAPIError, "HEAD"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/s4", message="two")
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), before)

    def test_push_pr_records_of_similar_branch_names_do_not_collide(self) -> None:
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            self.assertNotEqual(mod._manifest_path(wt, "feat/x"), mod._manifest_path(wt, "feat_x"))

    def test_push_batch_applies_the_stale_base_rule_per_task(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            (wt / "a.go").write_text("package a\n// stale edit\n", encoding="utf-8")
            task = {"worktree": str(wt), "branch": "feat/batch", "message": "m"}

            res = mod.cmd_push_batch(client, "o", "r", [dict(task)])
            self.assertEqual(len(res["failed"]), 1)
            self.assertIn("HEAD", res["failed"][0]["error"])
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])

            # 文字列の "false" は、指定したことにしない。
            res = mod.cmd_push_batch(client, "o", "r", [dict(task, allow_stale_base="false")])
            self.assertEqual(len(res["failed"]), 1)
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])

            res = mod.cmd_push_batch(client, "o", "r", [dict(task, allow_stale_base=True)])
            self.assertEqual(res["failed"], [])
            self.assertEqual(len(_calls(srv, "createCommitOnBranch")), 1)

    def test_cli_push_pr_applies_the_stale_base_rule_unless_the_flag_is_given(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        real_client = mod.GitHubClient

        def to_mock(token: str) -> "mod.GitHubClient":
            return real_client(token, host="127.0.0.1", port=srv.api_port, use_https=False)

        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            (wt / "a.go").write_text("package a\n// stale edit\n", encoding="utf-8")
            argv = ["--repo", "o/r", "push-pr", "--worktree", str(wt), "--branch", "feat/cli", "--message", "m"]
            with mock.patch.object(mod, "GitHubClient", side_effect=to_mock), \
                    mock.patch.dict("os.environ", {"GH_TOKEN": "secret_tok"}), \
                    mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(mod.main(argv), 1)
                self.assertEqual(_calls(srv, "createCommitOnBranch"), [])
                self.assertEqual(mod.main(argv + ["--allow-stale-base"]), 0)
                self.assertEqual(len(_calls(srv, "createCommitOnBranch")), 1)

    def test_push_pr_sends_what_git_would_commit_not_the_worktree_bytes(self) -> None:
        """拡張子の一覧に無いテキスト（go.mod など）も、git がコミットする中身（インデックス）で送る。"""
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            srv.refs["refs/heads/main"] = _local_head(wt)
            # Windows の既定に近い設定。作業ツリーは CRLF、インデックスは LF になる。
            subprocess.run(["git", "config", "core.autocrlf", "true"], cwd=wt, check=True)
            (wt / "go.mod").write_bytes(b"module x\r\n\r\ngo 1.26\r\n")
            (wt / "liminwall.rules").write_bytes(b"alert tcp any any -> any any (sid:1;)\r\n")

            mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/eol", message="eol")
            sent = _calls(srv, "createCommitOnBranch")[0]["payload"]["variables"]["input"]["fileChanges"]["additions"]
            got = {x["path"]: base64.b64decode(x["contents"]) for x in sent}
            for rel in ("go.mod", "liminwall.rules"):
                staged = subprocess.run(
                    ["git", "cat-file", "blob", f":{rel}"], cwd=wt, check=True, capture_output=True
                ).stdout
                self.assertEqual(got[rel], staged)
                self.assertNotIn(b"\r\n", got[rel])

    def test_push_pr_reads_paths_from_the_repository_root_when_given_a_subfolder(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            sub = wt / "sub"
            sub.mkdir()
            (sub / "a.go").write_text("package sub\n", encoding="utf-8", newline="\n")
            subprocess.run(["git", "add", "-A"], cwd=wt, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "sub"], cwd=wt, check=True)
            srv.refs["refs/heads/main"] = _local_head(wt)

            (wt / "a.go").write_text("package a\n// root edit\n", encoding="utf-8", newline="\n")
            mod.cmd_push_pr(client, "o", "r", worktree=sub, branch="feat/sub", message="sub")
            sent = _calls(srv, "createCommitOnBranch")[0]["payload"]["variables"]["input"]["fileChanges"]["additions"]
            self.assertEqual([x["path"] for x in sent], ["a.go"])
            self.assertEqual(base64.b64decode(sent[0]["contents"]), b"package a\n// root edit\n")

    def test_push_pr_refuses_a_base_branch_that_does_not_exist(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            wt = _init_temp_git_repo(Path(tmp))
            srv.refs["refs/heads/main"] = _local_head(wt)
            (wt / "a.go").write_text("package a\n// x\n", encoding="utf-8")
            with self.assertRaisesRegex(mod.GitHubAPIError, "release/none"):
                mod.cmd_push_pr(client, "o", "r", worktree=wt, branch="feat/nobase", message="m", base="release/none")
            self.assertEqual(_calls(srv, "/git/refs"), [])
            self.assertEqual(_calls(srv, "createCommitOnBranch"), [])

    def test_push_pr_from_a_linked_worktree_keeps_working_without_the_flag(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = self._client(srv)
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            w1 = Path(tmp) / "w1"
            w1.mkdir()
            _init_temp_git_repo(w1)
            srv.refs["refs/heads/main"] = _local_head(w1)
            w2 = Path(tmp) / "w2"
            subprocess.run(["git", "worktree", "add", "-q", "--detach", str(w2)], cwd=w1, check=True)

            (w2 / "a.go").write_text("package a\n// one\n", encoding="utf-8")
            r1 = mod.cmd_push_pr(client, "o", "r", worktree=w2, branch="feat/linked", message="one")
            (w2 / "a.go").write_text("package a\n// two\n", encoding="utf-8")
            r2 = mod.cmd_push_pr(client, "o", "r", worktree=w2, branch="feat/linked", message="two")
            self.assertTrue(r1["branch_created"])
            self.assertTrue(r2["used_delta_cache"])

    def test_save_manifest_reports_a_failed_write(self) -> None:
        """記録を書けないと、次の push が断られる。理由が分かるように、黙って失敗しない。"""
        with tempfile.TemporaryDirectory(prefix="liminwall-gh-fast-") as tmp:
            blocker = Path(tmp) / "not-a-folder"
            blocker.write_text("x", encoding="utf-8")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                mod._save_manifest(
                    blocker / "feat.json", "1" * 40, {}, set(), local_head="2" * 40, checked=True,
                )
            self.assertIn("記録", err.getvalue())

    def test_rerun_failed_reruns_only_failed_workflow_runs(self) -> None:
        srv = _MockGitHubServer()
        self.addCleanup(srv.close)
        client = mod.GitHubClient("secret_tok", host="127.0.0.1", port=srv.api_port, use_https=False)
        self.addCleanup(client.close)

        res = mod.cmd_rerun_failed(client, "o", "r", 322)
        self.assertEqual(srv.rerun_calls, [777])
        self.assertEqual(res["rerun_runs"], [{"run_id": 777, "http_status": 201}])

    def test_error_redacts_token(self) -> None:
        self.assertEqual(mod._redact("failed with ghp_secret123 inside", "ghp_secret123"), "failed with [REDACTED] inside")


if __name__ == "__main__":
    unittest.main()
