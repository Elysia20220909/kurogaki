"""リリースを公開するワークフローのジョブが、承認待ち環境 `production` を必ず通ることを確かめる。

- `gh release create|upload|edit|delete` や来歴証明 (`actions/attest*`) を行うジョブは、
  `environment: production`（または `environment.name: production`）を参照すること（式は不可）
- `on.push.tags` で発火するワークフローで、`production` を参照しないジョブに書き込み権限を与えないこと
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PUBLISH_STEP_RE = re.compile(
    r"\bgh\s+release\s+(?:create|upload|edit|delete)\b"
    r"|uses:\s*['\"]?actions/attest(?:-build-provenance|-sbom)?@"
)


def strip_comment(line):
    """YAML 行末の `# ...` 注釈を外す（引用符外の空白後 `#` または先頭 `#`）。"""
    quote = None
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and quote is None:
            quote = ch
        elif ch == quote:
            quote = None
        elif quote is None and ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def unquote(val):
    val = val.strip()
    if len(val) >= 2 and val[0] in ("'", '"') and val[-1] == val[0]:
        return val[1:-1]
    return val


def workflow_jobs(text):
    """`jobs:` ブロックから (ジョブ名, 本体行一覧) を抽出する。"""
    out, name, body, inside = [], None, [], False
    for raw in text.splitlines():
        line = strip_comment(raw)
        if not line.strip():
            continue
        if re.match(r"^jobs:\s*$", line):
            inside = True
            continue
        if not inside:
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            if name is not None:
                out.append((name, body))
            name, body = m.group(1), []
        elif re.match(r"^\S", line):
            break
        elif name is not None:
            body.append(line)
    if name is not None:
        out.append((name, body))
    return out


def job_environment(body):
    """ジョブの `environment` 名を返す。未指定や空・式そのままを返す（文字列でなければ None）。"""
    for i, raw in enumerate(body):
        line = strip_comment(raw)
        m = re.match(r"^    environment:\s*(.*)$", line)
        if not m:
            continue
        inline = unquote(m.group(1))
        if inline:
            return inline
        for sub_raw in body[i + 1:]:
            sub = strip_comment(sub_raw)
            if not sub.strip():
                continue
            indent = len(sub) - len(sub.lstrip(" "))
            if indent <= 4:
                break
            nm = re.match(r"^\s+name:\s*(.+)$", sub)
            if nm:
                return unquote(nm.group(1))
        return None
    return None


def permissions_block(lines, indent=0):
    """指定インデントの `permissions:` 設定を返す（文字列・辞書・未宣言時は None）。"""
    prefix = " " * indent
    for i, raw in enumerate(lines):
        line = strip_comment(raw)
        m = re.match(rf"^{prefix}permissions:\s*(.*)$", line)
        if not m:
            continue
        inline = unquote(m.group(1))
        if inline == "{}":
            return {}
        if inline:
            return inline
        perms = {}
        child_indent = None
        for sub_raw in lines[i + 1:]:
            sub = strip_comment(sub_raw)
            if not sub.strip():
                continue
            sub_ind = len(sub) - len(sub.lstrip(" "))
            if sub_ind <= indent:
                break
            if child_indent is None:
                child_indent = sub_ind
            if sub_ind == child_indent:
                kv = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.+)$", sub)
                if kv:
                    perms[kv.group(1)] = unquote(kv.group(2))
        return perms
    return None


def grants_write(perms):
    """`permissions` が何らかの書き込み権（または未指定の既定継承）を含むか返す。"""
    if perms is None:
        return True
    if isinstance(perms, str):
        return perms.lower() != "read-all"
    return any(str(v).lower() == "write" for v in perms.values())


def triggers_on_tags(text):
    """ワークフローの `on:` 定義に `push.tags` があるかを返す。"""
    in_on = False
    in_push = False
    for raw in text.splitlines():
        line = strip_comment(raw)
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if re.match(r"^on:\s*$", line):
                in_on, in_push = True, False
                continue
            if re.match(r"^on:\s*", line):
                return False
            if in_on:
                break
        elif in_on:
            if indent <= 2:
                if re.match(r"^\s+push:\s*\{.*\btags\s*:", line):
                    return True
                in_push = bool(re.match(r"^\s+push:\s*$", line))
            elif in_push and re.match(r"^\s+tags:\s*", line):
                return True
    return False


def validate_workflows(workflow_texts):
    """ワークフロー群（(ファイル名, 本文) の並び）が `production` 環境ゲート規約を満たすか検証する。"""
    publish_jobs = []
    tag_workflows = []
    for wf_name, text in workflow_texts:
        if triggers_on_tags(text):
            tag_workflows.append((wf_name, text))
        for name, body in workflow_jobs(text):
            code = "\n".join(strip_comment(line) for line in body)
            if PUBLISH_STEP_RE.search(code):
                publish_jobs.append((wf_name, name, body))
    if not publish_jobs:
        raise AssertionError("no release publish or attestation job found in workflows")
    for wf_name, job_name, body in publish_jobs:
        env = job_environment(body)
        if env != "production":
            raise AssertionError(
                f"{wf_name}:{job_name} publishes releases or attestations without environment: production (got {env!r})"
            )
    if not tag_workflows:
        raise AssertionError("no tag-triggered workflow found")
    for wf_name, text in tag_workflows:
        wf_perms = permissions_block(text.splitlines(), indent=0)
        for name, body in workflow_jobs(text):
            if job_environment(body) == "production":
                continue
            job_perms = permissions_block(body, indent=4)
            effective = wf_perms if job_perms is None else job_perms
            if grants_write(effective):
                raise AssertionError(
                    f"{wf_name}:{name} runs on tag push outside environment: production with write permissions ({effective!r})"
                )


class ReleaseEnvironmentPolicyTests(unittest.TestCase):
    def test_helpers_read_environment_and_permissions_in_every_form(self):
        sample = (
            "on:\n"
            "  push:\n"
            "    tags:\n"
            "      - 'v*'\n"
            "permissions:\n"
            "  contents: write\n"
            "jobs:\n"
            "  a:\n"
            "    environment: production\n"
            "    permissions: {}\n"
            "  b:\n"
            "    environment:\n"
            "      name: 'production' # guarded\n"
            "    permissions: read-all\n"
            "  c:\n"
            "    environment: ${{ github.ref_name }}\n"
            "    permissions: write-all\n"
        )
        self.assertTrue(triggers_on_tags(sample))
        self.assertTrue(triggers_on_tags("on:\n  push: { tags: ['v*'] }\n"))
        self.assertFalse(triggers_on_tags("on:\n  push:\n    branches:\n      - main\n"))
        wf_perms = permissions_block(sample.splitlines(), indent=0)
        self.assertEqual(wf_perms, {"contents": "write"})
        self.assertTrue(grants_write(wf_perms))
        by_job = dict(workflow_jobs(sample))
        self.assertEqual(job_environment(by_job["a"]), "production")
        self.assertEqual(job_environment(by_job["b"]), "production")
        self.assertNotEqual(job_environment(by_job["c"]), "production")
        self.assertFalse(grants_write(permissions_block(by_job["a"], indent=4)))
        self.assertFalse(grants_write(permissions_block(by_job["b"], indent=4)))
        self.assertTrue(grants_write(permissions_block(by_job["c"], indent=4)))
        self.assertTrue(grants_write(None))

    def test_policy_validator_rejects_bypasses_and_allows_readonly_tag_jobs(self):
        good_release = (
            "on:\n  push:\n    tags:\n      - 'v*'\n"
            "permissions:\n  contents: write\n"
            "jobs:\n  release:\n    environment: production\n    steps:\n      - run: gh release create v1\n"
            "  notify_ro:\n    permissions: read-all\n    steps:\n      - run: echo ok\n"
        )
        validate_workflows([("release.yml", good_release)])
        for bad_name, bad_set in (
            ("missing_env", [("release.yml", good_release.replace("    environment: production\n", ""))]),
            ("expr_env", [("release.yml", good_release.replace("environment: production", "environment: ${{ github.ref_name }}"))]),
            ("unprotected_write_job", [("release.yml", good_release + "  extra:\n    steps:\n      - run: echo hi\n")]),
            ("other_file_publish", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - uses: actions/attest@0000000000000000000000000000000000000000\n")]),
        ):
            with self.assertRaises(AssertionError, msg=bad_name):
                validate_workflows(bad_set)

    def test_release_environment_gates_all_workflows(self):
        self.assertTrue(WORKFLOWS, "workflow files not found")
        validate_workflows([(wf.name, wf.read_text(encoding="utf-8")) for wf in WORKFLOWS])


if __name__ == "__main__":
    unittest.main()
