"""リリースを公開するワークフローのジョブが、承認待ち環境 `production` を必ず通ることを確かめる。

- `gh release create|upload|edit|delete` や来歴証明 (`actions/attest*`) を行うジョブは、
  `environment: production`（または `environment.name: production`）を参照すること（式は不可）
- タグの push / 作成 (`push` / `create`) で発火しうるワークフローで、`production` を参照しないジョブに
  書き込み権限を与えないこと（インデント変化・引用符付きキー・フロー記法・`env:` 配下などの偽装も拒む）
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
PUBLISH_STEP_RE = re.compile(
    r"(?:^|\W)gh\b[^\n]*\brelease\s+(?:create|upload|edit|delete)\b"
    r"|uses:\s*['\"]?actions/attest(?:-build-provenance|-sbom)?@"
)


def strip_comment(line):
    """YAML 行末の `# ...` 注釈を外す（二重引用符内の `\\"` と単一引用符内の `''` を考慮）。"""
    quote = None
    escaped = False
    i = 0
    while i < len(line):
        ch = line[i]
        if quote == '"':
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if i + 1 < len(line) and line[i + 1] == "'":
                    i += 1
                else:
                    quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def unquote(val):
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        inner = val[1:-1]
        if val[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return val


def split_top_level_flow(text, sep=","):
    items, buf = [], []
    quote, escaped, depth = None, False, 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote == '"':
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            buf.append(ch)
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 1
                else:
                    quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch in "{[":
                depth += 1
                buf.append(ch)
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    raise ValueError(f"unbalanced closing bracket in flow YAML: {text!r}")
                buf.append(ch)
            elif ch == sep and depth == 0:
                part = "".join(buf).strip()
                if part:
                    items.append(part)
                buf = []
            else:
                buf.append(ch)
        i += 1
    if quote is not None or depth != 0:
        raise ValueError(f"unclosed flow YAML expression: {text!r}")
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def parse_flow_value(raw):
    s = raw.strip()
    if not s:
        return None
    if s.startswith("{"):
        if not s.endswith("}"):
            raise ValueError(f"malformed flow mapping: {raw!r}")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for item in split_top_level_flow(inner, ","):
            kv = split_top_level_flow(item, ":")
            if len(kv) < 2:
                raise ValueError(f"malformed flow entry: {item!r}")
            k = unquote(kv[0])
            v_raw = item[len(kv[0]):].lstrip()[1:].strip()
            if k in out:
                raise ValueError(f"duplicate flow key: {k!r}")
            out[k] = parse_flow_value(v_raw)
        return out
    if s.startswith("["):
        if not s.endswith("]"):
            raise ValueError(f"malformed flow sequence: {raw!r}")
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [parse_flow_value(item) for item in split_top_level_flow(inner, ",")]
    return unquote(s)


def _leading_spaces(line):
    stripped = line.lstrip(" ")
    if stripped.startswith("\t"):
        raise ValueError(f"tabs are invalid in YAML indentation: {line!r}")
    return len(line) - len(stripped)


def _split_yaml_key_val(content):
    """`key: rest` を引用符付きキー対応で分解する。該当しなければ None。"""
    m = re.match(r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z0-9_.\-]+)\s*:(?:\s+(.*)|\s*)$""", content)
    if not m:
        return None
    key = unquote(m.group(1))
    val = (m.group(2) or "").strip()
    return key, val


def _is_block_scalar_header(val):
    return bool(re.fullmatch(r"[|>][+-]?\d*", val))


def parse_yaml_lines(text):
    """ブロックスカラーを除いた (indent, content) のリストと、インライン外の生テキスト結合を返す。"""
    entries = []
    scalar_indent = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        indent = _leading_spaces(raw)
        if scalar_indent is not None:
            if indent > scalar_indent:
                entries.append((indent, raw.rstrip(), True))
                continue
            scalar_indent = None
        cleaned = strip_comment(raw)
        if not cleaned.strip():
            continue
        entries.append((indent, cleaned.strip(), False))
        content = cleaned.strip()
        if content.startswith("- "):
            after_dash = content[2:].strip()
            kv = _split_yaml_key_val(after_dash)
            if (kv and _is_block_scalar_header(kv[1])) or _is_block_scalar_header(after_dash):
                scalar_indent = indent
        else:
            kv = _split_yaml_key_val(content)
            if kv and _is_block_scalar_header(kv[1]):
                scalar_indent = indent
    return entries


def parse_mapping_entries(entries, start=0, base_indent=None):
    """同一階層のマッピングを {key: (parsed_value, raw_sub_entries)} へ構築する。重複キーは拒否する。"""
    if start >= len(entries):
        return {}, start
    out = {}
    i = start
    while i < len(entries):
        ind, content, in_scalar = entries[i]
        if in_scalar:
            i += 1
            continue
        if base_indent is None:
            base_indent = ind
        if ind < base_indent:
            break
        if ind > base_indent:
            raise ValueError(f"unexpected indentation {ind} (expected {base_indent}) at {content!r}")
        if content.startswith("-") and (len(content) == 1 or content[1].isspace()):
            break
        kv = _split_yaml_key_val(content)
        if kv is None:
            raise ValueError(f"expected YAML mapping entry, got {content!r}")
        key, val = kv
        if key in out:
            raise ValueError(f"duplicate YAML key at indent {base_indent}: {key!r}")
        i += 1
        sub_start = i
        while i < len(entries):
            s_ind, _, _ = entries[i]
            if s_ind <= base_indent:
                break
            i += 1
        sub_entries = entries[sub_start:i]
        if val and not _is_block_scalar_header(val):
            if val.startswith(("{", "[")):
                parsed = parse_flow_value(val)
            else:
                parsed = unquote(val)
            out[key] = (parsed, sub_entries)
        elif not sub_entries or all(s[2] for s in sub_entries):
            out[key] = (None, sub_entries)
        else:
            non_scalar = [s for s in sub_entries if not s[2]]
            first_c = non_scalar[0][1]
            if first_c.startswith("-") and (len(first_c) == 1 or first_c[1].isspace()):
                seq = []
                min_ind = non_scalar[0][0]
                for s_ind, s_c, _ in non_scalar:
                    if s_ind == min_ind and s_c.startswith("-"):
                        seq.append(s_c[1:].strip())
                out[key] = (seq, sub_entries)
            else:
                nested, end_idx = parse_mapping_entries(sub_entries, 0, None)
                if end_idx != len(sub_entries):
                    raise ValueError(f"unconsumed lines in mapping {key!r}: {sub_entries[end_idx:]!r}")
                out[key] = (nested, sub_entries)
    return out, i


def _unwrap_mapping(val):
    if isinstance(val, dict):
        out = {}
        for k, v in val.items():
            out[k] = _unwrap_mapping(v[0] if isinstance(v, tuple) else v)
        return out
    return val


def workflow_jobs(text):
    """`jobs:` ブロックから (ジョブ名, ジョブ設定辞書, 生行一覧) を抽出する。"""
    entries = parse_yaml_lines(text)
    top, _ = parse_mapping_entries(entries)
    if "jobs" not in top:
        return []
    jobs_val, jobs_sub = top["jobs"]
    if isinstance(jobs_val, dict) and jobs_sub == []:
        # フロー記法 `{ job: { ... } }`
        return [(k, (v if isinstance(v, dict) else {}), [f"{k}: {v}"]) for k, v in jobs_val.items()]
    if not isinstance(jobs_val, dict):
        raise ValueError("jobs section must be a mapping")
    out = []
    for name, (job_val, job_sub) in jobs_val.items():
        if job_val is None:
            job_dict = {}
        elif isinstance(job_val, dict):
            job_dict = _unwrap_mapping(job_val)
        else:
            raise ValueError(f"job {name!r} must be a mapping")
        raw_lines = [c for _, c, _ in job_sub]
        out.append((name, job_dict, raw_lines))
    return out


def job_environment(job_dict):
    """ジョブの `environment` 名を返す（文字列・`{ name: ... }` 双方対応）。"""
    if "environment" not in job_dict:
        return None
    env = job_dict["environment"]
    if isinstance(env, dict):
        name = env.get("name")
        return str(name) if name is not None else None
    return str(env) if env is not None else None


def permissions_block(container_dict):
    """マッピング辞書から `permissions` 設定を返す。空値 `permissions:` は fail-closed マーカーを返す。"""
    if "permissions" not in container_dict:
        return None
    val = container_dict["permissions"]
    if val is None:
        return "__empty_permissions__"
    return val


def grants_write(perms):
    """`permissions` が何らかの書き込み権（または未指定・空指定の fail-closed）を含むか返す。"""
    if perms is None:
        return True
    if isinstance(perms, str):
        return perms.lower() != "read-all"
    if isinstance(perms, dict):
        return any(str(v).lower() == "write" for v in perms.values())
    return True


def triggers_on_tags(text):
    """ワークフローの `on` 定義がタグ push / タグ作成 (`create`) で発火しうるか返す。"""
    entries = parse_yaml_lines(text)
    top, _ = parse_mapping_entries(entries)
    if "on" not in top:
        return False
    on_raw = _unwrap_mapping(top["on"][0])
    if isinstance(on_raw, str):
        events = {on_raw: None}
    elif isinstance(on_raw, list):
        events = {str(e): None for e in on_raw}
    elif isinstance(on_raw, dict):
        events = on_raw
    else:
        return True  # 不明な型は fail-closed
    if "create" in events:
        return True
    if "push" not in events:
        return False
    push_cfg = events["push"]
    if push_cfg is None or not isinstance(push_cfg, dict) or len(push_cfg) == 0:
        return True
    if "tags" in push_cfg or "tags-ignore" in push_cfg:
        return True
    if "branches" not in push_cfg and "branches-ignore" not in push_cfg:
        return True
    return False


def validate_workflows(workflow_texts):
    """ワークフロー群（(ファイル名, 本文) の並び）が `production` 環境ゲート規約を満たすか検証する。"""
    publish_jobs = []
    tag_workflows = []
    for wf_name, text in workflow_texts:
        entries = parse_yaml_lines(text)
        top, _ = parse_mapping_entries(entries)
        wf_map = _unwrap_mapping(top)
        if triggers_on_tags(text):
            tag_workflows.append((wf_name, wf_map, workflow_jobs(text)))
        for name, job_dict, raw_lines in workflow_jobs(text):
            raw_text = "\n".join(raw_lines)
            joined = re.sub(r"(?<!\\)\\[ \t]*\r?\n", " ", raw_text)
            if PUBLISH_STEP_RE.search(joined):
                publish_jobs.append((wf_name, name, job_dict))
    if not publish_jobs:
        raise AssertionError("no release publish or attestation job found in workflows")
    for wf_name, job_name, job_dict in publish_jobs:
        env = job_environment(job_dict)
        if env != "production":
            raise AssertionError(
                f"{wf_name}:{job_name} publishes releases or attestations without environment: production (got {env!r})"
            )
    if not tag_workflows:
        raise AssertionError("no tag-triggered workflow found")
    for wf_name, wf_map, jobs_list in tag_workflows:
        wf_perms = permissions_block(wf_map)
        for name, job_dict, _ in jobs_list:
            if job_environment(job_dict) == "production":
                continue
            job_perms = permissions_block(job_dict)
            effective = wf_perms if job_perms is None else job_perms
            if grants_write(effective):
                raise AssertionError(
                    f"{wf_name}:{name} runs on tag push outside environment: production with write permissions ({effective!r})"
                )


class ReleaseEnvironmentPolicyTests(unittest.TestCase):
    def test_helpers_read_environment_and_permissions_in_every_form(self):
        sample = (
            "'on':\n"
            "  push:\n"
            "    tags:\n"
            "      - 'v*'\n"
            "permissions:\n"
            '  "contents": write\n'
            "jobs:\n"
            "  a:\n"
            "    environment: production\n"
            "    permissions: { }\n"
            "  'b':\n"
            "    environment: { name: 'production' } # guarded\n"
            "    permissions:\n"
            "      'contents': read\n"
            "  c:\n"
            "    environment: ${{ github.ref_name }}\n"
            "    permissions: write-all\n"
            "  d: { environment: { name: production }, permissions: { contents: read } }\n"
        )
        self.assertTrue(triggers_on_tags(sample))
        self.assertTrue(triggers_on_tags("on: { push: { tags: ['v*'] } }\n"))
        self.assertTrue(triggers_on_tags("on: push\n"))
        self.assertTrue(triggers_on_tags("on: [push, pull_request]\n"))
        self.assertTrue(triggers_on_tags("on: create\n"))
        self.assertTrue(triggers_on_tags("on:\n  push:\n    paths: ['**']\n"))
        self.assertFalse(triggers_on_tags("on:\n  push:\n    branches:\n      - main\n"))

        by_job = {name: jd for name, jd, _ in workflow_jobs(sample)}
        self.assertEqual(job_environment(by_job["a"]), "production")
        self.assertEqual(job_environment(by_job["b"]), "production")
        self.assertEqual(job_environment(by_job["d"]), "production")
        self.assertNotEqual(job_environment(by_job["c"]), "production")
        self.assertFalse(grants_write(permissions_block(by_job["a"])))
        self.assertFalse(grants_write(permissions_block(by_job["b"])))
        self.assertFalse(grants_write(permissions_block(by_job["d"])))
        self.assertTrue(grants_write(permissions_block(by_job["c"])))
        self.assertTrue(grants_write(None))
        self.assertTrue(grants_write("__empty_permissions__"))

    def test_policy_validator_rejects_bypasses_and_allows_readonly_tag_jobs(self):
        good_release = (
            "on:\n  push:\n    tags:\n      - 'v*'\n"
            "permissions:\n  contents: write\n"
            "jobs:\n  release:\n    environment: { name: production }\n    steps:\n      - run: gh release create v1\n"
            "  notify_ro:\n    permissions: { contents: read }\n    steps:\n      - run: echo ok\n"
            "  empty_ok:\n    permissions: { }\n    steps:\n      - run: echo ok\n"
        )
        validate_workflows([("release.yml", good_release)])

        bypass_cases = [
            ("missing_env", [("release.yml", good_release.replace("    environment: { name: production }\n", ""))]),
            ("expr_env", [("release.yml", good_release.replace("environment: { name: production }", "environment: ${{ github.ref_name }}"))]),
            ("unprotected_write_job", [("release.yml", good_release + "  extra:\n    steps:\n      - run: echo hi\n")]),
            ("other_file_publish", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - uses: actions/attest@0000000000000000000000000000000000000000\n")]),
            ("flow_on_push_tags", [("release.yml", good_release), ("other.yml", "on: { push: { tags: ['v*'] } }\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("bare_on_push", [("release.yml", good_release), ("other.yml", "on: push\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("on_push_list", [("release.yml", good_release), ("other.yml", "on: [push, pull_request]\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("on_push_paths_only", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    paths: ['**']\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("on_create_tag", [("release.yml", good_release), ("other.yml", "on: create\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("quoted_perm_key", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  \"contents\": write\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("indent4_job", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n    evil:\n        steps:\n          - run: echo hi\n")]),
            ("indent6_job_perms", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions: read-all\njobs:\n  evil:\n      permissions: write-all\n      steps:\n        - run: echo hi\n")]),
            ("flow_job", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n  evil: { permissions: write-all }\n")]),
            ("quoted_job_id", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n  'evil':\n    steps:\n      - run: echo hi\n")]),
            ("empty_perms_null", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("block_scalar_env_spoof", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n  evil:\n    steps:\n      - run: |\n          environment: production\n          gh release create v1\n")]),
            ("env_key_spoof", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n  evil:\n    env:\n      environment: production\n    steps:\n      - run: echo hi\n")]),
            ("escaped_quote_comment", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: echo \"a\\\" #\"; gh release create v1\n")]),
            ("gh_flag_before_release", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: gh -R o/r release create v1\n")]),
            ("line_continuation_gh", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: |\n          gh release \\\n            create v1\n")]),
        ]
        for bad_name, bad_set in bypass_cases:
            with self.assertRaises(AssertionError, msg=bad_name):
                validate_workflows(bad_set)

        with self.assertRaises(ValueError, msg="duplicate_perms_overwrite"):
            validate_workflows([
                ("release.yml", good_release),
                ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions: read-all\npermissions: write-all\njobs:\n  j:\n    steps:\n      - run: echo ok\n"),
            ])

    def test_release_environment_gates_all_workflows(self):
        self.assertTrue(WORKFLOWS, "workflow files not found")
        validate_workflows([(wf.name, wf.read_text(encoding="utf-8")) for wf in WORKFLOWS])


if __name__ == "__main__":
    unittest.main()
