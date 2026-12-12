"""リリースを公開するワークフローのジョブが、承認待ち環境 `production` を必ず通ることを確かめる。

- `gh release create|upload|edit|delete` や来歴証明 (`actions/attest*`) を行うジョブは、
  `environment: production`（または `environment.name: production`）を参照すること（式は不可）
- タグの push / 作成 (`push` / `create`) で発火しうるワークフローで、`production` を参照しないジョブに
  書き込み権限を与えないこと（インデント変化・引用符付きキー・フロー記法・`env:` 配下などの偽装も拒む）
"""
from pathlib import Path
import re
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
ATTEST_ACTION_RE = re.compile(r"^actions/attest(?:-build-provenance|-sbom)?@")
ATTEST_USES_LINE_RE = re.compile(r"['\"]?uses['\"]?\s*:\s*['\"]?actions/attest(?:-build-provenance|-sbom)?@")
_GH_RELEASE_MUTATE_SUBCMDS = frozenset({"create", "new", "upload", "edit", "delete", "delete-asset"})
_GH_RELEASE_ALL_SUBCMDS = _GH_RELEASE_MUTATE_SUBCMDS | frozenset({"download", "list", "view", "verify", "verify-asset"})
_SHELL_CMD_PREFIXES = frozenset(
    {"if", "elif", "then", "else", "do", "while", "until", "!", "time", "command", "exec", "nohup", "env", "sudo", "timeout"}
)
_SHELL_WRAPPER_CMDS = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "eval", "ssh", "xargs"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_REDIR_ALONE_RE = re.compile(r"^(?:\d*|&)(?:<{1,3}|>{1,2}|<>)$")
_REDIR_ATTACHED_RE = re.compile(r"^(?:\d*[<>]+.*|&[<>]+.*)$")


def _gh_release_mutates_at(clean, cmd_idx):
    """`clean[cmd_idx]` (`gh`) 以降が `gh ... release [flags] create|new|upload|edit|delete|delete-asset` か判定する。"""
    idx = cmd_idx + 1
    while idx < len(clean) and clean[idx].startswith("-"):
        flag = clean[idx]
        idx += 1
        if flag == "--":
            break
        if "=" not in flag and idx < len(clean) and not clean[idx].startswith("-") and clean[idx] != "release":
            idx += 1
    if idx < len(clean) and clean[idx] == "release":
        j = idx + 1
        while j < len(clean) and clean[j].startswith("-"):
            flag = clean[j]
            j += 1
            if flag == "--":
                break
            if (
                "=" not in flag
                and j < len(clean)
                and not clean[j].startswith("-")
                and clean[j] not in _GH_RELEASE_ALL_SUBCMDS
            ):
                j += 1
        return j < len(clean) and clean[j] in _GH_RELEASE_MUTATE_SUBCMDS
    return False


def _command_mutates_release(tokens, depth):
    """単一コマンドの (トークン, クォート有無) 列が `gh release` 変更操作か判定する。"""
    clean = []
    skip_next = False
    for tok, had_quote in tokens:
        if skip_next:
            skip_next = False
            continue
        if not had_quote and _REDIR_ALONE_RE.match(tok):
            skip_next = True
            continue
        if not had_quote and _REDIR_ATTACHED_RE.match(tok):
            continue
        clean.append(tok)

    k = 0
    while k < len(clean):
        tok = clean[k]
        if _ENV_ASSIGN_RE.match(tok):
            k += 1
            continue
        base = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if base in _SHELL_CMD_PREFIXES:
            k += 1
            if base in ("env", "sudo", "command", "exec", "timeout"):
                while k < len(clean) and clean[k].startswith("-"):
                    f = clean[k]
                    k += 1
                    if f == "--":
                        break
                    if base == "env" and f in ("-S", "--split-string") and k < len(clean):
                        if depth < 4 and "gh" in clean[k] and _scan_script(clean[k], depth + 1):
                            return True
                        k += 1
                    elif base == "env" and ((f.startswith("-S") and len(f) > 2) or f.startswith("--split-string=")):
                        val = f[2:] if f.startswith("-S") else f.split("=", 1)[1]
                        if depth < 4 and "gh" in val and _scan_script(val, depth + 1):
                            return True
                    elif (
                        (base in ("env", "sudo") and f in ("-u", "-C", "-g", "-h", "-p", "--chdir", "--user"))
                        or (base == "exec" and f == "-a")
                        or (base == "timeout" and f in ("-s", "-k", "--signal", "--kill-after"))
                    ) and k < len(clean):
                        k += 1
                if base == "timeout" and k < len(clean) and clean[k].rsplit("/", 1)[-1].rsplit("\\", 1)[-1] != "gh":
                    k += 1
            continue
        break
    if k >= len(clean):
        return False

    cmd_base = clean[k].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if cmd_base == "gh":
        return _gh_release_mutates_at(clean, k)

    if cmd_base == "eval":
        for idx in range(k + 1, len(clean)):
            if clean[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1] == "gh" and _gh_release_mutates_at(clean, idx):
                return True
        if depth < 4:
            for arg in clean[k + 1 :]:
                if "gh" in arg and _scan_script(arg, depth + 1):
                    return True
            joined = " ".join(clean[k + 1 :])
            if "gh" in joined and _scan_script(joined, depth + 1):
                return True
        return False

    if cmd_base in _SHELL_WRAPPER_CMDS:
        for idx in range(k + 1, len(clean)):
            if clean[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1] == "gh" and _gh_release_mutates_at(clean, idx):
                return True
        if depth < 4:
            for arg in clean[k + 1 :]:
                if "gh" in arg and _scan_script(arg, depth + 1):
                    return True
    return False


def _scan_script(script, depth=0):
    """反復スタックによる 1 パス・厳密 $O(N)$ シェルコマンド走査（深さ無制限の `$(...)` ネストでも再帰ゼロ）。"""
    tokens = []
    buf = []
    has_tok = False
    had_quote = False
    quote = None
    escaped = False
    mode = "top"
    stack = []
    i = 0
    n = len(script)

    def push_tok():
        nonlocal has_tok, had_quote
        if has_tok or buf:
            tokens.append(("".join(buf), had_quote))
            buf.clear()
            has_tok = False
            had_quote = False

    def finish_cmd():
        nonlocal tokens
        push_tok()
        if tokens:
            hit = _command_mutates_release(tokens, depth)
            tokens = []
            if hit:
                return True
        return False

    def push_frame(new_mode):
        nonlocal tokens, buf, has_tok, had_quote, quote, escaped, mode
        stack.append((tokens, buf, has_tok, had_quote, quote, escaped, mode))
        tokens = []
        buf = []
        has_tok = False
        had_quote = False
        quote = None
        escaped = False
        mode = new_mode

    def pop_frame():
        nonlocal tokens, buf, has_tok, had_quote, quote, escaped, mode
        tokens, buf, has_tok, had_quote, quote, escaped, mode = stack.pop()

    while i < n:
        ch = script[i]
        if quote == '"':
            if escaped:
                if ch in ('"', "\\", "$", "`"):
                    buf.append(ch)
                else:
                    buf.append("\\")
                    buf.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
            elif ch == "$" and i + 1 < n and script[i + 1] == "(":
                push_frame("cmd_subst")
                i += 2
                continue
            elif ch == "`":
                push_frame("backtick")
                i += 1
                continue
            else:
                buf.append(ch)
        elif quote == "'":
            if ch == "'":
                quote = None
            else:
                buf.append(ch)
        else:
            if ch == "#" and not has_tok and not buf:
                while i < n and script[i] not in ("\n", "\r"):
                    i += 1
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "(":
                has_tok = True
                push_frame("cmd_subst")
                i += 2
                continue
            if ch == "`":
                if mode == "backtick":
                    if finish_cmd():
                        return True
                    pop_frame()
                else:
                    has_tok = True
                    push_frame("backtick")
                i += 1
                continue
            if ch == "(":
                if finish_cmd():
                    return True
                push_frame("paren")
                i += 1
                continue
            if ch == ")":
                if finish_cmd():
                    return True
                if stack and mode in ("cmd_subst", "paren"):
                    pop_frame()
                i += 1
                continue
            if ch in (";", "|", "&", "\n", "\r") or (ch in ("{", "}") and not has_tok and not buf):
                if finish_cmd():
                    return True
            elif ch.isspace():
                push_tok()
            elif ch in ("'", '"'):
                quote = ch
                has_tok = True
                had_quote = True
            elif ch == "\\" and i + 1 < n:
                buf.append(script[i + 1])
                has_tok = True
                i += 2
                continue
            else:
                buf.append(ch)
                has_tok = True
        i += 1

    if finish_cmd():
        return True
    while stack:
        pop_frame()
        if finish_cmd():
            return True
    return False


def contains_gh_release_mutation(script):
    """スクリプト文字列内に `gh release` 公開・変更操作が含まれるか線形時間で判定する。"""
    return _scan_script(script, 0)


def contains_publish_or_attest(text):
    """文字列内に公開用 `gh release` 操作または `actions/attest*` 参照が含まれるか判定する。"""
    return bool(ATTEST_USES_LINE_RE.search(text) or contains_gh_release_mutation(text))


def _scan_flow_fragment(line, quote=None, escaped=False, depth=0):
    """フロー状態の更新と `#` 行末コメント除去を同時に行う。"""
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
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    raise ValueError(f"unbalanced closing bracket in flow YAML: {line!r}")
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip(), quote, escaped, depth
        i += 1
    return line.rstrip(), quote, escaped, depth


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
        out = []
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if nxt == "n":
                    out.append("\n")
                    i += 2
                    continue
                if nxt == "r":
                    out.append("\r")
                    i += 2
                    continue
                if nxt == "t":
                    out.append("\t")
                    i += 2
                    continue
                if nxt in ("\\", '"', "/"):
                    out.append(nxt)
                    i += 2
                    continue
                if nxt in ("\n", "\r"):
                    j = i + 2
                    if nxt == "\r" and j < n and inner[j] == "\n":
                        j += 1
                    while j < n and inner[j] in (" ", "\t"):
                        j += 1
                    if out and not out[-1].isspace():
                        out.append(" ")
                    i = j
                    continue
                out.append(nxt)
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)
    return val


def _split_first_top_level_colon(item):
    """フローエントリ `key: val` を最初のトップレベル `:` で分解する。空値も許す。"""
    quote, escaped, depth = None, False, 0
    i = 0
    while i < len(item):
        ch = item[i]
        if quote == '"':
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if i + 1 < len(item) and item[i + 1] == "'":
                    i += 1
                else:
                    quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
            elif ch == ":" and depth == 0:
                return item[:i].strip(), item[i + 1 :].strip()
        i += 1
    return None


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
            kv = _split_first_top_level_colon(item)
            if kv is None:
                raise ValueError(f"malformed flow entry: {item!r}")
            k_raw, v_raw = kv
            k = unquote(k_raw)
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


_YAML_KV_RE = re.compile(
    r"""^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[A-Za-z0-9_.\-]+)\s*:(?:\s+(.*)|\s*)$""",
    re.DOTALL,
)


def _split_yaml_key_val(content):
    """`key: rest` を引用符付きキー対応で分解する。該当しなければ None。"""
    m = _YAML_KV_RE.match(content)
    if not m:
        return None
    key = unquote(m.group(1))
    val = (m.group(2) or "").strip()
    return key, val


def _is_block_scalar_header(val):
    return bool(re.fullmatch(r"[|>][+-]?\d*", val))


def _is_seq_line(content):
    return content == "-" or (len(content) >= 2 and content[0] == "-" and content[1].isspace())


def _dash_key_column(indent, content):
    rest = content[1:]
    return indent + 1 + (len(rest) - len(rest.lstrip(" ")))


def _flow_start_in_content(content):
    """行内のフロー値開始位置を返す。フロー値開始でなければ None。"""
    if content.startswith(("{", "[")):
        return 0
    if _is_seq_line(content):
        col = len(content) - len(content[1:].lstrip(" "))
        if col >= len(content):
            return None
        after = content[col:]
        if after.startswith(("{", "[")):
            return col
        m = _YAML_KV_RE.match(after)
        if m and m.group(2) and m.group(2).lstrip().startswith(("{", "[")):
            return col + m.start(2) + (len(m.group(2)) - len(m.group(2).lstrip()))
        return None
    m = _YAML_KV_RE.match(content)
    if m and m.group(2) and m.group(2).lstrip().startswith(("{", "[")):
        return m.start(2) + (len(m.group(2)) - len(m.group(2).lstrip()))
    return None


def _extract_block_scalar(header, scalar_entries):
    lines = [c for _, c, _ in scalar_entries]
    if not lines:
        return ""
    min_indent = min((len(ln) - len(ln.lstrip(" "))) for ln in lines if ln.strip())
    dedented = [ln[min_indent:] if len(ln) >= min_indent else ln.lstrip(" ") for ln in lines]
    sep = " " if header.startswith(">") else "\n"
    return sep.join(dedented)


def _normalize_run_script(script):
    # YAML の行継続は抽出済み。シェルの `#` コメント全行のみ除き、`\` 継続を空白で結合する。
    non_comment = [ln for ln in script.splitlines() if not ln.lstrip().startswith("#")]
    return re.sub(r"(?<!\\)\\[ \t]*\r?\n", " ", "\n".join(non_comment))


def parse_yaml_lines(text):
    """`(indent, content, in_scalar)` のリストを返す（複数行フロー・スカラー・文書境界に対応）。"""
    entries = []
    scalar_floor = None
    pending_scalar = None  # (dash_indent, min_indent)
    flow_state = None  # (start_indent, lines, quote, escaped, depth)
    for raw in text.splitlines():
        if flow_state is not None:
            _leading_spaces(raw)
            start_ind, f_lines, quote, escaped, depth = flow_state
            if not raw.strip():
                if quote is not None:
                    f_lines.append("")
                continue
            was_quoted = quote is not None
            frag, quote, escaped, depth = _scan_flow_fragment(raw, quote, escaped, depth)
            f_lines.append(frag if was_quoted else frag.lstrip(" "))
            if quote is None and depth == 0:
                entries.append((start_ind, "\n".join(f_lines), False))
                flow_state = None
            else:
                flow_state = (start_ind, f_lines, quote, escaped, depth)
            continue

        if not raw.strip():
            continue
        indent = _leading_spaces(raw)
        if pending_scalar is not None:
            dash_ind, key_ind = pending_scalar
            pending_scalar = None
            if indent > key_ind:
                scalar_floor = key_ind
                entries.append((indent, raw.rstrip(), True))
                continue
            if indent > dash_ind:
                scalar_floor = dash_ind
                entries.append((indent, raw.rstrip(), True))
                continue

        if scalar_floor is not None:
            if indent > scalar_floor:
                entries.append((indent, raw.rstrip(), True))
                continue
            scalar_floor = None

        cleaned = strip_comment(raw)
        content = cleaned.strip()
        if not content or content in ("---", "..."):
            continue

        flow_pos = _flow_start_in_content(content)
        if flow_pos is not None:
            _, quote, escaped, depth = _scan_flow_fragment(content[flow_pos:], None, False, 0)
            if quote is not None or depth > 0:
                flow_state = (indent, [content], quote, escaped, depth)
                continue

        entries.append((indent, content, False))
        if _is_seq_line(content):
            after_dash = content[1:].strip()
            kv = _split_yaml_key_val(after_dash)
            if kv and _is_block_scalar_header(kv[1]):
                pending_scalar = (indent, _dash_key_column(indent, content))
            elif _is_block_scalar_header(after_dash):
                scalar_floor = indent
        else:
            kv = _split_yaml_key_val(content)
            if kv and _is_block_scalar_header(kv[1]):
                scalar_floor = indent
    if flow_state is not None:
        raise ValueError("unclosed multiline flow YAML expression")
    return entries


def _parse_block_sequence(entries):
    """ブロック配列 `- ...` を要素のリストへ変換する（スカラー・フロー・入れ子マッピング対応）。"""
    seq = []
    seq_indent = entries[0][0]
    i = 0
    while i < len(entries):
        s_ind, s_c, s_sc = entries[i]
        if s_sc or s_ind != seq_indent or not _is_seq_line(s_c):
            raise ValueError(f"unexpected entry in sequence at indent {seq_indent}: {entries[i]!r}")
        i += 1
        c_start = i
        while i < len(entries):
            n_ind, n_c, n_sc = entries[i]
            if not n_sc and n_ind == seq_indent and _is_seq_line(n_c):
                break
            if not n_sc and n_ind < seq_indent:
                break
            i += 1
        children = entries[c_start:i]
        after_dash = s_c[1:].strip()
        if not after_dash:
            if not children:
                seq.append(None)
            elif all(c[2] for c in children):
                seq.append("\n".join(c[1].lstrip() for c in children))
            elif not children[0][2] and _is_seq_line(children[0][1]):
                seq.append(_parse_block_sequence(children))
            else:
                nested, end_idx = parse_mapping_entries(children, 0, None)
                if end_idx != len(children):
                    raise ValueError(f"unconsumed lines in sequence item: {children[end_idx:]!r}")
                seq.append(_unwrap_mapping(nested))
        elif after_dash.startswith(("{", "[")):
            if children:
                raise ValueError(f"unexpected children under flow sequence item: {children!r}")
            seq.append(parse_flow_value(after_dash))
        elif _split_yaml_key_val(after_dash) is not None:
            key_col = _dash_key_column(seq_indent, s_c)
            synth = [(key_col, after_dash, False)] + children
            nested, end_idx = parse_mapping_entries(synth, 0, key_col)
            if end_idx != len(synth):
                raise ValueError(f"unconsumed lines in sequence mapping item: {synth[end_idx:]!r}")
            seq.append(_unwrap_mapping(nested))
        else:
            if children:
                raise ValueError(f"unexpected children under scalar sequence item: {children!r}")
            seq.append(unquote(after_dash))
    return seq


def parse_mapping_entries(entries, start=0, base_indent=None):
    """同一階層のマッピングを {key: (parsed_value, raw_sub_entries)} へ構築する。重複キーは拒否する。"""
    if start >= len(entries):
        return {}, start
    if start == 0 and base_indent is None and not entries[0][2] and entries[0][1].startswith("{"):
        parsed_top = parse_flow_value(entries[0][1])
        if not isinstance(parsed_top, dict):
            raise ValueError(f"expected top-level YAML mapping, got {entries[0][1]!r}")
        if len(entries) != 1:
            raise ValueError(f"unconsumed lines after top-level flow mapping: {entries[1:]!r}")
        return {k: (v, []) for k, v in parsed_top.items()}, 1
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
        if _is_seq_line(content):
            break
        kv = _split_yaml_key_val(content)
        if kv is None:
            raise ValueError(f"expected YAML mapping entry, got {content!r}")
        key, val = kv
        if key in out:
            raise ValueError(f"duplicate YAML key at indent {base_indent}: {key!r}")
        i += 1
        sub_start = i
        is_scalar_hdr = _is_block_scalar_header(val)
        if is_scalar_hdr:
            while i < len(entries) and entries[i][2]:
                i += 1
        elif (
            not val
            and i < len(entries)
            and entries[i][0] == base_indent
            and not entries[i][2]
            and _is_seq_line(entries[i][1])
        ):
            while i < len(entries):
                s_ind, s_c, s_sc = entries[i]
                if s_sc or s_ind > base_indent:
                    i += 1
                elif s_ind == base_indent and _is_seq_line(s_c):
                    i += 1
                else:
                    break
        else:
            while i < len(entries):
                s_ind, _, _ = entries[i]
                if s_ind <= base_indent:
                    break
                i += 1
        sub_entries = entries[sub_start:i]
        if is_scalar_hdr:
            out[key] = (_extract_block_scalar(val, sub_entries), sub_entries)
        elif val:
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
            if len(non_scalar) == 1 and first_c.startswith(("{", "[")):
                out[key] = (parse_flow_value(first_c), sub_entries)
            elif _is_seq_line(first_c):
                out[key] = (_parse_block_sequence(sub_entries), sub_entries)
            else:
                if all(
                    _split_yaml_key_val(c) is None
                    and not _is_seq_line(c)
                    and not c.startswith(("{", "["))
                    for _, c, _ in non_scalar
                ):
                    out[key] = (" ".join(unquote(c) for _, c, _ in non_scalar), sub_entries)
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
    if isinstance(val, list):
        return [_unwrap_mapping(x) for x in val]
    return val


def workflow_jobs(text):
    """`jobs:` ブロックから (ジョブ名, ジョブ設定辞書, 生行一覧) を抽出する。"""
    entries = parse_yaml_lines(text)
    top, _ = parse_mapping_entries(entries)
    if "jobs" not in top:
        return []
    jobs_val, jobs_sub = top["jobs"]
    non_scalar_jobs_sub = [s for s in jobs_sub if not s[2]]
    if isinstance(jobs_val, dict) and (
        jobs_sub == []
        or (len(non_scalar_jobs_sub) == 1 and non_scalar_jobs_sub[0][1].startswith("{"))
    ):
        # フロー記法 `{ job: { ... } }`（同一行・次行・複数行双方）
        return [(k, (_unwrap_mapping(v) if isinstance(v, dict) else {}), []) for k, v in jobs_val.items()]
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
        raw_lines = [c for _, c, in_sc in job_sub if not (in_sc and c.lstrip().startswith("#"))]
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
    """`permissions` が何らかの書き込み権（または未指定・空指定・スカラー/不正型の fail-closed）を含むか返す。"""
    if perms is None:
        return True
    if isinstance(perms, str):
        return perms.lower() != "read-all"
    if isinstance(perms, dict):
        return any(not (isinstance(v, str) and v.lower() in ("read", "none")) for v in perms.values())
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


def job_publishes_or_attests(job_dict, raw_lines):
    """ジョブが GitHub Release の公開操作または来歴証明 (`actions/attest*`) を実行するか判定する。"""
    top_uses = job_dict.get("uses")
    if isinstance(top_uses, str) and ATTEST_ACTION_RE.match(top_uses.strip()):
        return True
    steps = job_dict.get("steps")
    if steps is not None:
        if not isinstance(steps, list):
            return True  # steps の構造が不明な場合は fail-closed
        for step in steps:
            if isinstance(step, dict):
                uses = step.get("uses")
                if isinstance(uses, str) and ATTEST_ACTION_RE.match(uses.strip()):
                    return True
                run = step.get("run")
                if isinstance(run, str) and contains_gh_release_mutation(_normalize_run_script(run)):
                    return True
            else:
                if contains_publish_or_attest(_normalize_run_script(str(step))):
                    return True
        return False
    if raw_lines:
        return contains_publish_or_attest(_normalize_run_script("\n".join(raw_lines)))
    return False


def validate_workflows(workflow_texts):
    """ワークフロー群（(ファイル名, 本文) の並び）が `production` 環境ゲート規約を満たすか検証する。"""
    publish_jobs = []
    tag_workflows = []
    for wf_name, text in workflow_texts:
        entries = parse_yaml_lines(text)
        top, _ = parse_mapping_entries(entries)
        wf_map = _unwrap_mapping(top)
        jobs_list = workflow_jobs(text)
        if triggers_on_tags(text):
            tag_workflows.append((wf_name, wf_map, jobs_list))
        for name, job_dict, raw_lines in jobs_list:
            if job_publishes_or_attests(job_dict, raw_lines):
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
            ("gh_flag_between_release_repo", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: gh release --repo o/r create v1\n")]),
            ("gh_flag_between_release_short_repo", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: gh release -R o/r create v1\n")]),
            ("gh_flag_between_release_bool", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: gh release --help create v1\n")]),
            ("gh_flag_between_release_quoted", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: gh release -R "o/r" create v1\n')]),
            ("gh_flag_multi_and_eq", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: gh release --repo=o/r --draft -R 'a/b' create v1\n")]),
            ("gh_flag_empty_quotes_between", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: gh release -R "" -! "" create v1\n')]),
            ("gh_quote_crossover_semicolon", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: echo "gh"; gh release create v1\n')]),
            ("gh_quote_crossover_newline", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: |\n          echo \"using gh\"\n          gh release create v1\n")]),
            ("gh_quote_crossover_single", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: |\n          echo 'gh'\n          gh release create v1\n")]),
            ("gh_env_var_quoted_prefix", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: FOO="gh" gh release create v1\n')]),
            ("gh_inline_comment_quoted_before", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: |\n          echo ok # \"gh\"\n          gh release create v1\n")]),
            ("quoted_gh_binary", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: "gh" release create v1\n')]),
            ("single_quoted_gh_binary", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: 'gh' release create v1\n")]),
            ("gh_release_new_alias", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: gh release new v1\n")]),
            ("gh_release_delete_asset", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: gh release delete-asset v1 a.zip -y\n")]),
            ("gh_subshell_paren", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: OUT=$(gh release create v1)\n")]),
            ("gh_if_paren_subshell", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: if (gh release create v1); then :; fi\n")]),
            ("gh_quoted_cmd_subst", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: X="$(gh release create v1)"\n')]),
            ("gh_bash_c_wrapper", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: bash -c "gh release create v1"\n')]),
            ("gh_if_keyword_prefix", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: if gh release create v1; then echo ok; fi\n")]),
            ("gh_xargs_unquoted", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: echo v1 | xargs gh release create\n")]),
            ("gh_xargs_flag_unquoted", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: echo v1 | xargs -n1 gh release create\n")]),
            ("gh_eval_unquoted", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: eval gh release create v1\n")]),
            ("gh_eval_split_quoted", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: eval "gh release" create v1\n')]),
            ("gh_ssh_unquoted", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: ssh prod gh release create v1\n")]),
            ("gh_redir_prefix_attached", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: </dev/null 2>/dev/null gh release create v1\n")]),
            ("gh_redir_prefix_spaced", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: 2> /dev/null gh release create v1\n")]),
            ("gh_exec_a_flag", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: exec -a x gh release create v1\n")]),
            ("gh_env_split_string", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: env -S "gh release create v1"\n')]),
            ("gh_timeout_prefix", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: timeout 30s gh release create v1\n")]),
            ("gh_backtick_inside_quotes", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: X="`gh release create v1`"\n')]),
            ("gh_nested_1500_cmd_subst_create", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run: " + "$( " * 1500 + "gh release create v1" + " )" * 1500 + "\n")]),
            ("line_continuation_gh", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  evil:\n    steps:\n      - run: |\n          gh release \\\n            create v1\n")]),
            ("block_jobs_flow_job_gh_release", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub: { steps: [{ run: gh release create v1 }] }\n")]),
            ("block_jobs_flow_job_attest", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub: { steps: [{ uses: actions/attest@0000000000000000000000000000000000000000 }] }\n")]),
            ("flow_jobs_attest", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs: { pub: { steps: [{ uses: actions/attest-build-provenance@0000000000000000000000000000000000000000 }] } }\n")]),
            ("flow_jobs_gh_multiline_escaped", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs: { pub: { steps: [{ run: "gh release \\\\\\n  create v1" }] } }\n')]),
            ("flow_jobs_gh_multiline_actual", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs: { pub: { steps: [{ run: "gh release \\\\\n  create v1" }] } }\n')]),
            ("quoted_uses_key", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - \"uses\": actions/attest-build-provenance@0000000000000000000000000000000000000000\n")]),
            ("quoted_on_seq_push", [("release.yml", good_release), ("other.yml", "on:\n  - 'push'\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("quoted_on_seq_create", [("release.yml", good_release), ("other.yml", "on:\n  - \"create\"\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("perm_block_scalar_write", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents: |\n    write\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("perm_folded_scalar_write", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents: >\n    write\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("same_indent_steps_bypass", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n    - run: gh release create v1\n")]),
            ("same_indent_steps_compact_scalar", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n    - run: |\n      gh release create v1\n")]),
            ("same_indent_tags_bypass", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags:\n    - 'v*'\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("multiline_flow_on_bypass", [("release.yml", good_release), ("other.yml", "on: {\n  push: { tags: ['v*'] },\n  pull_request: ,\n}\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("nested_multiline_flow_on_bypass", [("release.yml", good_release), ("other.yml", "on: {\n  push: {\n    tags: ['v*']\n  }\n}\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("jobs_newline_flow_bypass", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  { pub: { steps: [{ uses: actions/attest@0000000000000000000000000000000000000000 }] } }\n")]),
            ("jobs_newline_flow_mixed_attest_bypass", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  {\n    a: { environment: production, steps: [{ run: gh release create v1 }] },\n    b: { steps: [{ uses: actions/attest@0000000000000000000000000000000000000000 }] }\n  }\n")]),
            ("jobs_newline_multiline_flow_bypass", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  {\n    pub: {\n      steps: [\n        { run: gh release --repo o/r create v1 }\n      ]\n    }\n  }\n")]),
            ("step_plain_multiline_gh_bypass", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  pub:\n    steps:\n      - run:\n          gh release\n          create v1\n")]),
            ("perm_plain_multiline_write_bypass", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents:\n    write\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("perm_plain_multiline_quoted_write_bypass", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents:\n    \"write\"\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("flow_null_push_bypass", [("release.yml", good_release), ("other.yml", "on: { push: , pull_request: }\njobs:\n  evil:\n    steps:\n      - run: echo hi\n")]),
            ("top_level_flow_bypass", [("release.yml", good_release), ("other.yml", "{ on: workflow_dispatch, jobs: { pub: { steps: [{ uses: actions/attest@0000000000000000000000000000000000000000 }] } } }\n")]),
        ]
        for bad_name, bad_set in bypass_cases:
            with self.assertRaises(AssertionError, msg=bad_name):
                validate_workflows(bad_set)

        valid_cases = [
            ("same_indent_seq_tags_ro", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags:\n    - 'v*'\npermissions: read-all\njobs:\n  ro:\n    steps:\n    - run: echo ok\n")]),
            ("same_indent_seq_with_sibling_key", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags:\n    - 'v*'\njobs:\n  ro:\n    steps:\n    - run: echo ok\n    permissions: read-all\n")]),
            ("yaml_doc_markers", [("release.yml", good_release), ("other.yml", "---\non:\n  push:\n    tags:\n    - 'v*'\npermissions: read-all\njobs:\n  ro:\n    steps:\n      - run: echo ok\n...\n")]),
            ("multiline_flow_on_ro", [("release.yml", good_release), ("other.yml", "on: {\n  push: , # trigger on push\n  pull_request:\n}\npermissions: read-all\njobs:\n  ro:\n    steps:\n      - run: echo ok\n")]),
            ("nested_multiline_flow_on_branches_only", [("release.yml", good_release), ("other.yml", "on: {\n  push: {\n    branches: ['main']\n  }\n}\njobs:\n  rw_ok:\n    permissions: write-all\n    steps:\n      - run: echo ok\n")]),
            ("nested_multiline_flow_on_branches_ignore_only", [("release.yml", good_release), ("other.yml", "on: {\n  push: {\n    branches-ignore: [\n      'dev/*'\n    ]\n  }\n}\njobs:\n  rw:\n    permissions: write-all\n    steps:\n      - run: echo ok\n")]),
            ("step_plain_multiline_echo_ro", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  check:\n    steps:\n      - run:\n          echo hello\n")]),
            ("perm_plain_multiline_read_ro", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents:\n    read\njobs:\n  ro:\n    steps:\n      - run: echo ok\n")]),
            ("gh_release_download_with_create_pattern_allowed", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  smoke:\n    steps:\n      - run: gh release download v1 --repo o/r -p '*create*' --pattern '*upload*'\n")]),
            ("gh_release_list_then_echo_create_allowed", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  smoke:\n    steps:\n      - run: gh release list && echo create\n")]),
            ("gh_release_inline_comment_create_allowed", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  smoke:\n    steps:\n      - run: gh release --draft list # create\n")]),
            ("gh_pr_comment_release_create_allowed", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  smoke:\n    steps:\n      - run: gh pr comment 1 -b release --body create\n")]),
            ("echo_literal_gh_release_allowed", [("release.yml", good_release), ("other.yml", 'on: workflow_dispatch\njobs:\n  smoke:\n    steps:\n      - run: echo "gh release create v1"\n')]),
            ("run_comment_with_gh_release", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  check:\n    steps:\n      - run: |\n          # Note: do not run gh release create here\n          echo ok\n")]),
            ("dash_run_with_sibling_if", [("release.yml", good_release), ("other.yml", "on: workflow_dispatch\njobs:\n  check:\n    steps:\n      - run: |\n          echo ok\n        if: always()\n")]),
            ("perm_none_and_read", [("release.yml", good_release), ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents: read\n  issues: none\njobs:\n  ro:\n    steps:\n      - run: echo ok\n")]),
        ]
        for ok_name, ok_set in valid_cases:
            with self.subTest(valid=ok_name):
                validate_workflows(ok_set)

        with self.assertRaises(ValueError, msg="duplicate_perms_overwrite"):
            validate_workflows([
                ("release.yml", good_release),
                ("other.yml", "on:\n  push:\n    tags: ['v*']\npermissions: read-all\npermissions: write-all\njobs:\n  j:\n    steps:\n      - run: echo ok\n"),
            ])

    def test_gh_release_scanner_runs_in_linear_time(self):
        samples = [
            "gh release " + " ".join(f"-x{i}" for i in range(500)) + " list",
            "gh release " + " ".join(f'-R "o/r{i}"' for i in range(500)) + " list",
            "gh release " + '"" -! ' * 300 + "list",
            "gh " + " ".join(f"-a{i}" for i in range(500)) + " release " + " ".join(f"-b{i}" for i in range(500)),
            "gh " * 500 + "release list",
            "gh release list " * 2000,
            "gh release " * 2000,
            'echo "gh release list" ' * 2000,
            "$( " * 1500 + "echo ok" + " )" * 1500,
            'eval "echo ok" ' * 500,
        ]
        t0 = time.perf_counter()
        for sample in samples:
            self.assertFalse(contains_gh_release_mutation(sample))
            self.assertFalse(contains_publish_or_attest(sample))
        self.assertLess(time.perf_counter() - t0, 1.0)

    def test_release_environment_gates_all_workflows(self):
        self.assertTrue(WORKFLOWS, "workflow files not found")
        validate_workflows([(wf.name, wf.read_text(encoding="utf-8")) for wf in WORKFLOWS])


if __name__ == "__main__":
    unittest.main()
