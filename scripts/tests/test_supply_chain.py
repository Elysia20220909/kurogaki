"""供給網の備え（RFC 0010 / #250）の機械的検査。

- 全ワークフローの `uses:` が 40 桁 SHA で固定されていること
- `release.yml` でビルドキャッシュ（setup-go / setup-node）が無効であること
- `scripts/release/build.sh` と `update.sh` の `npm ci` に `--ignore-scripts` が付いていること
- `release.yml` が SBOM（Go / Web）を `SHA256SUMS` に含めて検査し、来歴証明と署名タグ検証を呼ぶこと
- `scripts/release/verify-release-tag.sh` が署名者登録時に未署名タグを拒否すること
- `SECURITY.md` / `docs/project/SECURITY.en.md` / `docs/guides/release.md` の更新方針記述が整合していること
- `go.mod` から Go がビルドに使う版（`go` 行と `toolchain` 行のうち新しいほう）と、リポジトリの
  すべての Dockerfile の `FROM` の Go イメージが、標準ライブラリの脆弱性を直した版（`GO_SECURITY_FLOOR`）
  以上であり、その Go イメージがダイジェストで固定されていること
- CI とリリースの `actions/setup-go` が `go.mod` から Go の版を読み、ワークフロー・ビルド/CI スクリプト・
  Dockerfile が `GOTOOLCHAIN` や `go.work`（`GOWORK` を含む）で版や依存を差し替えていないこと
- `go.mod` がルートのみに存在し、`golang.org/x/net` が脆弱性を直した版（`GO_MODULE_SECURITY_FLOOR`）以上で、
  `replace` で差し替えられていないこと
"""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def find_sh():
    for cand in (shutil.which("sh"), r"C:\Program Files\Git\bin\sh.exe"):
        if cand and Path(cand).is_file():
            return cand
    return None


def find_gpg():
    for cand in (shutil.which("gpg"), r"C:\Program Files\Git\usr\bin\gpg.exe"):
        if cand and Path(cand).is_file():
            return cand
    return None


# 2026-12-08 公開の標準ライブラリの脆弱性を直した、マイナー系列ごとの最初の版。
# GO-2026-7037 / 7039 / 7049 / 7051 / 7052 は 1.26.12 と 1.27.5 で、1.27 系だけにある GO-2026-7038 は 1.27.5 で直った。
# リリースとコンテナのビルドに、これより古い Go を使わない。
# 1.26 より古い系列は保守が終わっているので受け付けず、1.27 より新しい系列は修正を含むものとして通す。
GO_SECURITY_FLOOR = {(1, 26): 12, (1, 27): 5}


def go_version_meets_security_floor(version):
    """`1.26.12` の形の版が、その系列の修正版以上かどうかを返す。形の違う版は ValueError にする。"""
    major, minor, patch = (int(part) for part in version.split("."))
    if (major, minor) in GO_SECURITY_FLOOR:
        return patch >= GO_SECURITY_FLOOR[(major, minor)]
    return (major, minor) > max(GO_SECURITY_FLOOR)


def go_version_key(version):
    """`1.27`・`1.27rc1`・`1.27.5` の形の Go の版を、Go と同じ順序（1.27 < 1.27beta1 < 1.27rc1 < 1.27.0）で比べられる形にする。"""
    m = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+)|(beta|rc)(\d+))?", version)
    if not m:
        raise ValueError(f"not a Go version: {version!r}")
    major, minor = int(m.group(1)), int(m.group(2))
    if m.group(3) is not None:
        return major, minor, 3, int(m.group(3))
    if m.group(4) is not None:
        return major, minor, 1 if m.group(4) == "beta" else 2, int(m.group(5))
    return major, minor, 0, 0


def go_mod_build_toolchain(text):
    """go.mod から、go コマンドがビルドに使う Go の版の下限を返す。go 行と toolchain 行のうち新しいほう。"""
    go_line = re.search(r"(?m)^[ \t]*go[ \t]+([^\s/]+)[ \t]*(?://[^\n]*)?\r?$", text)
    if go_line is None:
        raise ValueError("go.mod has no go line")
    versions = [go_line.group(1)]
    toolchain = re.search(r"(?m)^[ \t]*toolchain[ \t]+go([^\s/]+)[ \t]*(?://[^\n]*)?\r?$", text)
    if toolchain is not None:
        versions.append(toolchain.group(1))
    return max(versions, key=go_version_key)


def is_dockerfile(name):
    lowered = name.lower()
    if lowered.endswith(".dockerignore"):
        return False
    return lowered.startswith("dockerfile") or lowered.endswith(".dockerfile")


SKIPPED_REPO_PARTS = {".git", "node_modules", ".local-runtime"}


def repo_files(*, include_untracked=False):
    """リポジトリ内の既存ファイル一覧を返す。git が使えないときは不要フォルダーを除いて走査する。"""
    git = shutil.which("git")
    if git:
        cmd = [git, "ls-files", "-z"]
        if include_untracked:
            cmd.extend(["--cached", "--others", "--exclude-standard"])
        listed = subprocess.run(cmd, cwd=ROOT, capture_output=True)
        if listed.returncode == 0:
            paths = (ROOT / p for p in listed.stdout.decode("utf-8").split("\0") if p)
            return sorted(p for p in paths if p.is_file())
    return sorted(
        p for p in ROOT.rglob("*") if p.is_file() and not SKIPPED_REPO_PARTS.intersection(p.parts)
    )


def repo_dockerfiles():
    """リポジトリが追跡している Dockerfile を返す。"""
    return [p for p in repo_files() if is_dockerfile(p.name)]


def strip_hash_comments(text):
    """引用符外の `# ...` 注釈を除いた文字列を返す（YAML・シェル・Dockerfile 向け）。"""
    out_lines = []
    for line in text.splitlines():
        quote = None
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and quote != "'":
                escaped = True
                continue
            if quote is not None:
                if ch == quote:
                    quote = None
                continue
            if ch in ("'", '"'):
                quote = ch
                continue
            if ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                cut = idx
                break
        out_lines.append(line[:cut].rstrip())
    return "\n".join(out_lines)


def check_forbidden_go_env(text, where):
    """注釈行を除いた本文に GOTOOLCHAIN や GOWORK=off 以外の GOWORK 設定が無いことを確かめる。"""
    stripped = strip_hash_comments(text)
    if re.search(r"\bGOTOOLCHAIN\b", stripped):
        raise AssertionError(f"{where}: do not set GOTOOLCHAIN; the Go version must come from go.mod")
    for m in re.finditer(r"""\bGOWORK\b(?:\s*[:=]\s*(['"]?)([^\s'"]*)\1)?""", stripped):
        val = m.group(2)
        if val != "off":
            raise AssertionError(f"{where}: do not override Go modules with GOWORK ({m.group(0)!r}); only GOWORK=off is allowed")


def unquote_yaml_scalar(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] in ("'", '"') and value[-1] == value[0]:
        return value[1:-1]
    return value


def setup_go_steps_in_workflow(text):
    """ワークフロー YAML のステップ単位で `actions/setup-go` の (uses対象, with辞書) を抽出する。

    ブロックスカラー（run: | など）の中身や注釈行は無視し、引用符付きの `uses:` も検出する。
    """
    steps = []
    block_items = []
    cur = None
    scalar_indent = None
    for line in strip_hash_comments(text).splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if scalar_indent is not None:
            if indent > scalar_indent:
                continue
            scalar_indent = None
        if cur is not None and indent <= cur["item_indent"]:
            block_items.append(cur)
            cur = None
        dash_m = re.match(r"^([ ]*-\s+)(.*)$", line)
        if cur is None and dash_m:
            cur = {"item_indent": len(line) - len(line.lstrip(" ")), "key_indent": len(dash_m.group(1)), "lines": [(len(dash_m.group(1)), dash_m.group(2))]}
        elif cur is not None:
            if dash_m and indent == cur["item_indent"]:
                block_items.append(cur)
                cur = {"item_indent": indent, "key_indent": len(dash_m.group(1)), "lines": [(len(dash_m.group(1)), dash_m.group(2))]}
            else:
                cur["lines"].append((indent, line.strip()))
        stripped_end = line.rstrip()
        if re.search(r"(?:^|[:\-])\s+[|>][+-]?\d*$", stripped_end) or stripped_end.endswith((": |", ": >", ": |-", ": >-", ": |+", ": >+")):
            scalar_indent = indent
    if cur is not None:
        block_items.append(cur)

    for item in block_items:
        key_indent = item["key_indent"]
        uses_target = None
        with_dict = {}
        in_with = False
        with_child_indent = None
        for l_indent, content in item["lines"]:
            if l_indent == key_indent:
                in_with = False
                uses_m = re.match(r"^uses:\s*(.+)$", content)
                if uses_m:
                    uses_target = unquote_yaml_scalar(uses_m.group(1))
                elif re.match(r"^with:\s*$", content):
                    in_with = True
                    with_child_indent = None
            elif in_with and l_indent > key_indent:
                if with_child_indent is None:
                    with_child_indent = l_indent
                if l_indent == with_child_indent:
                    kv_m = re.match(r"^([A-Za-z0-9_.\-]+)\s*:\s*(.*)$", content)
                    if kv_m:
                        with_dict[kv_m.group(1)] = unquote_yaml_scalar(kv_m.group(2))
        if uses_target is not None and (uses_target == "actions/setup-go" or uses_target.startswith("actions/setup-go@")):
            steps.append((uses_target, with_dict))
    return steps


def from_image_refs(text):
    """FROM の行のイメージ参照を返す。大文字と小文字、字下げを問わない。

    BuildKit と同じく、行を \\n で分け、注釈の行（# で始まる行）を除いてから行の継続をつなぐ。
    継続の文字を変える escape の指令は読まないので ValueError にする。
    """
    if re.search(r"(?im)^[ \t]*#[ \t]*escape[ \t]*=", text):
        raise ValueError("Dockerfile escape directives are not supported by this check")
    lines = [line for line in text.split("\n") if not line.lstrip().startswith("#")]
    joined = re.sub(r"(?<!\\)\\[ \t]*\r?\n", " ", "\n".join(lines))
    return re.findall(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", joined)


def split_image_ref(ref):
    """`registry/path/name:tag@sha256:…` を（名前の最後の部分, タグ, ダイジェスト）に分ける。"""
    name, _, digest = ref.partition("@")
    tag = ""
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    return name.rsplit("/", 1)[-1], tag, digest


# Go のモジュールの脆弱性を直した最初の版。GO-2026-7051（x/net/idna）と GO-2026-7052（x/net/http2）は、
# 標準ライブラリだけでなく golang.org/x/net の v0.64.0 未満にもある。go.mod でこれより古い版を使わない。
GO_MODULE_SECURITY_FLOOR = {"golang.org/x/net": "v0.64.0"}


def parse_module_version(version):
    """`v0.65.0` の形の版を比べられる形にする。プレリリースと疑似版は、同じ番号の正式版より小さい。"""
    m = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.\-]+)?(\+[0-9A-Za-z.\-]+)?", version)
    if not m:
        raise ValueError(f"not a Go module version: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if m.group(4) else 1


# go.mod の語の区切り。golang.org/x/mod/modfile の字句に合わせ、引用符で囲んだ文字列、行末までの
# コメント、括弧などの記号、それ以外の続き（`=>` も 1 語）に分ける。空白とタブは区切りとして同じに扱う。
GO_MOD_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|//.*|[()\[\]{},]|(?:(?!//)[^\s()\[\]{},"])+')


def go_mod_tokens(line):
    """go.mod の 1 行を語に分け、コメントを除き、引用符を外す。読み切れない行は ValueError にする。"""
    if GO_MOD_TOKEN.sub("", line).strip():
        raise ValueError(f"cannot read go.mod line: {line!r}")
    tokens = []
    for token in GO_MOD_TOKEN.findall(line):
        if token.startswith("//"):
            break
        if token.startswith('"'):
            if "\\" in token:
                raise ValueError(f"escapes in go.mod strings are not supported here: {token}")
            token = token[1:-1]
        tokens.append(token)
    return tokens


def go_mod_directives(text):
    """go.mod の require（モジュール → 版）と、replace されるモジュールを返す。

    単独の行とブロック、`replace(` のように動詞に続く括弧、引用符で囲んだパスと版を、Go と同じように読む。
    行は Go と同じく \\n だけで分ける（コメントの中の改ページなどで、次の行に見せかけられないように）。
    require と replace の項目の形が崩れていたら ValueError にして、検査を素通りさせない。
    """
    requires, replaced = {}, set()
    block = None  # 開いているブロックの動詞。require と replace 以外のブロックも、閉じ括弧まで読み飛ばす。
    for line in text.split("\n"):
        tokens = go_mod_tokens(line)
        if not tokens:
            continue
        if block is None:
            verb, entry = tokens[0], tokens[1:]
            if entry == ["(", ")"]:
                continue  # 空のブロック
            if entry == ["("]:
                block = verb
                continue
        elif tokens == [")"]:
            block = None
            continue
        else:
            verb, entry = block, tokens
        if verb == "require":
            if len(entry) != 2:
                raise ValueError(f"malformed require in go.mod: {line.strip()!r}")
            if entry[0] in requires:
                raise ValueError(f"duplicate require in go.mod: {entry[0]!r}")
            requires[entry[0]] = entry[1]
        elif verb == "replace":
            if "=>" not in entry[1:3]:
                raise ValueError(f"malformed replace in go.mod: {line.strip()!r}")
            replaced.add(entry[0])
    return requires, replaced


class SupplyChainPolicyTests(unittest.TestCase):
    def test_go_security_floor_rejects_versions_without_the_fixes(self):
        for version in ("1.26.11", "1.27.4", "1.25.9", "1.20.0"):
            self.assertFalse(go_version_meets_security_floor(version), version)
        for version in ("1.26.12", "1.26.13", "1.27.5", "1.28.0", "2.0.0"):
            self.assertTrue(go_version_meets_security_floor(version), version)
        for malformed in ("1.27", "1.27rc1", "go1.27.5", ""):
            with self.assertRaises(ValueError, msg=malformed):
                go_version_meets_security_floor(malformed)

    def test_go_mod_build_toolchain_takes_the_newer_of_go_and_toolchain(self):
        # Go の版の順序：言語の版 1.27 < 1.27beta1 < 1.27rc1 < 1.27.0 < 1.27.5。
        ordered = ["1.26.12", "1.27", "1.27beta1", "1.27rc1", "1.27rc2", "1.27.0", "1.27.5", "1.28"]
        self.assertEqual(sorted(reversed(ordered), key=go_version_key), ordered)
        for malformed in ("go1.27.5", "1", "1.27.x", "1.27rc", ""):
            with self.assertRaises(ValueError, msg=malformed):
                go_version_key(malformed)
        # Go がビルドに使うのは、go 行と toolchain 行のうち新しいほう。行末のコメントは読み飛ばす。
        cases = {
            "module m\n\ngo 1.26.10\n\ntoolchain go1.26.12\n": "1.26.12",
            "module m\r\n\r\ngo 1.26.10\r\n\r\ntoolchain go1.26.12 // stdlib fixes\r\n": "1.26.12",
            "module m\n\ngo 1.27.0\n\ntoolchain go1.26.12\n": "1.27.0",
            "module m\n\ngo 1.26.12\n": "1.26.12",
            "module m\n\ngo 1.27\n": "1.27",
            "module m\n\ngo 1.26.10 // x\x0ctoolchain go1.99.0\n": "1.26.10",
        }
        for gomod, want in cases.items():
            self.assertEqual(go_mod_build_toolchain(gomod), want, gomod)
        with self.assertRaises(ValueError):
            go_mod_build_toolchain("module m\n\ntoolchain go1.26.12\n")

    def test_image_ref_helpers_find_golang_in_every_from_form(self):
        dockerfile = (
            "from golang:1.20.0 AS a\n"
            "  FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.27.4-bookworm@sha256:" + "0" * 64 + "\n"
            "FROM \\\n  registry.example:5000/golang:1.26.11\n"
            "FROM go-source AS go-test\n"
        )
        refs = from_image_refs(dockerfile)
        self.assertEqual(len(refs), 4, refs)
        self.assertEqual(split_image_ref(refs[0]), ("golang", "1.20.0", ""))
        self.assertEqual(split_image_ref(refs[1]), ("golang", "1.27.4-bookworm", "sha256:" + "0" * 64))
        self.assertEqual(split_image_ref(refs[2]), ("golang", "1.26.11", ""))
        self.assertEqual(split_image_ref(refs[3]), ("go-source", "", ""))
        # BuildKit と同じく、注釈の行を継続より先に除く。継続の途中の注釈は捨て、注釈の行は継続しない。
        # 継続の文字のあとの空白とタブは許す。継続の文字を変える escape の指令は読まずに ValueError にする。
        refs = from_image_refs(
            "FROM \\\n    # note\n    golang:1.26.11-bookworm AS a\n"
            "# note \\\nFROM golang:1.20.0 AS b\n"
            "FROM \\ \t\r\n  golang:1.25.0 AS c\n"
        )
        self.assertEqual([split_image_ref(ref)[:2] for ref in refs], [("golang", "1.26.11-bookworm"), ("golang", "1.20.0"), ("golang", "1.25.0")])
        with self.assertRaises(ValueError):
            from_image_refs("# escape=`\nFROM golang:1.27.5\n")

    def test_go_toolchain_includes_stdlib_security_fixes(self):
        # CI とリリースの setup-go は go-version-file: go.mod で toolchain 行の版を入れ、GOTOOLCHAIN=local にする。
        # go 行のほうが新しければ go コマンドが止まり、GOTOOLCHAIN が auto の手元では新しいほうへ切り替わる。
        # どちらで決まっても、修正版以上でなければならない。GOTOOLCHAIN=local の手元で go 行と toolchain 行の
        # あいだの Go を使う経路は、この検査では防げない。
        version = go_mod_build_toolchain((ROOT / "go.mod").read_text(encoding="utf-8"))
        self.assertTrue(
            go_version_meets_security_floor(version),
            f"go.mod builds with Go {version} (the newer of its go and toolchain lines), "
            "which lacks the Go standard library security fixes (GO_SECURITY_FLOOR)",
        )

    def test_setup_go_installs_the_go_mod_toolchain(self):
        # 上の toolchain の検査が効くのは、CI とリリースの setup-go が go.mod から版を読み、その版でビルドするときだけ。
        # 版を直接書く go-version: や、go.mod 以外を読む go-version-file: を受け付けない。go コマンドの版や依存を
        # 差し替える GOTOOLCHAIN や GOWORK も、ワークフロー・ビルド/CI スクリプト・Dockerfile では使わせない。
        steps_by_workflow = {}
        for wf in WORKFLOWS:
            text = wf.read_text(encoding="utf-8")
            setup_go_steps = setup_go_steps_in_workflow(text)
            steps_by_workflow[wf.name] = len(setup_go_steps)
            for _, with_cfg in setup_go_steps:
                self.assertNotIn("go-version", with_cfg, f"{wf.name}: setup-go must take the Go version from go.mod, not go-version:")
                self.assertRegex(
                    with_cfg.get("go-version-file", ""),
                    r"^(?:\./)?go\.mod$",
                    f"{wf.name}: every actions/setup-go step must use go-version-file: go.mod (or ./go.mod)",
                )
            check_forbidden_go_env(text, wf.name)
        for script_rel in ("scripts/release/build.sh", "scripts/ci/ci-go-test-packages.sh"):
            script_text = (ROOT / script_rel).read_text(encoding="utf-8")
            check_forbidden_go_env(script_text, script_rel)
        for required_wf in ("ci-go.yml", "release.yml"):
            self.assertGreater(steps_by_workflow.get(required_wf, 0), 0, f"{required_wf} no longer sets up Go with actions/setup-go; update this check")

    def test_dockerfile_go_images_include_stdlib_security_fixes_and_are_digest_pinned(self):
        dockerfiles = repo_dockerfiles()
        self.assertTrue(dockerfiles, "no Dockerfile found in the repository")
        golang_images = 0
        for dockerfile in dockerfiles:
            where = dockerfile.relative_to(ROOT).as_posix()
            text = dockerfile.read_text(encoding="utf-8")
            check_forbidden_go_env(text, where)
            for ref in from_image_refs(text):
                # ビルド引数で差し替えられるイメージは、版とダイジェストを検査できない。
                self.assertNotIn("$", ref, f"{where}: FROM {ref} uses a build argument, so its pin cannot be checked")
                name, tag, digest = split_image_ref(ref)
                if name.lower() != "golang":
                    continue
                golang_images += 1
                version = re.match(r"(\d+\.\d+\.\d+)(?:-(?!(?:alpha|beta|rc)\b)[0-9A-Za-z.\-]+)?$", tag, re.IGNORECASE)
                self.assertIsNotNone(version, f"{where}: FROM {ref} must name a non-prerelease X.Y.Z golang version")
                self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$", f"{where}: FROM {ref} must be pinned by digest")
                self.assertTrue(
                    go_version_meets_security_floor(version.group(1)),
                    f"{where}: FROM {ref} lacks the Go standard library security fixes (GO_SECURITY_FLOOR)",
                )
        self.assertGreater(golang_images, 0, "no golang base image found; update this check if the Go build moved to another image")

    def test_go_mod_helpers_read_require_and_replace_in_every_form(self):
        requires, replaced = go_mod_directives(
            "module example.com/m\n\ngo 1.26.10\n\n"
            "require golang.org/x/text v0.45.0\n"
            "require (\n\tgolang.org/x/net v0.63.0 // indirect\n\tgithub.com/a/b v1.2.3\n)\n"
            "replace (\n\tgolang.org/x/net => golang.org/x/net v0.10.0\n)\n"
            "replace github.com/c/d v1.0.0 => ../d\n"
        )
        self.assertEqual(requires, {"golang.org/x/text": "v0.45.0", "golang.org/x/net": "v0.63.0", "github.com/a/b": "v1.2.3"})
        self.assertEqual(replaced, {"golang.org/x/net", "github.com/c/d"})
        # Go が受け付ける別の書き方。タブ区切り、括弧が続く `replace(`、引用符で囲んだパスと版、
        # 読み飛ばすほかの動詞のブロックと範囲。期待値は `go mod edit -json` の読み方に合わせてある。
        requires, replaced = go_mod_directives(
            "require\tgolang.org/x/net v0.63.0\n"
            'require "github.com/e/f" "v1.0.0"\n'
            "replace\tgolang.org/x/net => golang.org/x/net v0.10.0\n"
            'replace(\n\t"github.com/e/f" v1.0.0 => ../f // local\n)\n'
            "require(\n\tgithub.com/g/h v0.1.0\n)\n"
            "retract [v1.0.0, v1.0.5] // reason\n"
            "exclude (\n\tgolang.org/x/net v0.62.0\n)\n"
        )
        self.assertEqual(requires, {"golang.org/x/net": "v0.63.0", "github.com/e/f": "v1.0.0", "github.com/g/h": "v0.1.0"})
        self.assertEqual(replaced, {"golang.org/x/net", "github.com/e/f"})
        # go.mod の行の区切りは \n だけ。コメントの中の改ページなどの後ろは、続きのコメントとして読む。
        # 空のブロックは読み飛ばす。
        requires, replaced = go_mod_directives(
            "require (\n\tgolang.org/x/net v0.63.0\n) // direct\x0crequire golang.org/x/net v0.65.0\n"
            "replace (\n\t// x\x0c)\n\tgolang.org/x/net => ../net\n)\n"
            "require golang.org/x/text v0.45.0 // y require golang.org/x/text v9.0.0\n"
            "require ()\n"
        )
        self.assertEqual(requires, {"golang.org/x/net": "v0.63.0", "golang.org/x/text": "v0.45.0"})
        self.assertEqual(replaced, {"golang.org/x/net"})
        # 読めない require と replace は、検査を素通りさせずに ValueError にする。
        for malformed in (
            "require golang.org/x/net\n",
            "replace golang.org/x/net v0.63.0\n",
            'require "golang.org/x/net v0.65.0\n',
            'require "golang.org/x/n\\u0065t" v0.65.0\n',
            "require (\n\tgolang.org/x/net\n)\n",
        ):
            with self.assertRaises(ValueError, msg=malformed):
                go_mod_directives(malformed)
        self.assertLess(parse_module_version("v0.63.0"), parse_module_version("v0.64.0"))
        self.assertLess(parse_module_version("v0.64.0-rc.1"), parse_module_version("v0.64.0"))
        self.assertLess(parse_module_version("v0.0.0-20260101000000-abcdef123456"), parse_module_version("v0.0.0"))
        self.assertGreater(parse_module_version("v0.65.0"), parse_module_version("v0.64.0"))
        for malformed in ("0.64.0", "v0.64", "latest", ""):
            with self.assertRaises(ValueError, msg=malformed):
                parse_module_version(malformed)

    def test_setup_go_and_env_guard_helpers_catch_quoted_and_hidden_overrides(self):
        quoted_missing = 'jobs:\n  build:\n    steps:\n      - uses: "actions/setup-go@d8cbb8"\n        with:\n          go-version: 1.26.11\n'
        self.assertEqual(setup_go_steps_in_workflow(quoted_missing), [("actions/setup-go@d8cbb8", {"go-version": "1.26.11"})])
        with_dot_slash = "jobs:\n  build:\n    steps:\n      - name: Go\n        uses: 'actions/setup-go@d8cbb8' # pinned\n        with:\n          go-version-file: './go.mod'\n"
        self.assertEqual(setup_go_steps_in_workflow(with_dot_slash), [("actions/setup-go@d8cbb8", {"go-version-file": "./go.mod"})])
        with_run_heredoc = "jobs:\n  test:\n    steps:\n      - name: Script\n        run: |\n          - uses: actions/setup-go@fake\n"
        self.assertEqual(setup_go_steps_in_workflow(with_run_heredoc), [])
        # コメントの言及や GOWORK=off は許可し、設定値としての GOTOOLCHAIN や別ワークスペースの GOWORK は拒む。
        check_forbidden_go_env("# GOTOOLCHAIN や GOWORK の説明コメント\nGOWORK=off go test ./...\n", "ok.sh")
        for bad in ("GOTOOLCHAIN=local\n", "ENV GOTOOLCHAIN=go1.26.11\n", "GOWORK=/tmp/override.work\n", 'GOWORK=""\n', "export GOWORK\n"):
            with self.assertRaises(AssertionError, msg=bad):
                check_forbidden_go_env(bad, "bad")
        self.assertEqual(go_mod_build_toolchain("module m\n\ngo 1.26.12//nospace\n"), "1.26.12")
        with self.assertRaises(ValueError):
            go_mod_directives("require golang.org/x/net v0.65.0\nrequire golang.org/x/net v0.63.0\n")

    def test_go_modules_include_security_fixes(self):
        # ルート以外の go.mod やリポジトリ内の go.work があると、ルート go.mod の検査を素通りする。
        tracked_and_unignored = repo_files(include_untracked=True)
        go_works = {p for p in tracked_and_unignored if p.name == "go.work"}
        go_works.update(p for p in ROOT.rglob("go.work") if not SKIPPED_REPO_PARTS.intersection(p.parts))
        self.assertEqual(go_works, set(), f"go.work overrides go.mod, including replace: {sorted(p.relative_to(ROOT).as_posix() for p in go_works)}")
        extra_go_mods = [p for p in tracked_and_unignored if p.name == "go.mod" and p != ROOT / "go.mod"]
        self.assertEqual(extra_go_mods, [], f"unexpected nested go.mod files found: {sorted(p.relative_to(ROOT).as_posix() for p in extra_go_mods)}")
        requires, replaced = go_mod_directives((ROOT / "go.mod").read_text(encoding="utf-8"))
        for module, floor in GO_MODULE_SECURITY_FLOOR.items():
            # parse_module_version は、同じ番号のプレリリースどうしを比べられない。下限は正式版にする。
            self.assertEqual(parse_module_version(floor)[3], 1, f"GO_MODULE_SECURITY_FLOOR for {module} must be a release version")
            self.assertIn(module, requires, f"go.mod no longer requires {module}; drop it from GO_MODULE_SECURITY_FLOOR if the dependency is gone")
            self.assertNotIn(module, replaced, f"go.mod replaces {module}, so the required version is not the one that is built")
            self.assertGreaterEqual(
                parse_module_version(requires[module]),
                parse_module_version(floor),
                f"go.mod requires {module} {requires[module]}, below the fixed version {floor} (GO_MODULE_SECURITY_FLOOR)",
            )

    def test_all_workflow_actions_are_sha_pinned(self):
        self.assertTrue(WORKFLOWS, "workflow files not found")
        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
        pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
        for wf in WORKFLOWS:
            for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                m = uses_re.match(line)
                if not m:
                    continue
                target = m.group(1).strip("'\"")
                if target.startswith("./"):
                    continue
                self.assertRegex(
                    target,
                    pin_re,
                    f"{wf.name}:{lineno} uses unpinned action: {target}",
                )

    def test_release_workflow_disables_caches_and_includes_sbom_provenance_and_tag_check(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        # No cache: npm in contents: write release workflow; setup-go explicitly disables cache.
        self.assertNotRegex(text, r"(?m)^\s*cache:\s*npm\b")
        self.assertRegex(text, r"(?m)^\s*cache:\s*false\b")
        # SBOM generation + verification + provenance attestation + signed tag script.
        self.assertIn("npm sbom --sbom-format=cyclonedx --omit=dev", text)
        self.assertIn("sbom-go.json", text)
        self.assertIn("sbom-web.cdx.json", text)
        self.assertIn("actions/attest-build-provenance@", text)
        self.assertIn("id-token: write", text)
        self.assertIn("attestations: write", text)
        self.assertIn("./scripts/release/verify-release-tag.sh", text)
        self.assertIn("SHA256SUMS.mldsa87.sig", text)
        self.assertNotIn("SHA256SUMS.pq.sig", text)

    def test_npm_ci_uses_ignore_scripts_in_build_and_update_scripts(self):
        for name in ("scripts/release/build.sh", "update.sh"):
            text = (ROOT / name).read_text(encoding="utf-8")
            ci_lines = [ln for ln in text.splitlines() if "npm ci" in ln and not ln.lstrip().startswith("#")]
            self.assertTrue(ci_lines, f"no npm ci line in {name}")
            for ln in ci_lines:
                self.assertIn("--ignore-scripts", ln, f"{name} runs npm ci without --ignore-scripts: {ln}")

    def test_verify_release_tag_script_rejects_unsigned_tag_when_signers_registered(self):
        sh = find_sh()
        if not sh or not shutil.which("git"):
            self.skipTest("sh or git unavailable")
        tmp = Path(tempfile.mkdtemp(prefix="liminwall-tag-verify-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp, check=True)
        (tmp / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=tmp, check=True)
        subprocess.run(["git", "-c", "commit.gpgSign=false", "commit", "-q", "--no-gpg-sign", "-m", "init"], cwd=tmp, check=True)
        subprocess.run(["git", "-c", "tag.gpgSign=false", "-c", "tag.forceSignAnnotated=false", "tag", "v0.0.1"], cwd=tmp, check=True)

        script = ROOT / "scripts" / "release" / "verify-release-tag.sh"
        empty_signers = tmp / "empty-signers"
        empty_signers.write_text("# comment only\n", encoding="utf-8")
        res_empty = subprocess.run([sh, str(script), "v0.0.1", str(empty_signers)], cwd=tmp, capture_output=True, text=True)
        self.assertEqual(res_empty.returncode, 0, res_empty.stderr)

        # Fail closed when LIMINWALL_REQUIRE_SIGNED_TAG=1 and signers file has no entries.
        env_req = dict(**__import__("os").environ, LIMINWALL_REQUIRE_SIGNED_TAG="1")
        res_req = subprocess.run([sh, str(script), "v0.0.1", str(empty_signers)], cwd=tmp, env=env_req, capture_output=True, text=True)
        self.assertNotEqual(res_req.returncode, 0)

        # Register a dummy Ed25519 allowed_signers entry -> unsigned tag MUST fail!
        signers = tmp / "release-signers"
        signers.write_text(
            'release@example.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n',
            encoding="utf-8",
        )
        res_unsigned = subprocess.run([sh, str(script), "v0.0.1", str(signers)], cwd=tmp, capture_output=True, text=True)
        self.assertNotEqual(res_unsigned.returncode, 0, "unsigned tag must be rejected when signers are configured")

        # OpenPGP .asc signers: unsigned tag MUST also be rejected fail-closed!
        asc_src = ROOT / ".github" / "release-signers.asc"
        self.assertTrue(asc_src.is_file(), ".github/release-signers.asc must exist")
        asc_text = asc_src.read_text(encoding="utf-8")
        self.assertIn("-----BEGIN PGP PUBLIC KEY BLOCK-----", asc_text)
        self.assertNotIn("PRIVATE KEY", asc_text)

        res_pgp_unsigned = subprocess.run(
            [sh, str(script), "v0.0.1", str(empty_signers), str(asc_src)],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res_pgp_unsigned.returncode, 0, "unsigned tag must be rejected when OpenPGP .asc signers are configured")

        # Refuse any .asc file accidentally containing a PRIVATE KEY header.
        bad_asc = tmp / "bad-signers.asc"
        bad_asc.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n", encoding="utf-8")
        res_bad_asc = subprocess.run(
            [sh, str(script), "v0.0.1", str(empty_signers), str(bad_asc)],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res_bad_asc.returncode, 0, "private key material in signers.asc must be refused")

    def test_security_and_release_docs_state_manual_update_policy(self):
        sec_ja = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        sec_en = (ROOT / "docs" / "project" / "SECURITY.en.md").read_text(encoding="utf-8")
        self.assertIn("自動インストールは行いません", sec_ja)
        self.assertIn("/api/update/check", sec_ja)
        self.assertIn("does not automatically install", sec_en)
        self.assertIn("/api/update/check", sec_en)
        rel_doc = (ROOT / "docs" / "guides" / "release.md").read_text(encoding="utf-8")
        self.assertNotIn("自動更新", rel_doc, "docs/release.md must describe manual one-click update, not auto-update")

    def test_release_signers_asc_keys_are_valid_and_not_expiring_soon(self):
        gpg = find_gpg()
        if not gpg:
            self.skipTest("gpg unavailable")
        asc = ROOT / ".github" / "release-signers.asc"
        self.assertTrue(asc.is_file(), ".github/release-signers.asc must exist")
        raw = asc.read_text(encoding="utf-8")
        self.assertIn("-----BEGIN PGP PUBLIC KEY BLOCK-----", raw)
        self.assertNotIn("PRIVATE KEY", raw)

        res = subprocess.run(
            [gpg, "--batch", "--with-colons", "--show-keys", str(asc)],
            capture_output=True,
            text=True,
            check=True,
        )
        now = int(time.time())
        min_remaining_sec = 90 * 24 * 3600
        signing_keys = 0
        for line in res.stdout.splitlines():
            cols = line.split(":")
            if len(cols) < 12 or cols[0] not in ("pub", "sub"):
                continue
            validity = cols[1]
            self.assertNotIn(validity, ("e", "r", "d"), f"release signer key is expired/revoked/disabled: {line}")
            caps = cols[11]
            if "s" in caps.lower():
                signing_keys += 1
            if cols[6].isdigit():
                exp = int(cols[6])
                self.assertGreater(
                    exp - now,
                    min_remaining_sec,
                    f"release signer key expires within 90 days (exp={exp}, now={now}); rotate/extend .github/release-signers.asc",
                )
        self.assertGreaterEqual(signing_keys, 1, "at least one active OpenPGP signing key must be present")


if __name__ == "__main__":
    unittest.main()
