"""供給網の備え（RFC 0010 / #250）の機械的検査。

- 全ワークフローの `uses:` が 40 桁 SHA で固定されていること
- `release.yml` でビルドキャッシュ（setup-go / setup-node）が無効であること
- `scripts/release/build.sh` と `update.sh` の `npm ci` に `--ignore-scripts` が付いていること
- `release.yml` が SBOM（Go / Web）を `SHA256SUMS` に含めて検査し、来歴証明と署名タグ検証を呼ぶこと
- `scripts/release/verify-release-tag.sh` が署名者登録時に未署名タグを拒否すること
- `SECURITY.md` / `docs/project/SECURITY.en.md` / `docs/guides/release.md` の更新方針記述が整合していること
- `go.mod` の `toolchain` と、リポジトリのすべての Dockerfile の Go イメージが、標準ライブラリの
  脆弱性を直した版（`GO_SECURITY_FLOOR`）以上であり、イメージがダイジェストで固定されていること
- `go.mod` の `golang.org/x/net` が、脆弱性を直した版（`GO_MODULE_SECURITY_FLOOR`）以上で、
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


def is_dockerfile(name):
    lowered = name.lower()
    if lowered.endswith(".dockerignore"):
        return False
    return lowered.startswith("dockerfile") or lowered.endswith(".dockerfile")


def repo_dockerfiles():
    """リポジトリが追跡している Dockerfile を返す。git が使えないときは、依存と実行時のフォルダーを除いて探す。"""
    git = shutil.which("git")
    if git:
        listed = subprocess.run([git, "ls-files", "-z"], cwd=ROOT, capture_output=True)
        if listed.returncode == 0:
            paths = (ROOT / p for p in listed.stdout.decode("utf-8").split("\0") if p)
            return sorted(p for p in paths if is_dockerfile(p.name) and p.is_file())
    skipped = {".git", "node_modules", ".local-runtime"}
    return sorted(
        p for p in ROOT.rglob("*") if is_dockerfile(p.name) and p.is_file() and not skipped.intersection(p.parts)
    )


def from_image_refs(text):
    """FROM の行のイメージ参照を返す。行の継続をつなぎ、大文字と小文字、字下げを問わない。"""
    joined = re.sub(r"\\\r?\n", " ", text)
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


def go_mod_directives(text):
    """go.mod の require（モジュール → 版）と、replace されるモジュールを返す。単独の行とブロックの両方を読む。"""
    requires, replaced = {}, set()
    block = None
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if block is not None:
            if line == ")":
                block = None
                continue
            kind, entry = block, line
        else:
            kind, _, entry = line.partition(" ")
            if kind not in ("require", "replace"):
                continue
            entry = entry.strip()
            if entry == "(":
                block = kind
                continue
        fields = entry.split()
        if kind == "require":
            requires[fields[0]] = fields[1]
        else:
            replaced.add(fields[0])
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

    def test_go_toolchain_includes_stdlib_security_fixes(self):
        # CI とリリースの setup-go は go-version-file: go.mod で、この toolchain の行の版を入れる。
        gomod = (ROOT / "go.mod").read_text(encoding="utf-8")
        m = re.search(r"(?m)^toolchain go(\d+\.\d+\.\d+)\s*$", gomod)
        self.assertIsNotNone(m, "go.mod must pin the build toolchain with a `toolchain goX.Y.Z` line")
        self.assertTrue(
            go_version_meets_security_floor(m.group(1)),
            f"go.mod toolchain go{m.group(1)} lacks the Go standard library security fixes (GO_SECURITY_FLOOR)",
        )

    def test_dockerfile_go_images_include_stdlib_security_fixes_and_are_digest_pinned(self):
        dockerfiles = repo_dockerfiles()
        self.assertTrue(dockerfiles, "no Dockerfile found in the repository")
        golang_images = 0
        for dockerfile in dockerfiles:
            where = dockerfile.relative_to(ROOT).as_posix()
            for ref in from_image_refs(dockerfile.read_text(encoding="utf-8")):
                # ビルド引数で差し替えられるイメージは、版とダイジェストを検査できない。
                self.assertNotIn("$", ref, f"{where}: FROM {ref} uses a build argument, so its pin cannot be checked")
                name, tag, digest = split_image_ref(ref)
                if name.lower() != "golang":
                    continue
                golang_images += 1
                version = re.match(r"(\d+\.\d+\.\d+)(?:-|$)", tag)
                self.assertIsNotNone(version, f"{where}: FROM {ref} must name a full X.Y.Z golang version")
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
        self.assertLess(parse_module_version("v0.63.0"), parse_module_version("v0.64.0"))
        self.assertLess(parse_module_version("v0.64.0-rc.1"), parse_module_version("v0.64.0"))
        self.assertLess(parse_module_version("v0.0.0-20260101000000-abcdef123456"), parse_module_version("v0.0.0"))
        self.assertGreater(parse_module_version("v0.65.0"), parse_module_version("v0.64.0"))
        for malformed in ("0.64.0", "v0.64", "latest", ""):
            with self.assertRaises(ValueError, msg=malformed):
                parse_module_version(malformed)

    def test_go_modules_include_security_fixes(self):
        requires, replaced = go_mod_directives((ROOT / "go.mod").read_text(encoding="utf-8"))
        for module, floor in GO_MODULE_SECURITY_FLOOR.items():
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
        tmp = Path(tempfile.mkdtemp(prefix="kurogaki-tag-verify-"))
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

        # Fail closed when KUROGAKI_REQUIRE_SIGNED_TAG=1 and signers file has no entries.
        env_req = dict(**__import__("os").environ, KUROGAKI_REQUIRE_SIGNED_TAG="1")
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
