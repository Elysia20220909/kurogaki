"""Property-based tests for late-period shell fixes:
- #163: install_step across detections/tests/** scripts and suricata/run.sh pip failure output
- #209: update.sh JWT_KEY_PUT and carry_jwt_key byte-exact preservation
"""
import importlib.util
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
UPDATE_SH = ROOT / "update.sh"

INSTALL_STEP_SCRIPTS = [
    ROOT / "detections/tests/sigma/check.sh",
    ROOT / "detections/tests/sigma_backends/check.sh",
    ROOT / "detections/tests/sigma_lint/check.sh",
    ROOT / "detections/tests/sigma_match/check.sh",
    ROOT / "detections/tests/check-defense-template.sh",
]
SURICATA_RUN_SH = ROOT / "detections/tests/suricata/run.sh"


def find_bash() -> str:
    bash = shutil.which("bash")
    if bash is None:
        raise RuntimeError("bash not found")
    if os.name == "nt" and "system32" in bash.lower():
        raise RuntimeError(f"refusing WSL bash: {bash}")
    return bash


def extract_install_step(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"(^[ \t]*install_step\(\)\s*\{.*?^[ \t]*\})", text, flags=re.M | re.S)
    if not m:
        raise AssertionError(f"install_step() not found in {path}")
    return "\n".join(line.lstrip() for line in m.group(1).splitlines()) + "\n"


def extract_suricata_pip_snippet(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"pip install[^\n]+scapy[^\n]*\|\|\s*\{.*?\}", text, flags=re.S)
    if not m:
        raise AssertionError(f"pip install error handler not found in {path}")
    return m.group(0)


class PBT163InstallStepTests(unittest.TestCase):
    """#163 property: for any exit code s in 1..255 and any output o (including blank lines,
    consecutive newlines, and special characters), install_step exits with s and writes
    'exit s', the full command, and every line of o prefixed with '    | ' to stderr.
    For s=0 it writes nothing and continues. All 5 install_step definitions behave identically,
    and suricata/run.sh preserves failing pip output with '    | ' prefix."""

    def test_install_step_properties_and_equivalence(self):
        bash = find_bash()
        defs = {p.relative_to(ROOT).as_posix(): extract_install_step(p) for p in INSTALL_STEP_SCRIPTS}
        rng = random.Random(16301)

        with tempfile.TemporaryDirectory(prefix="liminwall-pbt163-") as td:
            td_path = Path(td)
            stub = td_path / "stub_cmd.sh"
            stub.write_text(
                "#!/bin/sh\n"
                'cat "$STUB_OUT_FILE"\n'
                'exit "$STUB_RC"\n',
                encoding="utf-8",
            )
            stub.chmod(0o755)
            out_file = td_path / "out.txt"

            # Verify s=0 stays completely silent and returns 0 across all 5 copies.
            out_file.write_text("noisy stdout\nline 2\n", encoding="utf-8")
            for name, fn_def in defs.items():
                env = dict(os.environ, STUB_OUT_FILE=out_file.as_posix(), STUB_RC="0")
                res = subprocess.run(
                    [bash, "-c", fn_def + 'install_step "$1" arg1 --flag\nprintf OK', "bash", stub.as_posix()],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr}")
                self.assertEqual(res.stdout, "OK", f"{name}: unexpected stdout {res.stdout!r}")
                self.assertEqual(res.stderr, "", f"{name}: expected silent stderr on s=0, got {res.stderr!r}")

            # Randomized non-zero exit codes (1..255) and tricky multiline outputs across all 5 copies.
            alphabet = "abcXYZ0123 !@#$%^&*()-_=+[]{}|;:',.<>?/~`"
            for trial in range(15):
                rc = rng.randint(1, 255)
                lines = []
                n_lines = rng.randint(1, 6)
                for j in range(n_lines):
                    if j == 1 or rng.random() < 0.3:
                        lines.append("")  # blank / consecutive newlines
                    else:
                        lines.append("".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24))))
                # Command substitution trims trailing newlines, so ensure non-empty final line on half
                # and verify the exact $(...) semantics on all cases.
                if trial % 2 == 0:
                    lines.append(f"end-marker-{trial}")
                payload = "\n".join(lines) + "\n"
                out_file.write_text(payload, encoding="utf-8")
                arg_str = f"pkg==1.{trial}.0"
                cmd_args = [stub.as_posix(), "install", "--quiet", arg_str]

                outputs = []
                for name, fn_def in defs.items():
                    env = dict(os.environ, STUB_OUT_FILE=out_file.as_posix(), STUB_RC=str(rc))
                    res = subprocess.run(
                        [bash, "-c", fn_def + 'install_step "$@"\necho SHOULD_NOT_RUN', "bash", *cmd_args],
                        env=env, capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(res.returncode, rc, f"{name} trial={trial}: rc={res.returncode} want {rc}")
                    self.assertEqual(res.stdout, "", f"{name} trial={trial}: stdout must be empty on failure")
                    stderr_lines = res.stderr.splitlines()
                    self.assertGreaterEqual(len(stderr_lines), 2, f"{name}: stderr too short: {res.stderr!r}")
                    self.assertIn(f"(exit {rc})", stderr_lines[0], f"{name}: missing exit code in {stderr_lines[0]!r}")
                    full_cmd = " ".join(cmd_args)
                    self.assertIn(full_cmd, stderr_lines[0], f"{name}: missing command in {stderr_lines[0]!r}")

                    # POSIX command substitution strips trailing newlines; every surviving line must be prefixed.
                    expected_trimmed = payload.rstrip("\n")
                    expected_body_lines = expected_trimmed.split("\n") if expected_trimmed != "" else [""]
                    got_body_lines = stderr_lines[1:]
                    self.assertEqual(
                        got_body_lines,
                        ["    | " + ln for ln in expected_body_lines],
                        f"{name} trial={trial}: body mismatch",
                    )
                    outputs.append((res.returncode, res.stdout, res.stderr))

                # All 5 copies must behave identically.
                for idx in range(1, len(outputs)):
                    self.assertEqual(outputs[idx], outputs[0], f"trial={trial}: script copy {idx} diverged")

    def test_suricata_run_sh_logs_pip_failure_output(self):
        bash = find_bash()
        snippet = extract_suricata_pip_snippet(SURICATA_RUN_SH)
        rng = random.Random(16302)

        with tempfile.TemporaryDirectory(prefix="liminwall-pbt163-suri-") as td:
            td_path = Path(td)
            bindir = td_path / "bin"
            bindir.mkdir()
            log_path = td_path / "pip-install.log"
            snippet_local = snippet.replace("/tmp/pip-install.log", log_path.as_posix())
            out_file = td_path / "pip_out.txt"
            fake_pip = bindir / "pip"
            fake_pip.write_text(
                "#!/bin/sh\n"
                'cat "$PIP_OUT_FILE" >&2\n'
                'exit "$PIP_RC"\n',
                encoding="utf-8",
            )
            fake_pip.chmod(0o755)

            for trial in range(6):
                rc = rng.randint(1, 255)
                lines = [f"err line {trial}", "", f"resolver detail #{rng.randint(100, 999)}"]
                out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
                env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""),
                           PIP_OUT_FILE=out_file.as_posix(), PIP_RC=str(rc))
                res = subprocess.run([bash, "-c", snippet_local], env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(res.returncode, 0, f"trial={trial}: expected failure")
                stderr_lines = res.stderr.splitlines()
                self.assertIn("ERROR: install step failed", stderr_lines[0])
                self.assertEqual(stderr_lines[1:], ["    | " + ln for ln in lines])


class PBT209UpdateShTests(unittest.TestCase):
    """#209 properties (2) & (3):
    - JWT_KEY_PUT: for random key bytes K (no NUL, optional trailing newlines), length arg L,
      and existing key state: if existing key exists, never overwrite and exit 0 iff equal;
      if absent, write K iff L == len(K) > 0, else leave neither jwt.key nor jwt.key.tmp and exit 1.
    - carry_jwt_key preserves exact bytes including trailing newlines."""

    def _get_jwt_key_put(self) -> str:
        res = subprocess.run(
            [find_bash(), "-c", 'source "$1"; printf %s "${JWT_KEY_PUT:-}"', "bash", UPDATE_SH.as_posix()],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("/app/keys/jwt.key", res.stdout)
        return res.stdout

    def test_jwt_key_put_properties(self):
        bash = find_bash()
        raw_script = self._get_jwt_key_put()
        rng = random.Random(20901)
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_+/="

        for trial in range(25):
            with tempfile.TemporaryDirectory(prefix="liminwall-pbt209-put-") as td:
                vol = Path(td) / "vol"
                vol.mkdir()
                script = raw_script.replace("/app/keys", vol.as_posix())

                # Generate K (possibly empty on trial 0, otherwise 1..64 bytes + 0..3 trailing newlines).
                if trial == 0:
                    k_bytes = b""
                else:
                    body = "".join(rng.choice(chars) for _ in range(rng.randint(1, 64)))
                    trail = "\n" * rng.randint(0, 3)
                    k_bytes = (body + trail).encode("ascii")

                existing_mode = trial % 3  # 0: absent, 1: same existing, 2: different existing
                if existing_mode == 1:
                    existing = k_bytes
                    (vol / "jwt.key").write_bytes(existing)
                elif existing_mode == 2:
                    existing = b"existing-different-key\n"
                    if existing == k_bytes:
                        existing = b"another-existing-key"
                    (vol / "jwt.key").write_bytes(existing)
                else:
                    existing = None

                # Pick length arg L: exact, short, long, or 0.
                mode_l = (trial // 3) % 4
                if mode_l == 0:
                    length_arg = len(k_bytes)
                elif mode_l == 1:
                    length_arg = max(0, len(k_bytes) - rng.randint(1, max(1, len(k_bytes))))
                elif mode_l == 2:
                    length_arg = len(k_bytes) + rng.randint(1, 10)
                else:
                    length_arg = 0

                res = subprocess.run(
                    [bash, "-c", 'exec sh -c "$1" sh "$2"', "bash", script, str(length_arg)],
                    input=k_bytes, capture_output=True, timeout=30,
                )

                if existing is not None:
                    # Must never overwrite existing key; rc == 0 iff existing == k_bytes.
                    self.assertEqual((vol / "jwt.key").read_bytes(), existing, f"trial={trial}: existing key overwritten")
                    if existing == k_bytes:
                        self.assertEqual(res.returncode, 0, f"trial={trial}: matching existing key should exit 0")
                    else:
                        self.assertNotEqual(res.returncode, 0, f"trial={trial}: differing existing key should exit non-zero")
                else:
                    if length_arg == len(k_bytes) and length_arg > 0:
                        self.assertEqual(res.returncode, 0, f"trial={trial}: exact L={length_arg} failed: {res.stderr}")
                        self.assertEqual((vol / "jwt.key").read_bytes(), k_bytes, f"trial={trial}: bytes mismatch")
                    else:
                        self.assertNotEqual(res.returncode, 0, f"trial={trial}: bad L={length_arg} len={len(k_bytes)} succeeded")
                        self.assertFalse((vol / "jwt.key").exists(), f"trial={trial}: jwt.key must not be created")
                    self.assertFalse((vol / "jwt.key.tmp").exists(), f"trial={trial}: jwt.key.tmp leaked")

    def test_carry_jwt_key_preserves_exact_bytes_with_trailing_newlines(self):
        # Reuse the fake docker of test_update_sh.py, loaded by path so any runner layout works.
        spec = importlib.util.spec_from_file_location("_pbt_update_sh", ROOT / "scripts/tests/test_update_sh.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        FAKE_DOCKER = mod.FAKE_DOCKER

        bash = find_bash()
        rng = random.Random(20902)
        chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

        for trailing in (0, 1, 2, 3):
            with tempfile.TemporaryDirectory(prefix="liminwall-pbt209-carry-") as td:
                root = Path(td)
                state = root / "state"
                container = state / "container"
                volume = state / "volume"
                flags = state / "flags"
                for d in (container, volume, flags):
                    d.mkdir(parents=True)
                bindir = root / "bin"
                bindir.mkdir()
                fake = bindir / "docker"
                fake.write_bytes(FAKE_DOCKER.encode("utf-8"))
                fake.chmod(0o755)
                (flags / "exists").write_text("", encoding="utf-8")
                if trailing % 2 == 0:
                    (flags / "running").write_text("", encoding="utf-8")

                key_bytes = ("".join(rng.choice(chars) for _ in range(32)) + ("\n" * trailing)).encode("ascii")
                (container / "jwt.key").write_bytes(key_bytes)

                env = dict(os.environ)
                env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
                env["FAKE_DOCKER_STATE"] = state.as_posix()
                res = subprocess.run(
                    [bash, "-c", 'source "$1"; carry_jwt_key', "bash", UPDATE_SH.as_posix()],
                    cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                )
                self.assertEqual(res.returncode, 0, f"trailing={trailing}: {res.stderr.decode(errors='replace')}")
                self.assertEqual((volume / "jwt.key").read_bytes(), key_bytes, f"trailing={trailing}: bytes differed")
                self.assertFalse((volume / "jwt.key.tmp").exists())


if __name__ == "__main__":
    unittest.main()
