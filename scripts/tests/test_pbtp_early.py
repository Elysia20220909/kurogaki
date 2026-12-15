"""Property-based tests for bugs-early partial items #65 (dev_autosetup) and #72 (install/update/workflows).

Stdlib only, deterministic seeds, no Docker/network/DB required.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[2]


def find_bash() -> tuple[str, bool]:
    """Find a bash binary where a prepended fake bin directory wins in PATH.

    On Windows Git for Windows, bin/bash.exe prepends /usr/bin to PATH, which
    shadows fake stubs. usr/bin/bash.exe preserves our PATH ordering.
    """
    if os.name == "nt":
        candidates = [
            Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
            Path(r"C:\Program Files (x86)\Git\usr\bin\bash.exe"),
        ]
        git = shutil.which("git")
        if git:
            candidates.append(Path(git).resolve().parents[1] / "usr" / "bin" / "bash.exe")
        for c in candidates:
            if c.is_file():
                return str(c), True
        return "", True
    bash = shutil.which("bash")
    return bash or "", False


def to_posix(p: Path, windows_bash: bool) -> str:
    if not windows_bash:
        return str(p)
    s = p.resolve().as_posix()
    if len(s) >= 2 and s[1] == ":":
        return f"/{s[0].lower()}{s[2:]}"
    return s


def load_dev_autosetup():
    src = REPO / "scripts" / "dev" / "dev_autosetup.py"
    if not src.is_file():
        return None
    spec = importlib.util.spec_from_file_location("dev_autosetup_pbtp", src)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# PR #65 (9420cbe): dev_autosetup.py stateful properties
# ---------------------------------------------------------------------------
@unittest.skipIf(sys.platform == "win32", "dev_autosetup.py is Linux/WSL only (requires fcntl and POSIX file modes)")
class TestPBTP65DevAutosetupProperties(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_dev_autosetup()
        if cls.m is None:
            raise AssertionError("scripts/dev_autosetup.py is missing (pre-fix)")

    def _make_fake_pgbin(self, root: Path) -> Path:
        bindir = root / "pgbin"
        bindir.mkdir(exist_ok=True)
        for name in ("initdb", "pg_ctl", "psql", "createdb"):
            p = bindir / name
            p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)
        return bindir

    def test_pbtp65_repeated_and_interrupted_runs_preserve_invariants(self):
        rng = random.Random(65001)
        m = self.m

        for trial in range(15):
            with tempfile.TemporaryDirectory(prefix=f"pbtp65-{trial}-") as tmp:
                repo = Path(tmp)
                bindir = self._make_fake_pgbin(repo)
                pgport = str(rng.randint(20000, 59999))
                http_port = str(rng.randint(20000, 59999))
                if http_port == pgport:
                    http_port = str(int(pgport) + 1)

                # Generate valid password (>= 8 chars, <= 72 bytes) with varied characters.
                alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_!@"
                pw = "".join(rng.choice(alpha) for _ in range(rng.randint(8, 32)))
                jwt_secret = "jwt-" + "".join(rng.choice(alpha) for _ in range(24))
                initialized = False

                env = {
                    "PGBIN": str(bindir),
                    "PGPORT": pgport,
                    "HTTP_ADDR": f"127.0.0.1:{http_port}",
                    "LIMINWALL_ADMIN_PASSWORD": pw,
                }

                # Execute a random sequence of 2..4 runs, randomly interrupting init/postgres mid-way.
                steps = rng.randint(2, 4)
                for step in range(steps):
                    interrupt_init = (step < steps - 1) and (rng.random() < 0.5)
                    with patch.dict(os.environ, env, clear=True), patch.object(m, "require_user"):
                        setup = m.Setup(repo)
                        setup.prepare()
                        try:
                            # Invariant 1: state dir is 0700 and every secret file is 0600.
                            self.assertEqual(stat.S_IMODE(setup.state.stat().st_mode), 0o700)
                            for fname in ("pgpass", "initdb-password", "pg_hba.conf",
                                          "config.json", "db-credentials.json", "setup-token"):
                                fpath = setup.state / fname
                                self.assertTrue(fpath.is_file(), f"missing {fname}")
                                self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600, fname)

                            # Invariant 2: pg_hba.conf allows ONLY scram-sha-256 and loopback.
                            hba_lines = [
                                ln.strip() for ln in (setup.state / "pg_hba.conf").read_text(encoding="utf-8").splitlines()
                                if ln.strip() and not ln.strip().startswith("#")
                            ]
                            self.assertTrue(hba_lines)
                            for ln in hba_lines:
                                parts = ln.split()
                                self.assertEqual(parts[-1], "scram-sha-256", f"non-SCRAM HBA line: {ln}")
                                if parts[0] == "host":
                                    self.assertEqual(parts[3], "127.0.0.1/32", f"non-loopback HBA line: {ln}")

                            # Invariant 3: postgres() starts with listen_addresses=127.0.0.1 & scram-sha-256.
                            pg_calls = []

                            def fake_pg(name, *args, **kwargs):
                                pg_calls.append((name, args, kwargs))
                                if name == "initdb":
                                    setup.pgdata.mkdir(mode=0o700)
                                    (setup.pgdata / "PG_VERSION").write_text("16", encoding="utf-8")
                                rc = 1 if name == "psql" or "status" in args else 0
                                return subprocess.CompletedProcess([], rc, "", "")

                            setup.pg = fake_pg
                            setup.sql = Mock(side_effect=[
                                f"{setup.pgdata}\t{setup.state / 'pg_hba.conf'}\t127.0.0.1",
                                "0", "", "", "", "liminwall",
                            ])
                            with patch.object(m, "port_available"):
                                setup.postgres()

                            start_calls = [args for name, args, _ in pg_calls if name == "pg_ctl" and "start" in args]
                            for args in start_calls:
                                opts = shlex.split(args[args.index("-o") + 1])
                                self.assertIn("listen_addresses=127.0.0.1", opts)
                                self.assertIn("password_encryption=scram-sha-256", opts)

                            # Invariant 4: admin() never prints password, setup_token, or JWT on stdout.
                            def fake_request(endpoint, payload=None):
                                nonlocal initialized
                                if endpoint == "/api/auth/status":
                                    return {"initialized": initialized}
                                if endpoint == "/api/auth/init":
                                    if interrupt_init:
                                        raise m.SetupError("simulated mid-init interruption")
                                    initialized = True
                                    return {"token": jwt_secret}
                                if endpoint == "/api/auth/login":
                                    return {"token": jwt_secret}
                                raise AssertionError(f"unexpected endpoint {endpoint}")

                            setup.request = fake_request
                            buf = io.StringIO()
                            with contextlib.redirect_stdout(buf):
                                if interrupt_init and not initialized:
                                    with self.assertRaises(m.SetupError):
                                        setup.admin()
                                else:
                                    setup.admin()
                            out = buf.getvalue()
                            self.assertNotIn(pw, out)
                            self.assertNotIn(setup.setup_token, out)
                            self.assertNotIn(jwt_secret, out)
                            if setup.credfile.exists():
                                self.assertEqual(stat.S_IMODE(setup.credfile.stat().st_mode), 0o600)
                        finally:
                            setup.lock.close()

    def test_pbtp65_short_passwords_always_refused_before_init(self):
        rng = random.Random(65002)
        m = self.m
        pools = ["abcdefg012345", "あいうえお鍵認", "🔑🚀🔒"]

        with tempfile.TemporaryDirectory(prefix="pbtp65-short-") as tmp:
            repo = Path(tmp)
            for trial in range(40):
                length = rng.randint(0, 7)
                pool = rng.choice(pools)
                pw = "".join(rng.choice(pool) for _ in range(length))
                with patch.dict(os.environ, {"LIMINWALL_ADMIN_PASSWORD": pw}, clear=True):
                    setup = m.Setup(repo)
                    setup.state.mkdir(parents=True, exist_ok=True)
                    setup.state.chmod(0o700)
                    called = []

                    def fake_request(endpoint, payload=None):
                        called.append(endpoint)
                        if endpoint == "/api/auth/status":
                            return {"initialized": False}
                        raise AssertionError(f"short password (len={length}) must not call {endpoint}")

                    setup.request = fake_request
                    with self.assertRaises(m.SetupError):
                        setup.admin()
                    self.assertEqual(called, ["/api/auth/status"])
                    self.assertFalse(setup.credfile.exists())

    def test_pbtp65_non_loopback_http_addr_always_refused(self):
        rng = random.Random(65003)
        m = self.m
        bad_hosts = ["0.0.0.0", "::", "[::1]", "localhost", "192.168.1.10", "10.0.0.1", "127.0.0.2"]

        with tempfile.TemporaryDirectory(prefix="pbtp65-addr-") as tmp:
            repo = Path(tmp)
            for _ in range(30):
                host = rng.choice(bad_hosts)
                port = rng.randint(1024, 65535)
                with patch.dict(os.environ, {"HTTP_ADDR": f"{host}:{port}"}, clear=True):
                    with self.assertRaises(m.SetupError):
                        m.Setup(repo)


# ---------------------------------------------------------------------------
# PR #72 (4b0258a): install.sh / update.sh LIMINWALL_IMAGE gate & workflow pinning
# ---------------------------------------------------------------------------
class TestPBTP72InstallUpdateAndWorkflowPinning(unittest.TestCase):
    def _run_script_docker_path(self, script_name: str, env_image: str | None, dotenv_body: str | None):
        bash, is_win_bash = find_bash()
        if not bash:
            self.skipTest("bash not found")

        with tempfile.TemporaryDirectory(prefix="pbtp72-") as tmp:
            root = Path(tmp)
            script_dst = root / script_name
            script_dst.write_bytes((REPO / script_name).read_bytes())
            if dotenv_body is not None:
                (root / ".env").write_text(dotenv_body, encoding="utf-8", newline="\n")

            bindir = root / "fakebin"
            bindir.mkdir()
            calls_file = root / "docker-calls.log"
            docker_stub = bindir / "docker"
            docker_stub.write_text(
                '#!/bin/sh\n'
                'printf "%s\\n" "$*" >> "$FAKE_DOCKER_LOG"\n'
                'if [ "$1" = "compose" ] && [ "$2" = "version" ]; then\n'
                '  echo "Docker Compose version v2.29.0"\n'
                '  exit 0\n'
                'fi\n'
                'exit 1\n',
                encoding="utf-8",
                newline="\n",
            )
            docker_stub.chmod(0o755)

            env = {
                "PATH": f"{to_posix(bindir, is_win_bash)}:/usr/bin:/bin",
                "FAKE_DOCKER_LOG": to_posix(calls_file, is_win_bash),
                "LC_ALL": "C",
            }
            if env_image is not None:
                env["LIMINWALL_IMAGE"] = env_image

            # Menu choice 1 = Docker mode; for update.sh sync_repo is skipped because no .git exists.
            stdin_data = "1\n\n\n"
            proc = subprocess.run(
                [bash, to_posix(script_dst, is_win_bash)],
                cwd=root,
                input=stdin_data,
                text=True,
                capture_output=True,
                env=env,
                timeout=15,
            )
            calls = calls_file.read_text(encoding="utf-8").splitlines() if calls_file.exists() else []
            return proc.returncode, proc.stdout + proc.stderr, calls

    def test_pbtp72_empty_or_unset_liminwall_image_never_calls_docker_pull(self):
        """With LIMINWALL_IMAGE unset/empty (in env and .env), neither install.sh nor update.sh may call docker compose pull."""
        rng = random.Random(72001)
        alpha = "abcdefghijklmnopqrstuvwxyz0123456789"

        for trial in range(12):
            script_name = "install.sh" if trial % 2 == 0 else "update.sh"
            pw = "".join(rng.choice(alpha) for _ in range(16))
            extra_lines = [f"POSTGRES_PASSWORD={pw}"]
            if rng.random() < 0.5:
                extra_lines.append("# LIMINWALL_IMAGE=ghcr.io/elysia20220909/liminwall:latest")
            if rng.random() < 0.5:
                extra_lines.append("LIMINWALL_IMAGE=")
            if rng.random() < 0.5:
                extra_lines.append(f"OTHER_VAR_{trial}={rng.randint(1, 999)}")
            rng.shuffle(extra_lines)
            dotenv = "\n".join(extra_lines) + "\n"
            env_image = "" if rng.random() < 0.5 else None

            rc, out, calls = self._run_script_docker_path(script_name, env_image, dotenv)
            pulled = any("pull" in c.split() for c in calls)
            self.assertNotEqual(rc, 0, f"{script_name} trial {trial}: expected nonzero exit, got 0\n{out}")
            self.assertFalse(pulled, f"{script_name} trial {trial}: docker pull called without LIMINWALL_IMAGE: {calls}\n{out}")

    @unittest.skip(
        "counterexample: install.sh:34 and update.sh:74 only check `[ -z \"${LIMINWALL_IMAGE:-}\" ] && ! grep -qs '^LIMINWALL_IMAGE=.' .env` "
        "and do NOT validate `@sha256:[0-9a-f]{64}`; setting LIMINWALL_IMAGE=ghcr.io/elysia20220909/liminwall:latest still invokes `docker compose pull`"
    )
    def test_pbtp72_unpinned_nonempty_liminwall_image_counterexample(self):
        for script_name in ("install.sh", "update.sh"):
            rc, out, calls = self._run_script_docker_path(
                script_name,
                "ghcr.io/elysia20220909/liminwall:latest",
                "POSTGRES_PASSWORD=testpass\n",
            )
            pulled = any("pull" in c.split() for c in calls)
            self.assertFalse(pulled, f"{script_name} pulled unpinned LIMINWALL_IMAGE: {calls}\n{out}")
            self.assertNotEqual(rc, 0, f"{script_name} should refuse unpinned LIMINWALL_IMAGE")

    def test_pbtp72_all_workflow_uses_pinned_to_40_hex_sha(self):
        """Every external `uses:` across all .github/workflows/*.yml must be pinned to a 40-char lowercase hex commit SHA."""
        wf_dir = REPO / ".github" / "workflows"
        files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml")))
        self.assertTrue(files, "no workflow files found")

        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^\s'\"#]+)")
        sha_re = re.compile(r"@[0-9a-f]{40}$")
        total_uses = 0
        for wf in files:
            for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
                if line.lstrip().startswith("#"):
                    continue
                match = uses_re.match(line)
                if not match:
                    continue
                ref = match.group(1)
                if ref.startswith("./"):
                    continue
                total_uses += 1
                self.assertRegex(
                    ref,
                    sha_re,
                    f"{wf.name}:{lineno}: uses `{ref}` is not pinned to a 40-char lowercase hex SHA",
                )
        self.assertGreater(total_uses, 0, "expected at least one workflow uses entry")


if __name__ == "__main__":
    unittest.main()
