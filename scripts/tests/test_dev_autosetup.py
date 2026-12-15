"""Security regressions; stdlib only, no app services or real credentials required."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "dev" / "dev_autosetup.py"
spec = importlib.util.spec_from_file_location("dev_autosetup", SOURCE)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="liminwall test ' $() ")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.env = patch.dict(os.environ, {}, clear=True)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.setup = m.Setup(self.repo)
        self.setup.state.mkdir(parents=True, mode=0o700)
        # parents=True follows umask for the intermediate directory, by design.
        self.setup.state.chmod(0o700)

    def save(self, path, value):
        return m.json_file(path, value)

    def test_root_refused_before_modifying_checkout(self):
        with patch.object(m.os, "geteuid", return_value=0):
            with self.assertRaises(m.SetupError):
                self.setup.prepare()
        self.assertEqual(list(self.setup.state.iterdir()), [])

    def test_external_pgdata_and_nonlocal_http_refused(self):
        for key, value in [("PGDATA", str(self.repo / "existing DB")),
                           ("HTTP_ADDR", "0.0.0.0:8787"), ("PGPORT", "55432; touch /tmp/unsafe")]:
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                with self.assertRaises(m.SetupError):
                    m.Setup(self.repo)

    def test_existing_directory_permissions_and_contents_unchanged(self):
        victim = self.repo / "existing"
        victim.mkdir(mode=0o755)
        victim.chmod(0o755)
        (victim / "important").write_text("keep")
        before = victim.stat()
        with self.assertRaises(m.SetupError):
            m.private_dir(victim)
        self.assertEqual(victim.stat().st_mode, before.st_mode)
        self.assertEqual(victim.stat().st_uid, before.st_uid)
        self.assertEqual((victim / "important").read_text(), "keep")

    def test_symlink_component_and_dangling_link_rejected(self):
        target = self.repo / "victim"
        target.mkdir()
        link = self.repo / "link"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(m.SetupError):
            m.private_file(link / "secret", create="do not write")
        self.assertFalse((target / "secret").exists())
        dangling = self.repo / "dangling"
        dangling.symlink_to(self.repo / "missing")
        with self.assertRaises(m.SetupError):
            m.private_dir(dangling)

    def test_files_600_no_overwrite_and_no_hardlinks(self):
        secret = self.setup.state / "secret"
        m.private_file(secret, create="original")
        self.assertEqual(stat.S_IMODE(secret.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            m.private_file(secret, create="replacement")
        self.assertEqual(secret.read_text(), "original")
        os.link(secret, self.setup.state / "alias")
        with self.assertRaises(m.SetupError):
            m.private_file(secret)

    def test_permissive_credentials_refused_without_chmod(self):
        self.save(self.setup.credfile, {"username": "Liminwall", "password": "secret"})
        self.setup.credfile.chmod(0o644)
        self.setup.request = Mock(return_value={"initialized": True})
        with self.assertRaises(m.SetupError):
            self.setup.admin()
        self.assertEqual(stat.S_IMODE(self.setup.credfile.stat().st_mode), 0o644)
        self.setup.request.assert_called_once_with("/api/auth/status")

    def test_first_admin_persisted_before_init_and_not_printed(self):
        password = 'quote" backslash\\ newline\n雪'
        self.setup.password = password
        self.setup.setup_token = m.secrets.token_hex(32)
        calls = []
        def request(endpoint, payload=None):
            calls.append(endpoint)
            if endpoint == "/api/auth/status":
                return {"initialized": False}
            self.assertEqual(json.loads(self.setup.credfile.read_text())["password"], password)
            self.assertEqual(payload["password"], password)
            # Only init carries the setup token, in the body the server reads it from.
            self.assertEqual(payload.get("setup_token"),
                             self.setup.setup_token if endpoint == "/api/auth/init" else None)
            return {"token": "private-jwt"}
        self.setup.request = request
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.setup.admin()
        self.assertEqual(calls, ["/api/auth/status", "/api/auth/init", "/api/auth/login"])
        self.assertNotIn(password, output.getvalue())
        self.assertNotIn("private-jwt", output.getvalue())
        self.assertNotIn(self.setup.setup_token, output.getvalue())

    def test_short_first_password_refused_before_init(self):
        # The server requires 8 characters; refuse here instead of failing with a generic HTTP error.
        self.setup.password = "seven77"
        self.setup.request = Mock(return_value={"initialized": False})
        with self.assertRaises(m.SetupError):
            self.setup.admin()
        self.setup.request.assert_called_once_with("/api/auth/status")
        self.assertFalse(self.setup.credfile.exists())

    def test_rerun_preserves_credentials_and_only_logs_in(self):
        self.save(self.setup.credfile, {"username": "Liminwall", "password": "existing"})
        before = self.setup.credfile.read_bytes()
        self.setup.request = Mock(side_effect=[{"initialized": True}, {"token": "jwt"}])
        self.setup.admin()
        self.assertEqual(self.setup.credfile.read_bytes(), before)
        self.assertEqual(self.setup.request.call_args.args,
                         ("/api/auth/login", {"username": "Liminwall", "password": "existing"}))

    def test_initialized_without_credentials_does_not_generate_or_claim_login(self):
        self.setup.request = Mock(return_value={"initialized": True})
        output = io.StringIO()
        with contextlib.redirect_stdout(output), patch.object(m.secrets, "token_urlsafe") as generate:
            self.setup.admin()
        generate.assert_not_called()
        self.setup.request.assert_called_once_with("/api/auth/status")
        self.assertFalse(self.setup.credfile.exists())
        self.assertIn("未実施", output.getvalue())

    def test_interrupted_init_retains_password_for_retry(self):
        self.setup.request = Mock(side_effect=[{"initialized": False}, m.SetupError("connection lost")])
        with self.assertRaises(m.SetupError):
            self.setup.admin()
        before = self.setup.credfile.read_bytes()
        self.setup.request = Mock(side_effect=[{"initialized": True}, {"token": "ok"}])
        self.setup.admin()
        self.assertEqual(self.setup.credfile.read_bytes(), before)

    def test_mismatched_pending_password_and_bad_login_fail(self):
        self.save(self.setup.credfile, {"username": "Liminwall", "password": "old"})
        self.setup.password = "new"
        self.setup.request = Mock(return_value={"initialized": False})
        with self.assertRaises(m.SetupError):
            self.setup.admin()
        self.setup.request.assert_called_once()
        self.setup.request = Mock(side_effect=[{"initialized": True}, {"error": "bad credentials"}])
        with self.assertRaises(m.SetupError):
            self.setup.admin()
        self.assertEqual(json.loads(self.setup.credfile.read_text())["password"], "old")

    def test_bad_status_never_initializes(self):
        for status in ({}, {"error": "down"}, {"initialized": "false"}, {"initialized": 0}):
            with self.subTest(status=status):
                self.setup.request = Mock(return_value=status)
                with self.assertRaises(m.SetupError):
                    self.setup.admin()
                self.setup.request.assert_called_once()
                self.assertFalse(self.setup.credfile.exists())

    def test_timeout_or_dead_backend_fails_and_does_not_initialize(self):
        self.setup.server = Mock()
        self.setup.server.poll.return_value = None
        self.setup.timeout = 2
        self.setup.request = Mock(side_effect=m.SetupError("down"))
        with patch.object(m.time, "sleep"), self.assertRaises(m.SetupError):
            self.setup.wait_ready()
        self.assertFalse(self.setup.credfile.exists())
        self.setup.server.poll.return_value = 1
        with self.assertRaises(m.SetupError):
            self.setup.wait_ready()

    def test_unrelated_listener_is_not_touched(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with self.assertRaises(m.SetupError):
                m.port_available(listener.getsockname()[1])
            self.assertGreater(listener.fileno(), -1)

    def test_recycled_pid_refused_without_killing(self):
        saved = {"pid": 123, "start": "100", "exe": str(self.setup.binary), "cmdline": []}
        self.save(self.setup.state / "server.json", saved)
        with patch.object(m, "process_identity", return_value=saved | {"start": "200"}):
            with self.assertRaises(m.SetupError):
                self.setup.existing_server()
        self.assertTrue((self.setup.state / "server.json").exists())

    def test_owned_live_backend_is_reused_without_rebuild(self):
        saved = {"pid": 123, "start": "100", "exe": str(self.setup.binary),
                 "cmdline": [str(self.setup.binary), "-addr", self.setup.addr, "-proxy", ""]}
        self.save(self.setup.state / "server.json", saved)
        with patch.object(m, "process_identity", return_value=saved):
            self.assertEqual(self.setup.existing_server(), saved)
        for method in ("prepare", "postgres", "build_start", "wait_ready", "admin"):
            setattr(self.setup, method, Mock())
        self.setup.existing_server = Mock(return_value=saved)
        self.setup.execute()
        self.setup.build_start.assert_not_called()
        self.setup.wait_ready.assert_not_called()
        self.setup.admin.assert_called_once()

    def test_cleanup_only_owns_started_resources(self):
        self.setup.pg = Mock()
        self.setup.cleanup_failure()
        self.setup.pg.assert_not_called()
        server = Mock()
        server.poll.return_value = None
        self.setup.server = server
        self.setup.pg_started = True
        self.setup.cleanup_failure()
        server.terminate.assert_called_once()
        self.setup.pg.assert_called_once()
        self.assertIn(str(self.setup.pgdata), self.setup.pg.call_args.args)

    def test_postgres_uses_scram_checks_both_transports_and_no_shell(self):
        self.setup.pgbin = Path("/fake bin")
        self.setup.db = {"liminwall": "a" * 64}
        self.setup.sql = Mock(side_effect=[
            f"{self.setup.pgdata}\t{self.setup.state / 'pg_hba.conf'}\t127.0.0.1", "0", "", "", "", "liminwall"])
        calls = []
        def pg(name, *args, **kwargs):
            calls.append((name, args, kwargs))
            if name == "initdb":
                self.setup.pgdata.mkdir(mode=0o700)
                (self.setup.pgdata / "PG_VERSION").write_text("16")
            return subprocess.CompletedProcess([], 1 if name in ("psql",) or "status" in args else 0, "", "")
        self.setup.pg = pg
        with patch.object(m, "port_available"):
            self.setup.postgres()
        init = calls[0]
        self.assertIn("--auth-local=scram-sha-256", init[1])
        self.assertIn("--auth-host=scram-sha-256", init[1])
        start = next(args for name, args, kw in calls if name == "pg_ctl" and "start" in args)
        options = shlex.split(start[start.index("-o") + 1])
        self.assertIn(str(self.setup.state), options)  # Spaces/metacharacters stay one argument.
        negative = [kw for name, args, kw in calls if name == "psql"]
        self.assertEqual(len(negative), 2)
        self.assertTrue(all(kw["env"]["PGPASSFILE"] == "/dev/null" for kw in negative))

    def test_subprocess_errors_redact_secrets_and_child_env(self):
        with patch.dict(os.environ, {"LIMINWALL_ADMIN_PASSWORD": "secret", "OPENAI_API_KEY": "api-key", "PGPASSWORD": "db"}):
            setup = m.Setup(self.repo)
        self.assertNotIn("LIMINWALL_ADMIN_PASSWORD", setup.env)
        self.assertNotIn("PGPASSWORD", setup.env)
        self.assertNotIn("OPENAI_API_KEY", setup.env)
        with patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "secret", "private-jwt")):
            with self.assertRaises(m.SetupError) as error:
                setup.run(["psql"])
        self.assertNotIn("secret", str(error.exception))
        self.assertNotIn("private-jwt", str(error.exception))

    @patch.object(m, "require_user")
    def test_prepare_rerun_lock_and_missing_db_password(self, _guard):
        bindir = self.repo / "pg bin"
        bindir.mkdir()
        for name in ("initdb", "pg_ctl", "psql", "createdb"):
            binary = bindir / name
            binary.write_text("#!/bin/sh\nexit 0\n")
            binary.chmod(0o755)
        with patch.dict(os.environ, {"PGBIN": str(bindir)}):
            self.setup.prepare()
            self.addCleanup(self.setup.lock.close)
            original = (self.setup.state / "db-credentials.json").read_bytes()
            second = m.Setup(self.repo)
            try:
                with self.assertRaises(m.SetupError):
                    second.prepare()
            finally:
                second.lock.close()
            self.setup.lock.close()
            third = m.Setup(self.repo)
            third.prepare()
            self.addCleanup(third.lock.close)
            self.assertEqual((third.state / "db-credentials.json").read_bytes(), original)
            self.assertEqual(stat.S_IMODE(third.state.stat().st_mode), 0o700)
            third.lock.close()
            self.setup.pgdata.mkdir(mode=0o700)
            (self.setup.state / "db-credentials.json").unlink()
            fourth = m.Setup(self.repo)
            try:
                with self.assertRaises(m.SetupError):
                    fourth.prepare()
            finally:
                fourth.lock.close()
            self.assertFalse((self.setup.state / "db-credentials.json").exists())

    @patch.object(m, "require_user")
    def test_prepare_persists_setup_token_for_the_backend(self, _guard):
        bindir = self.repo / "pg bin"
        bindir.mkdir()
        for name in ("initdb", "pg_ctl", "psql", "createdb"):
            (bindir / name).write_text("#!/bin/sh\nexit 0\n")
            (bindir / name).chmod(0o755)
        with patch.dict(os.environ, {"PGBIN": str(bindir)}):
            self.setup.prepare()
            self.setup.lock.close()
            again = m.Setup(self.repo)
            again.prepare()
            again.lock.close()
        # A reused backend still holds the first token, so a rerun must not rotate it.
        self.assertRegex(self.setup.setup_token, r"\A[a-f0-9]{64}\Z")
        self.assertEqual(again.setup_token, self.setup.setup_token)
        self.assertEqual(stat.S_IMODE((self.setup.state / "setup-token").stat().st_mode), 0o600)

    @patch.object(m, "require_user")
    def test_prepare_refuses_changed_ports_and_symlink_pgdata(self, _guard):
        marker = self.setup.state / "settings.json"
        self.save(marker, {"version": 1, "pgport": 1, "http_addr": self.setup.addr})
        try:
            with self.assertRaises(m.SetupError):
                self.setup.prepare()
        finally:
            self.setup.lock.close()
        victim = self.repo / "important database"
        victim.mkdir()
        (victim / "keep").write_text("untouched")
        self.setup.pgdata.symlink_to(victim, target_is_directory=True)
        with self.assertRaises(m.SetupError):
            self.setup.prepare()
        self.assertEqual((victim / "keep").read_text(), "untouched")

    def test_incomplete_cluster_is_not_reinitialized_or_deleted(self):
        self.setup.pgdata.mkdir(mode=0o700)
        (self.setup.pgdata / "keep").write_text("partial init")
        self.setup.pg = Mock()
        with self.assertRaises(m.SetupError):
            self.setup.postgres()
        self.setup.pg.assert_not_called()
        self.assertEqual((self.setup.pgdata / "keep").read_text(), "partial init")

    def test_active_trust_auth_is_rejected(self):
        self.setup.pgdata.mkdir(mode=0o700)
        (self.setup.pgdata / "PG_VERSION").write_text("16")
        self.setup.pg = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        self.setup.sql = Mock(side_effect=[
            f"{self.setup.pgdata}\t{self.setup.state / 'pg_hba.conf'}\t127.0.0.1", "0"])
        with self.assertRaises(m.SetupError):
            self.setup.postgres()

    def test_process_identity_parses_start_ticks_and_rejects_inaccessible_proc(self):
        proc = self.repo / "proc-fixture"
        proc.mkdir()
        (proc / "stat").write_text("123 (name with spaces) " + " ".join(["S"] + ["0"] * 18 + ["999"]))
        (proc / "cmdline").write_bytes(b"/liminwall\0-addr\0" + b"127.0.0.1:8787\0")
        (proc / "exe").symlink_to("/liminwall")
        with patch.object(m, "Path", return_value=proc):
            identity = m.process_identity(123)
            self.assertEqual(identity["pid"], 123)
            self.assertEqual(identity["start"], "999")
            self.assertEqual(identity["exe"], "/liminwall")
            self.assertEqual(identity["cmdline"], ["/liminwall", "-addr", "127.0.0.1:8787"])
            with patch.object(m.os, "readlink", side_effect=PermissionError):
                self.assertIsNone(m.process_identity(123))


class HTTPTests(unittest.TestCase):
    def test_real_http_json_encoding_errors_and_redirects(self):
        observed = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                observed.append(json.loads(body))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"token":"ok"}')
            def do_GET(self):
                code, body = {"/bad": (503, b'{"token":"misleading"}'),
                              "/invalid": (200, b'not-json'),
                              "/redirect": (302, b''),
                              "/ok": (200, b'{"initialized":true}') }[self.path]
                self.send_response(code)
                if code == 302:
                    self.send_header("Location", "/ok")
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
                setup = m.Setup(tmp)
                setup.base = f"http://127.0.0.1:{server.server_port}"
                password = '"\\\n雪'
                self.assertEqual(setup.request("/login", {"password": password}), {"token": "ok"})
                self.assertEqual(observed, [{"password": password}])
                for path in ("/bad", "/invalid", "/redirect"):
                    with self.subTest(path=path), self.assertRaises(m.SetupError):
                        setup.request(path)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


class DockerCompatibilityTests(unittest.TestCase):
    def test_gitignore_excludes_runtime_and_env_but_allows_example(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".gitignore").write_bytes((SOURCE.parents[2] / ".gitignore").read_bytes())
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            paths = ["jwt.key", ".env", ".env.local", ".env.test", "config.json", "data/ca.key",
                     ".local-runtime/dev-autosetup/admin-credentials.json", "scripts/__pycache__/file.pyc"]
            result = subprocess.run(["git", "-C", str(repo), "check-ignore", "--stdin"],
                                    input="\n".join(paths) + "\n", text=True, capture_output=True, check=True)
            self.assertEqual(result.stdout.splitlines(), paths)
            public = subprocess.run(["git", "-C", str(repo), "check-ignore", ".env.example", "config.example.json"],
                                    capture_output=True)
            self.assertEqual(public.returncode, 1)

    def test_original_local_start_twice_preserves_docker_secrets(self):
        # Execute the unchanged entry point with a docker CLI recorder, no daemon needed.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "scripts" / "dev").mkdir(parents=True)
            script = SOURCE.parent / "local-start.sh"
            (repo / "scripts" / "dev" / script.name).write_bytes(script.read_bytes())
            bindir = repo / "bin"
            bindir.mkdir()
            docker = bindir / "docker"
            docker.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_CALLS"\n')
            docker.chmod(0o755)
            env = os.environ | {"PATH": str(bindir) + ":" + os.environ["PATH"], "DOCKER_CALLS": str(repo / "calls")}
            run = lambda: subprocess.run(["sh", str(repo / "scripts" / "dev" / script.name)], env=env, check=True)
            run()
            old_env = (repo / ".env.local").read_bytes()
            old_jwt = (repo / ".local-runtime" / "jwt.key").read_bytes()
            run()
            self.assertEqual((repo / ".env.local").read_bytes(), old_env)
            self.assertEqual(old_env.count(b"LIMINWALL_SETUP_TOKEN="), 1)
            self.assertEqual((repo / ".local-runtime" / "jwt.key").read_bytes(), old_jwt)
            self.assertEqual(stat.S_IMODE((repo / ".env.local").stat().st_mode), 0o600)
            calls = (repo / "calls").read_text().splitlines()
            self.assertEqual(len(calls), 4)
            self.assertTrue(calls[0].endswith("config --quiet"))
            self.assertIn("up -d --build --wait --wait-timeout 180", calls[1])

    def test_build_start_copies_webui_to_internal_core_server_embed_dir(self):
        # internal/core/server/webui_embed.go embeds all:webui/dist; copying into the
        # pre-reorg path server/webui/dist breaks fresh embedui builds.
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            repo = Path(tmp)
            out = repo / "web" / "out"
            out.mkdir(parents=True)
            (out / "index.html").write_text("<html>ok</html>", encoding="utf-8")
            (repo / "internal" / "core" / "server" / "webui").mkdir(parents=True)
            setup = m.Setup(repo)
            setup.state.mkdir(parents=True, exist_ok=True)
            setup.setup_token = "0" * 64
            with (
                patch.object(m, "port_available"),
                patch.object(m.shutil, "which", return_value="/usr/bin/fake"),
                patch.object(m, "private_file"),
                patch.object(setup, "run"),
                patch.object(m.subprocess, "Popen", return_value=Mock()),
            ):
                setup.build_start()
            expected = repo / "internal" / "core" / "server" / "webui" / "dist" / "index.html"
            stale = repo / "server" / "webui" / "dist" / "index.html"
            self.assertTrue(expected.is_file(), f"expected webui copy at {expected}")
            self.assertFalse(stale.exists(), f"stale pre-reorg copy path still used: {stale}")


if __name__ == "__main__":
    unittest.main()
