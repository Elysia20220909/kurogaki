"""タスク別ランナー起動役（#245 案 3）の compose 構成と local-start.sh 分岐の単体試験。

docker デーモンやネットワークは使わず、以下を機械的に固定する：
1. docker-compose.launcher.yml の権限境界（docker.sock は launcher のみ・liminwall には無い・
   launcher は control のみで sandbox に繋がらない・cap_drop ALL / no-new-privileges / read_only）。
2. LIMINWALL_TASK_CONTAINERS=1 指定時のみ local-start.sh が docker-compose.launcher.yml を重ね、
   認証トークンファイルを 0600 で生成し、未指定時は重ねないこと。
"""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BROWSER_RUNNER_YML = ROOT / "deploy" / "compose" / "browser-runner.yml"
LAUNCHER_YML = ROOT / "deploy" / "compose" / "launcher.yml"
LAUNCHER_BROWSER_YML = ROOT / "deploy" / "compose" / "launcher-browser-runner.yml"
RUNNER_YML = ROOT / "deploy" / "compose" / "runner.yml"
LOCAL_START = ROOT / "scripts" / "dev" / "local-start.sh"


def find_sh():
    for cand in (shutil.which("sh"), r"C:\Program Files\Git\bin\sh.exe"):
        if cand and Path(cand).is_file():
            return cand
    return None


def service_blocks(text):
    """services: 直下のトップレベルサービスごとの本文を切り出す。"""
    blocks = {}
    in_services = False
    cur = None
    for line in text.splitlines():
        if re.match(r"^services:\s*$", line):
            in_services = True
            continue
        if in_services and line and not line.startswith(" ") and not line.startswith("#"):
            break
        if not in_services:
            continue
        m = re.match(r"^  ([a-zA-Z0-9_-]+):\s*$", line)
        if m:
            cur = m.group(1)
            blocks[cur] = []
            continue
        if cur is not None:
            blocks[cur].append(line)
    return {k: "\n".join(v) for k, v in blocks.items()}


FAKE_DOCKER = """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
exit 0
"""


class LauncherComposeTests(unittest.TestCase):
    def test_launcher_compose_security_boundaries(self):
        text = LAUNCHER_YML.read_text(encoding="utf-8")
        blocks = service_blocks(text)
        self.assertIn("launcher", blocks)
        self.assertIn("liminwall", blocks)

        launcher_blk = blocks["launcher"]
        liminwall_blk = blocks["liminwall"]

        # Only launcher receives docker.sock; liminwall never gets docker.sock or DOCKER_HOST.
        self.assertIn("/var/run/docker.sock:/var/run/docker.sock", launcher_blk)
        self.assertNotIn("docker.sock", liminwall_blk)
        self.assertNotIn("DOCKER_HOST", liminwall_blk)
        self.assertNotIn("docker.sock", RUNNER_YML.read_text(encoding="utf-8"))

        # Launcher sits strictly on control network, never on sandbox.
        self.assertIn("networks: [control]", launcher_blk)
        self.assertNotIn("networks: [control, sandbox]", launcher_blk)
        self.assertNotIn("networks: [sandbox]", launcher_blk)

        # Launcher container itself is hardened and matches host LIMINWALL_UID:LIMINWALL_GID.
        self.assertIn('user: "${LIMINWALL_UID:-1000}:${LIMINWALL_GID:-1000}"', launcher_blk)
        self.assertIn("group_add:", launcher_blk)
        self.assertIn("${LIMINWALL_DOCKER_GID:-999}", launcher_blk)
        self.assertIn("cap_drop: [ALL]", launcher_blk)
        self.assertIn("no-new-privileges:true", launcher_blk)
        self.assertIn("read_only: true", launcher_blk)
        self.assertIn("-auth-token-file", launcher_blk)
        self.assertIn("LIMINWALL_LAUNCHER_ADDR: http://launcher:8792", liminwall_blk)
        self.assertIn("LIMINWALL_LAUNCHER_TOKEN_FILE:", liminwall_blk)
        self.assertIn("LIMINWALL_RUNNER_TOKEN_FILE: /run/liminwall-runner/token", liminwall_blk)
        self.assertIn("./.local-runtime/runner-auth:/run/liminwall-runner:ro", liminwall_blk)
        # Launcher must never receive the shared runner auth token.
        self.assertNotIn("runner-auth", launcher_blk)

        # Shared runner must require token auth and must not keep RW access to host ./data/tasks.
        self.assertIn("runner", blocks)
        runner_blk = "\n".join(
            line for line in blocks["runner"].splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn('"-token-file", "/run/liminwall-runner/token"', runner_blk)
        self.assertIn("./.local-runtime/runner-auth:/run/liminwall-runner:ro", runner_blk)
        self.assertNotIn("./data/tasks", runner_blk)
        self.assertIn("target: /app/data/tasks", runner_blk)
        self.assertIn("read_only: true", runner_blk)
        self.assertIn("target: /app/data/cmd-output", runner_blk)
        self.assertIn("./data/cmd-output/sessions:/app/data/cmd-output/sessions:ro", runner_blk)
        # Launcher and shared runner must never receive the dedicated browser-runner auth token.
        self.assertNotIn("browser-runner-auth", launcher_blk)
        self.assertNotIn("browser-runner-auth", runner_blk)

    def test_launcher_browser_runner_compose_boundaries(self):
        text = LAUNCHER_BROWSER_YML.read_text(encoding="utf-8")
        blocks = service_blocks(text)
        self.assertIn("liminwall", blocks)
        self.assertIn("browser-runner", blocks)

        liminwall_blk = "\n".join(
            line for line in blocks["liminwall"].splitlines() if not line.lstrip().startswith("#")
        )
        browser_blk = "\n".join(
            line for line in blocks["browser-runner"].splitlines() if not line.lstrip().startswith("#")
        )

        self.assertIn("LIMINWALL_BROWSER_RUNNER_TOKEN_FILE: /run/liminwall-browser-runner/token", liminwall_blk)
        self.assertIn("./.local-runtime/browser-runner-auth:/run/liminwall-browser-runner:ro", liminwall_blk)
        self.assertIn('"-token-file", "/run/liminwall-browser-runner/token"', browser_blk)
        self.assertIn("./.local-runtime/browser-runner-auth:/run/liminwall-browser-runner:ro", browser_blk)
        # Dedicated browser-runner must never share runner-auth or launcher-auth tokens.
        self.assertNotIn("/.local-runtime/runner-auth", browser_blk)
        self.assertNotIn("/.local-runtime/launcher-auth", browser_blk)
        self.assertNotIn("/run/liminwall-runner", browser_blk)
        self.assertNotIn("/run/liminwall-launcher", browser_blk)

    def test_local_start_opt_in_task_containers_overlay(self):
        sh = find_sh()
        if not sh:
            self.skipTest("POSIX sh is not available")
        tmp = Path(tempfile.mkdtemp(prefix="liminwall-launcher-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        (tmp / "scripts" / "dev").mkdir(parents=True)
        (tmp / "deploy" / "compose").mkdir(parents=True)
        shutil.copy2(LOCAL_START, tmp / "scripts" / "dev" / "local-start.sh")
        for yml in (
            "deploy/compose/local.yml",
            "deploy/compose/runner.yml",
            "deploy/compose/runner-runtime.yml",
            "deploy/compose/browser-runner.yml",
            "deploy/compose/launcher.yml",
            "deploy/compose/launcher-browser-runner.yml",
        ):
            shutil.copy2(ROOT / yml, tmp / yml)

        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        log_file = tmp / "docker.log"
        fake = bin_dir / "docker"
        fake.write_text(FAKE_DOCKER, encoding="utf-8", newline="\n")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)

        def run_with(extra_env):
            if log_file.exists():
                log_file.unlink()
            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["FAKE_DOCKER_LOG"] = str(log_file)
            env["LIMINWALL_OFFENSIVE"] = "1"
            for k in ("LIMINWALL_RUNNER_RUNTIME", "LIMINWALL_BROWSER_RUNNER", "LIMINWALL_TASK_CONTAINERS", "LIMINWALL_SANDBOX_NETWORK"):
                env.pop(k, None)
            env.update(extra_env)
            return subprocess.run(
                [sh, str(tmp / "scripts" / "dev" / "local-start.sh")],
                cwd=str(tmp),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )

        # Default (unset) must not attach docker-compose.launcher.yml or browser-runner token overlay.
        res_off = run_with({})
        self.assertEqual(res_off.returncode, 0, res_off.stderr)
        self.assertNotIn("deploy/compose/launcher.yml", log_file.read_text(encoding="utf-8"))
        self.assertNotIn("deploy/compose/launcher-browser-runner.yml", log_file.read_text(encoding="utf-8"))

        # Dedicated browser-runner alone (without LIMINWALL_TASK_CONTAINERS=1) must NOT attach the
        # launcher-browser-runner overlay or create browser-runner-auth/token.
        res_browser_only = run_with({"LIMINWALL_BROWSER_RUNNER": "1"})
        self.assertEqual(res_browser_only.returncode, 0, res_browser_only.stderr)
        browser_only_log = log_file.read_text(encoding="utf-8")
        self.assertIn("deploy/compose/browser-runner.yml", browser_only_log)
        self.assertNotIn("deploy/compose/launcher-browser-runner.yml", browser_only_log)
        self.assertFalse((tmp / ".local-runtime" / "browser-runner-auth" / "token").exists())

        # Opt-in LIMINWALL_TASK_CONTAINERS=1 attaches overlay and creates non-empty auth token + cmd-output dirs.
        res_on = run_with({"LIMINWALL_TASK_CONTAINERS": "1"})
        self.assertEqual(res_on.returncode, 0, res_on.stderr)
        self.assertIn("deploy/compose/launcher.yml", log_file.read_text(encoding="utf-8"))
        tok = tmp / ".local-runtime" / "launcher-auth" / "token"
        self.assertTrue(tok.is_file() and len(tok.read_text(encoding="utf-8").strip()) >= 32)
        rtok = tmp / ".local-runtime" / "runner-auth" / "token"
        self.assertTrue(rtok.is_file() and len(rtok.read_text(encoding="utf-8").strip()) >= 32)
        self.assertNotEqual(tok.read_text(encoding="utf-8").strip(), rtok.read_text(encoding="utf-8").strip())
        self.assertTrue((tmp / "data" / "cmd-output" / "tasks").is_dir())
        self.assertTrue((tmp / "data" / "cmd-output" / "sessions").is_dir())
        # Task containers alone must not attach the browser-runner token overlay or create its token ...
        self.assertNotIn("deploy/compose/launcher-browser-runner.yml", log_file.read_text(encoding="utf-8"))
        self.assertFalse((tmp / ".local-runtime" / "browser-runner-auth" / "token").exists())
        # ... but with the dedicated browser-runner on too, it must attach the overlay and create
        # a dedicated browser-runner token distinct from both launcher-auth and runner-auth.
        res_both = run_with({"LIMINWALL_TASK_CONTAINERS": "1", "LIMINWALL_BROWSER_RUNNER": "1"})
        self.assertEqual(res_both.returncode, 0, res_both.stderr)
        both_log = log_file.read_text(encoding="utf-8")
        self.assertIn("deploy/compose/launcher-browser-runner.yml", both_log)
        self.assertLess(both_log.index("deploy/compose/browser-runner.yml"), both_log.index("deploy/compose/launcher-browser-runner.yml"))
        self.assertLess(both_log.index("deploy/compose/launcher.yml"), both_log.index("deploy/compose/launcher-browser-runner.yml"))
        btok = tmp / ".local-runtime" / "browser-runner-auth" / "token"
        self.assertTrue(btok.is_file() and len(btok.read_text(encoding="utf-8").strip()) >= 32)
        self.assertNotEqual(btok.read_text(encoding="utf-8").strip(), rtok.read_text(encoding="utf-8").strip())
        self.assertNotEqual(btok.read_text(encoding="utf-8").strip(), tok.read_text(encoding="utf-8").strip())
        # Root invocation must chown newly created launcher/runner/browser-runner auth tokens to LIMINWALL_UID:LIMINWALL_GID.
        script_text = LOCAL_START.read_text(encoding="utf-8")
        self.assertIn(
            'chown -R "$LIMINWALL_UID:$LIMINWALL_GID" .local-runtime/launcher-tokens .local-runtime/launcher-auth .local-runtime/runner-auth data/cmd-output',
            script_text,
        )
        self.assertIn(
            'chown -R "$LIMINWALL_UID:$LIMINWALL_GID" .local-runtime/browser-runner-auth',
            script_text,
        )

    def test_browser_runner_seccomp_profile_resolves_to_valid_json(self):
        text = BROWSER_RUNNER_YML.read_text(encoding="utf-8")
        m = re.search(r"seccomp=([^\s\"']+)", text)
        self.assertIsNotNone(m, "deploy/compose/browser-runner.yml must declare a seccomp= profile")
        profile = (BROWSER_RUNNER_YML.parent / m.group(1)).resolve()
        self.assertTrue(profile.is_file(), f"seccomp profile does not exist: {profile}")
        data = json.loads(profile.read_text(encoding="utf-8"))
        self.assertIsInstance(data, dict)
        self.assertIn("syscalls", data)


if __name__ == "__main__":
    unittest.main()
