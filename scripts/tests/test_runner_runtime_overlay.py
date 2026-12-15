"""LIMINWALL_RUNNER_RUNTIME 条件付きオーバーレイと fail-closed 検証（#246）の単体試験。

docker デーモンやネットワークは使わず、偽の docker コマンドで scripts/local-start.sh の
分岐（未指定・登録済みランタイム・未登録ランタイム拒否・起動後不一致拒否）を確かめる。
"""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
LOCAL_START = ROOT / "scripts" / "dev" / "local-start.sh"


def find_sh():
    for cand in (shutil.which("sh"), r"C:\Program Files\Git\bin\sh.exe"):
        if cand and Path(cand).is_file():
            return cand
    return None


FAKE_DOCKER = """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$FAKE_DOCKER_LOG"
case "${1:-}" in
  info)
    if [ -n "${FAKE_INFO_FAILS:-}" ]; then
      exit 1
    fi
    printf '%s\\n' "${FAKE_RUNTIMES:-runc io.containerd.runc.v2 }"
    exit 0
    ;;
  compose)
    shift
    # Detect `compose ps -q runner`
    for arg in "$@"; do
      if [ "$arg" = "ps" ]; then
        printf 'fake-runner-cid\\n'
        exit 0
      fi
    done
    exit 0
    ;;
  inspect)
    printf '%s\\n' "${FAKE_INSPECT_RUNTIME:-runc}"
    exit 0
    ;;
esac
exit 0
"""


class RunnerRuntimeOverlayTests(unittest.TestCase):
    def setUp(self):
        self.sh = find_sh()
        if not self.sh:
            self.skipTest("POSIX sh is not available")
        self.tmp = Path(tempfile.mkdtemp(prefix="liminwall-rt-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

        # Minimal fake repo copy containing local-start.sh and compose files.
        (self.tmp / "scripts" / "dev").mkdir(parents=True)
        (self.tmp / "deploy" / "compose").mkdir(parents=True)
        shutil.copy2(LOCAL_START, self.tmp / "scripts" / "dev" / "local-start.sh")
        for yml in ("deploy/compose/local.yml", "deploy/compose/runner.yml", "deploy/compose/runner-runtime.yml", "deploy/compose/browser-runner.yml", "deploy/compose/launcher.yml"):
            shutil.copy2(ROOT / yml, self.tmp / yml)

        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.log_file = self.tmp / "docker.log"
        fake = self.bin_dir / "docker"
        fake.write_text(FAKE_DOCKER, encoding="utf-8", newline="\n")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)

    def run_start(self, extra_env):
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["FAKE_DOCKER_LOG"] = str(self.log_file)
        env["LIMINWALL_OFFENSIVE"] = "1"
        env.pop("LIMINWALL_RUNNER_RUNTIME", None)
        env.pop("LIMINWALL_BROWSER_RUNNER", None)
        env.pop("LIMINWALL_TASK_CONTAINERS", None)
        env.update(extra_env)
        return subprocess.run(
            [self.sh, str(self.tmp / "scripts" / "dev" / "local-start.sh")],
            cwd=str(self.tmp),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def test_default_without_runtime_does_not_add_overlay(self):
        res = self.run_start({})
        self.assertEqual(res.returncode, 0, res.stderr)
        log = self.log_file.read_text(encoding="utf-8")
        self.assertNotIn("deploy/compose/runner-runtime.yml", log)
        self.assertIn("deploy/compose/runner.yml", log)

    def test_valid_runtime_adds_overlay_and_verifies_post_inspect(self):
        res = self.run_start({
            "LIMINWALL_RUNNER_RUNTIME": "runsc",
            "FAKE_RUNTIMES": "runc runsc ",
            "FAKE_INSPECT_RUNTIME": "runsc",
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        log = self.log_file.read_text(encoding="utf-8")
        self.assertIn("deploy/compose/runner-runtime.yml", log)
        self.assertIn("inspect -f {{.HostConfig.Runtime}} fake-runner-cid", log)

    def test_missing_runtime_fails_closed_before_up(self):
        res = self.run_start({
            "LIMINWALL_RUNNER_RUNTIME": "runsc",
            "FAKE_RUNTIMES": "runc ",
        })
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("runsc", res.stderr)
        log = self.log_file.read_text(encoding="utf-8")
        self.assertNotIn(" up ", log)

    def test_post_inspect_mismatch_fails_closed(self):
        res = self.run_start({
            "LIMINWALL_RUNNER_RUNTIME": "runsc",
            "FAKE_RUNTIMES": "runc runsc ",
            "FAKE_INSPECT_RUNTIME": "runc",
        })
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("runsc", res.stderr)
        # 弱い実行基盤のままコマンドを動かし続けない：ランナーを止める。
        log = self.log_file.read_text(encoding="utf-8")
        self.assertRegex(log, r"(?m)^compose .*-f deploy/compose/runner-runtime\.yml.* stop runner$")

    def test_unreachable_daemon_fails_closed_before_up(self):
        res = self.run_start({"LIMINWALL_RUNNER_RUNTIME": "runsc", "FAKE_INFO_FAILS": "1"})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("runsc", res.stderr)
        log = self.log_file.read_text(encoding="utf-8")
        self.assertNotIn(" up ", log)

    def test_runtime_must_match_a_whole_name_in_docker_info(self):
        # 部分一致で受け入れない：runs を runsc で、runc を io.containerd.runc.v2 で通さない。
        for name, runtimes in (("runs", "runc runsc "), ("runc", "io.containerd.runc.v2 ")):
            with self.subTest(name=name, runtimes=runtimes):
                if self.log_file.exists():
                    self.log_file.unlink()
                res = self.run_start({
                    "LIMINWALL_RUNNER_RUNTIME": name,
                    "FAKE_RUNTIMES": runtimes,
                    "FAKE_INSPECT_RUNTIME": name,
                })
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("is not registered", res.stderr)
                log = self.log_file.read_text(encoding="utf-8")
                self.assertNotIn(" up ", log)

    def test_invalid_runtime_names_are_rejected_before_docker(self):
        for name in ("run sc", "runsc\nrunc", "runsc:latest", "$(id)", "runsc;id"):
            with self.subTest(name=name):
                if self.log_file.exists():
                    self.log_file.unlink()
                res = self.run_start({"LIMINWALL_RUNNER_RUNTIME": name, "FAKE_RUNTIMES": "runc runsc "})
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("Invalid LIMINWALL_RUNNER_RUNTIME", res.stderr)
                log = self.log_file.read_text(encoding="utf-8") if self.log_file.exists() else ""
                self.assertEqual(log, "", "docker must not be called for an invalid name")

    def test_default_compose_file_has_no_runtime_key(self):
        # 未指定のときは Docker デーモンの既定を継承する（runtime: を既定の構成に直書きしない）。
        text = (ROOT / "deploy/compose/runner.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^\s*runtime\s*:")
        overlay = (ROOT / "deploy/compose/runner-runtime.yml").read_text(encoding="utf-8")
        self.assertRegex(overlay, r"(?m)^\s+runtime: \$\{LIMINWALL_RUNNER_RUNTIME:\?")

    def test_browser_runner_overlay_is_opt_in(self):
        res_off = self.run_start({})
        self.assertEqual(res_off.returncode, 0, res_off.stderr)
        self.assertNotIn("deploy/compose/browser-runner.yml", self.log_file.read_text(encoding="utf-8"))
        self.log_file.unlink()
        res_on = self.run_start({"LIMINWALL_BROWSER_RUNNER": "1"})
        self.assertEqual(res_on.returncode, 0, res_on.stderr)
        self.assertIn("deploy/compose/browser-runner.yml", self.log_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
