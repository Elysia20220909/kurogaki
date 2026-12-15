"""install.sh / update.sh が LIMINWALL_IMAGE のダイジェスト固定（@sha256:<64hex>）を検証することを確かめる。

本物の docker は呼ばず、PATH の先頭に偽の docker を置いて呼び出し履歴を検査する。
実行: `python -X utf8 -m unittest discover -s scripts/tests -p test_liminwall_image_pin.py -v`
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = ROOT / "install.sh"
UPDATE_SH = ROOT / "update.sh"
VALID_DIGEST = "0123456789abcdef" * 4
VALID_IMAGE = f"ghcr.io/elysia20220909/liminwall@sha256:{VALID_DIGEST}"

FAKE_DOCKER = textwrap.dedent(r"""
    #!/usr/bin/env bash
    printf '%s\n' "$*" >> "$LIMINWALL_TEST_DOCKER_LOG"
    case "${1:-}" in
      compose)
        shift
        case "${1:-}" in
          version) exit 0 ;;
          pull) exit 0 ;;
          up) exit 0 ;;
          ps) exit 0 ;;
        esac ;;
    esac
    exit 0
""").lstrip()


def find_bash():
    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\Git\usr\bin\bash.exe",
            r"C:\Program Files\Git\bin\bash.exe",
        ):
            if Path(candidate).is_file():
                return candidate
    bash = shutil.which("bash")
    if bash is None:
        raise RuntimeError("bash が見つかりません")
    if os.name == "nt" and "system32" in bash.lower():
        raise RuntimeError(f"WSL の bash は使いません: {bash}")
    return bash


class LiminwallImagePinTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="liminwall-image-pin-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fakebin = self.root / "bin"
        self.fakebin.mkdir()
        self.workdir = self.root / "work"
        self.workdir.mkdir()
        self.docker_log = self.root / "docker-calls.log"

        fake_docker = self.fakebin / "docker"
        fake_docker.write_bytes(FAKE_DOCKER.encode("utf-8"))
        fake_docker.chmod(0o755)

        for script in (INSTALL_SH, UPDATE_SH):
            dst = self.workdir / script.name
            shutil.copyfile(script, dst)
            dst.chmod(0o755)

    def _base_env(self, liminwall_image=None):
        env = {k: v for k, v in os.environ.items() if k != "LIMINWALL_IMAGE"}
        env["PATH"] = str(self.fakebin) + os.pathsep + env.get("PATH", "")
        env["LIMINWALL_TEST_DOCKER_LOG"] = self.docker_log.as_posix()
        if liminwall_image is not None:
            env["LIMINWALL_IMAGE"] = liminwall_image
        return env

    def _write_dotenv(self, content):
        dotenv = self.workdir / ".env"
        if content is None:
            dotenv.unlink(missing_ok=True)
        else:
            dotenv.write_bytes(content.encode("utf-8"))

    def _docker_calls(self):
        if not self.docker_log.exists():
            return []
        return self.docker_log.read_text(encoding="utf-8").splitlines()

    def run_install_docker(self, *, env_image=None, dotenv=None):
        self.docker_log.unlink(missing_ok=True)
        self._write_dotenv(dotenv)
        result = subprocess.run(
            [find_bash(), (self.workdir / "install.sh").as_posix()],
            input=b"1\n\n\n",
            cwd=self.workdir,
            env=self._base_env(env_image),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        return result.returncode, result.stdout.decode("utf-8", "replace"), self._docker_calls()

    def run_update_docker(self, *, env_image=None, dotenv="POSTGRES_PASSWORD=secret\n"):
        self.docker_log.unlink(missing_ok=True)
        self._write_dotenv(dotenv)
        result = subprocess.run(
            [find_bash(), "-c", 'source "$1"; update_docker', "bash", (self.workdir / "update.sh").as_posix()],
            cwd=self.workdir,
            env=self._base_env(env_image),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        return result.returncode, result.stdout.decode("utf-8", "replace"), self._docker_calls()

    def assertRejectedBeforePull(self, code, output, calls):
        self.assertNotEqual(code, 0, f"expected rejection, got exit 0:\n{output}\ncalls={calls}")
        self.assertFalse(
            any(c.startswith("compose pull") for c in calls),
            f"docker compose pull must not run for unpinned image; calls={calls}\noutput={output}",
        )

    def assertPulled(self, code, output, calls):
        self.assertEqual(code, 0, f"expected success, got exit {code}:\n{output}\ncalls={calls}")
        self.assertTrue(
            any(c.startswith("compose pull") for c in calls),
            f"expected docker compose pull to run; calls={calls}\noutput={output}",
        )

    def test_unpinned_env_rejected_before_pull(self):
        bad_images = [
            "",
            "ghcr.io/elysia20220909/liminwall:latest",
            "ghcr.io/elysia20220909/liminwall",
            "ghcr.io/elysia20220909/liminwall@sha256:1234",
            f"ghcr.io/elysia20220909/liminwall@sha256:{'A' * 64}",
            f"@sha256:{VALID_DIGEST}",
            f"ghcr.io/elysia20220909/liminwall@sha256:{VALID_DIGEST} extra",
        ]
        for image in bad_images:
            with self.subTest(script="install.sh", image=image):
                code, out, calls = self.run_install_docker(env_image=image, dotenv="POSTGRES_PASSWORD=x\n")
                self.assertRejectedBeforePull(code, out, calls)
            with self.subTest(script="update.sh", image=image):
                code, out, calls = self.run_update_docker(env_image=image, dotenv="POSTGRES_PASSWORD=x\n")
                self.assertRejectedBeforePull(code, out, calls)

    def test_unpinned_dotenv_rejected_before_pull(self):
        bad_dotenvs = [
            "POSTGRES_PASSWORD=x\n",
            "POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE=\n",
            'POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE=""\n',
            "POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE=ghcr.io/elysia20220909/liminwall:latest\n",
            'POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE="ghcr.io/elysia20220909/liminwall:latest"\n',
            "POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE='ghcr.io/elysia20220909/liminwall@sha256:deadbeef'\n",
        ]
        for dotenv in bad_dotenvs:
            with self.subTest(script="install.sh", dotenv=dotenv):
                code, out, calls = self.run_install_docker(dotenv=dotenv)
                self.assertRejectedBeforePull(code, out, calls)
            with self.subTest(script="update.sh", dotenv=dotenv):
                code, out, calls = self.run_update_docker(dotenv=dotenv)
                self.assertRejectedBeforePull(code, out, calls)

    def test_unpinned_env_overrides_pinned_dotenv_and_is_rejected(self):
        dotenv = f"POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE={VALID_IMAGE}\n"
        for label, runner in (("install.sh", self.run_install_docker), ("update.sh", self.run_update_docker)):
            with self.subTest(script=label):
                code, out, calls = runner(env_image="ghcr.io/elysia20220909/liminwall:latest", dotenv=dotenv)
                self.assertRejectedBeforePull(code, out, calls)

    def test_pinned_env_proceeds_to_pull(self):
        good_images = [
            VALID_IMAGE,
            f"ghcr.io/org/liminwall:v1.2.3@sha256:{VALID_DIGEST}",
        ]
        for image in good_images:
            with self.subTest(script="install.sh", image=image):
                code, out, calls = self.run_install_docker(env_image=image, dotenv="POSTGRES_PASSWORD=x\n")
                self.assertPulled(code, out, calls)
            with self.subTest(script="update.sh", image=image):
                code, out, calls = self.run_update_docker(env_image=image, dotenv="POSTGRES_PASSWORD=x\n")
                self.assertPulled(code, out, calls)

    def test_pinned_dotenv_proceeds_to_pull(self):
        good_dotenvs = [
            f"POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE={VALID_IMAGE}\n",
            f'POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE="{VALID_IMAGE}"\n',
            f"POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE='{VALID_IMAGE}'\r\n",
            f"POSTGRES_PASSWORD=x\nLIMINWALL_IMAGE=  \"{VALID_IMAGE}\"  \n",
        ]
        for dotenv in good_dotenvs:
            with self.subTest(script="install.sh", dotenv=dotenv):
                code, out, calls = self.run_install_docker(dotenv=dotenv)
                self.assertPulled(code, out, calls)
            with self.subTest(script="update.sh", dotenv=dotenv):
                code, out, calls = self.run_update_docker(dotenv=dotenv)
                self.assertPulled(code, out, calls)


if __name__ == "__main__":
    unittest.main()
