"""Verify one fixed page in a running liminwall Compose runner, without starting an agent.

Usage: python scripts/dev/verify-local-page.py RUNNER [--wsl DISTRIBUTION]
Requires Docker, the project's cached Go toolchain/modules and the runner's Chromium.
"""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]


def output(*args, timeout=20):
    return subprocess.check_output(args, cwd=ROOT, text=True, timeout=timeout).strip()


def build(binary, arch, distro):
    variables = ["CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch, "GOPROXY=off"]
    cmd = ["go", "test", "-tags", "localpagecheck", "-c", "./internal/containment/traffic", "-o"]
    if distro:
        wsl = ["wsl", "-d", distro]
        target = output(*wsl, "--exec", "wslpath", "-a", "-u", str(binary))
        subprocess.run([*wsl, "--cd", str(ROOT), "--exec", "env", *variables,
                        *cmd, target], check=True, timeout=300)
    else:
        env = dict(os.environ, **dict(v.split("=", 1) for v in variables))
        subprocess.run([*cmd, str(binary)], cwd=ROOT, env=env, check=True, timeout=300)


def verify(runner, distro):
    def inspect(field):
        return output("docker", "container", "inspect", "--format", field, runner)

    if inspect('{{index .Config.Labels "com.docker.compose.service"}}') != "runner" or inspect("{{.State.Running}}") != "true":
        raise SystemExit("select a running liminwall Compose runner")
    runner = inspect("{{.Id}}")
    nets = json.loads(inspect("{{json .NetworkSettings.Networks}}"))
    if len(nets) != 1:
        raise SystemExit("expected the runner on one internal Docker network")
    net, endpoint = next(iter(nets.items()))
    if output("docker", "network", "inspect", "-f", "{{.Internal}}", net) != "true":
        raise SystemExit("runner network is not internal")
    runner_ip = str(ipaddress.IPv4Address(endpoint["IPAddress"]))
    image = inspect("{{.Image}}")
    arch = output("docker", "image", "inspect", "-f", "{{.Architecture}}", image)
    browser = (ROOT / "scripts/dev/local-page-browser.cjs").read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="liminwall-local-page-") as tmp:
        binary = Path(tmp) / "local-page.test"
        build(binary, arch, distro)
        fixture = output(
            "docker", "create", "--pull=never", "--network", net,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=1000:1000", "--tmpfs", "/tmp:rw,nosuid,nodev,exec,mode=1777",
            "--add-host", "liminwall-local-page.invalid:127.0.0.1",
            "--env", "LIMINWALL_VERIFY_RUNNER_IP=" + runner_ip,
            "--entrypoint", "/bin/sh", image, "-ec",
            'i=0; while [ ! -x /tmp/fixture ] && [ $i -lt 600 ]; do i=$((i+1)); sleep .1; done; '
            'exec /tmp/fixture -test.run="^TestLocalPageProxyFixture$" -test.timeout=80s',
            timeout=60,
        )
        try:
            output("docker", "start", fixture)
            with binary.open("rb") as compiled:
                subprocess.run(["docker", "exec", "-i", fixture, "sh", "-ec",
                                "umask 077; cat >/tmp/upload; chmod 500 /tmp/upload; mv /tmp/upload /tmp/fixture"],
                               stdin=compiled, check=True, timeout=50)
            ports = json.loads(output("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", fixture))
            proxy_ip = str(ipaddress.IPv4Address(ports[net]["IPAddress"]))
            # Keep the per-run credential on a pipe from private tmpfs to browser stdin.
            ready = "i=0; while [ ! -f /tmp/session.json ] && [ $i -lt 80 ]; do i=$((i+1)); sleep .1; done; cat /tmp/session.json"
            with subprocess.Popen(["docker", "exec", fixture, "sh", "-c", ready], stdout=subprocess.PIPE) as session:
                try:
                    result = subprocess.run(["docker", "exec", "-i", runner, "timeout", "-k", "3s", "35s",
                                             "node", "-e", browser, proxy_ip], stdin=session.stdout, timeout=50)
                    if result.returncode:
                        raise RuntimeError(f"runner browser exited with status {result.returncode}")
                finally:
                    session.stdout.close()
                    if session.poll() is None:
                        session.wait(timeout=12)
                if session.returncode:
                    raise RuntimeError("fixture configuration unavailable")
            output("docker", "exec", fixture, "touch", "/tmp/browser-done")
            if output("docker", "wait", fixture) != "0":
                raise RuntimeError("proxy or origin observations did not match")
        finally:
            try:
                subprocess.run(["docker", "logs", fixture], check=True, timeout=10)
            finally:
                output("docker", "rm", "-f", "-v", fixture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", help="existing Compose runner container")
    parser.add_argument("--wsl", help="build with Go in this WSL distribution")
    args = parser.parse_args()
    verify(args.runner, args.wsl)
