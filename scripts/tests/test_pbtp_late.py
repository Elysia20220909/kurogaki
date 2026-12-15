"""Property-based tests for bugs-late partial #205 (install.sh ensure_docker, compose Dockerfiles).

The existing tests (test_install_sh.py, test_compose_dockerfiles.py) check fixed examples. These
add the "any uname -s string" and "any build-block spelling" properties. Standard library and bash
only; no network, no docker (a fake docker on PATH records its calls and always fails).
"""
import importlib.util
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = ROOT / "install.sh"
DESKTOP = "https://www.docker.com/products/docker-desktop/"
ENGINE = "https://docs.docker.com/engine/install/"


def find_bash():
    bash = shutil.which("bash")
    if bash is None:
        raise AssertionError("bash not found")
    if os.name == "nt" and "system32" in bash.lower():
        raise AssertionError(f"refusing WSL bash: {bash}")
    return bash


def bash_for_fake_commands():
    """The bash to run with fake commands first on PATH, and the PATH entries it needs.

    Git for Windows' bin/bash.exe is a launcher that puts /usr/bin in front of PATH, so a fake
    `uname` would lose to the real one (a fake `docker` still wins: /usr/bin has none). Its
    usr/bin/bash.exe keeps PATH as given; /usr/bin then goes after the fakes.
    """
    bash = Path(find_bash())
    if os.name == "nt":
        inner = bash.parent.parent / "usr" / "bin" / "bash.exe"
        if bash.parent.name.lower() == "bin" and inner.is_file():
            return str(inner), [str(inner.parent)]
    return str(bash), []


class PBTP205EnsureDockerTests(unittest.TestCase):
    """#205 (1): for any `uname -s` string, install.sh stops with exit 1 at the docker check and
    calls docker only for `compose version`. Strings starting with MINGW, MSYS or CYGWIN get the
    Windows Docker Desktop guidance, exactly "Darwin" gets the macOS one, anything else (Linux,
    lower case, the words in the middle) gets the Docker Engine guidance."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="liminwall-pbtp205-")
        self.addCleanup(temp.cleanup)
        self.fakebin = Path(temp.name)
        self.log = self.fakebin / "docker-calls.log"
        for name, body in (
            ("uname", 'printf \'%s\\n\' "$LIMINWALL_TEST_UNAME"\n'),
            ("docker", 'printf \'%s\\n\' "$*" >> "$LIMINWALL_TEST_DOCKER_LOG"\nexit 3\n'),
        ):
            path = self.fakebin / name
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/sh\n" + body)
            path.chmod(0o755)

    def run_install(self, uname):
        self.log.unlink(missing_ok=True)
        bash, extra = bash_for_fake_commands()
        path = os.pathsep.join([str(self.fakebin), *extra, os.environ.get("PATH", "")])
        p = subprocess.run(
            [bash, str(INSTALL_SH)],
            input=b"2\n2\n",
            env={**os.environ, "PATH": path,
                 "LIMINWALL_TEST_UNAME": uname, "LIMINWALL_TEST_DOCKER_LOG": str(self.log)},
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
        )
        calls = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        return p.returncode, p.stdout.decode("utf-8", "replace"), calls

    def test_any_uname(self):
        rng = random.Random(20501)
        suffix_chars = "_-.0123456789NTabcXYZ"

        def suffix():
            return "".join(rng.choice(suffix_chars) for _ in range(rng.randint(0, 16)))

        unames = []
        for _ in range(6):
            unames.append((rng.choice(["MINGW", "MSYS", "CYGWIN"]) + suffix(), "windows"))
        unames += [("Darwin", "macos")]
        others = ["Linux", "FreeBSD", "SunOS", "mingw64_nt", "msys", "Cygwin_NT", "xMINGW64", "Linux-MSYS",
                  "Darwin-x", " Darwin", "darwin", "", "GNU", "AIX"]
        for u in rng.sample(others, 7):
            unames.append((u, "engine"))
        rng.shuffle(unames)

        for uname, want in unames:
            with self.subTest(uname=uname):
                code, out, calls = self.run_install(uname)
                self.assertEqual(code, 1, out)
                self.assertEqual(calls, ["compose version"], out)
                if want == "windows":
                    self.assertIn("Windows では Docker Desktop", out)
                    self.assertIn(DESKTOP, out)
                    self.assertNotIn(ENGINE, out)
                elif want == "macos":
                    self.assertIn("macOS では Docker Desktop", out)
                    self.assertNotIn(ENGINE, out)
                else:
                    self.assertIn(ENGINE, out)
                    self.assertNotIn(DESKTOP, out)


class PBTP205ComposeParserTests(unittest.TestCase):
    """#205 (2) rests on test_compose_dockerfiles.build_references reading every build block of
    the root docker-compose*.yml. For any spelling of a build block (short form, long form,
    quotes, trailing comments, blank and comment lines inside, any indentation, keys in any order,
    a missing context or dockerfile), it returns exactly the (context, dockerfile) pairs written."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("_pbtp_compose", ROOT / "scripts/tests/test_compose_dockerfiles.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_any_build_block_spelling(self):
        rng = random.Random(20502)
        names = [".", "./web", "docker/runner", ".local-runtime/range", "svc_1"]
        files = ["Dockerfile", "Dockerfile.local", "docker/Dockerfile.runner", "Dockerfile.bench"]

        def quote(v):
            return rng.choice([v, f'"{v}"', f"'{v}'"])

        def comment():
            return rng.choice(["", "  # note", " # x: y"])

        with tempfile.TemporaryDirectory(prefix="liminwall-pbtp205-yml-") as td:
            for trial in range(150):
                ind = " " * rng.choice([2, 4])
                lines = ["# header", "services:"]
                want = []
                for n in range(rng.randint(1, 4)):
                    lines.append(f"{ind}svc{n}:")
                    lines.append(f"{ind * 2}image: example/{n}")
                    ctx, df = rng.choice(names), rng.choice(files)
                    form = rng.randrange(4)
                    if form == 0:  # short form
                        lines.append(f"{ind * 2}build: {quote(ctx)}{comment()}")
                        want.append((ctx, "Dockerfile"))
                        continue
                    lines.append(f"{ind * 2}build:{comment()}")
                    body = []
                    if form in (1, 3):
                        body.append(f"{ind * 3}context: {quote(ctx)}{comment()}")
                    if form in (1, 2):
                        body.append(f"{ind * 3}dockerfile: {quote(df)}{comment()}")
                    if rng.random() < 0.5:
                        body.append(f"{ind * 3}args:")
                        body.append(f"{ind * 4}FOO: bar")
                    rng.shuffle(body) if form == 1 and rng.random() < 0.5 and not any("args" in b for b in body) else None
                    if rng.random() < 0.4:
                        body.insert(rng.randrange(len(body) + 1), "")
                    if rng.random() < 0.4:
                        body.insert(rng.randrange(len(body) + 1), f"{ind * 3}# inner comment")
                    lines += body
                    want.append((ctx if form in (1, 3) else ".", df if form in (1, 2) else "Dockerfile"))
                    lines.append(f"{ind * 2}ports:")
                    lines.append(f'{ind * 3}- "8080:8080"')
                path = Path(td) / f"docker-compose.t{trial}.yml"
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                self.assertEqual(self.mod.build_references(path), want, "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
