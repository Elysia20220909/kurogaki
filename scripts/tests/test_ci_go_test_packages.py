"""scripts/ci-go-test-packages.sh（CI の go ジョブのテストの手順）を、偽の go・createdb・dropdb で確かめる。

並べて動かすようにする前の手順（main b9d6105 の ci.yml にあったループ）を OLD_LOOP にそのまま写し、
同じ入力に対して、どのパッケージを・どの DSN で・どの引数でテストし、どの DB を作って消し、
何で終わるかが一致することを、決まった種の乱数で作った多数の入力で比べる。
並べて動くこと（同時に LIMINWALL_TEST_JOBS 個まで）は、時間ではなく、偽の go test が同時に
いくつ動いていたかで確かめる。標準ライブラリと sh だけを使い、PostgreSQL もネットワークも使わない。
実行: `python3 -m unittest discover -s scripts/tests -p test_ci_go_test_packages.py -v`
"""
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "ci-go-test-packages.sh"
FAILED_PREFIX = "テストが失敗したパッケージ: "

# 並べる前の手順。main b9d6105 の .github/workflows/ci.yml の「Test each package on its own database」
# の run をそのまま写した。GitHub Actions は run を `bash --noprofile --norc -eo pipefail` で動かす。
OLD_LOOP = r"""
failed=()
for pkg in $(go list ./...); do
  db="ci_$(printf '%s' "$pkg" | sha256sum | cut -c1-16)"
  createdb "$db"
  dsn="postgres://liminwall@localhost:5432/${db}?sslmode=disable"
  if ! LIMINWALL_PG_DSN="$dsn" LIMINWALL_AUTH_TEST_PG_DSN="$dsn" go test -count=1 -timeout 10m "$pkg"; then
    failed+=("$pkg")
  fi
  dropdb "$db"
done
if [ ${#failed[@]} -gt 0 ]; then
  printf 'テストが失敗したパッケージ: %s\n' "${failed[@]}" >&2
  exit 1
fi
"""

# 偽の go。`go list ./...` は pkgs の中身を返す。`go test` は、呼ばれた引数と DSN、
# その時点で DB が作られていたかを calls に 1 行で書き、fail に名前があるパッケージで落ちる。
# FAKE_BARRIER=N のときは、N 個の go test が同時に動くまで待つ（約 5 秒で諦めて記録する）。
# FAKE_HOLD=秒 のときは、その間だけ動いているものとして印を置き、前後で同時に動いている数を記録する。
FAKE_GO = r"""
state=$FAKE_STATE
case "$1" in
list)
  [ -e "$state/list-fails" ] && { echo 'go: 一覧の失敗' >&2; exit 1; }
  cat "$state/pkgs"
  ;;
test)
  for pkg; do :; done
  db=${LIMINWALL_PG_DSN##*/}
  db=${db%%\?*}
  if [ -e "$state/dbs/$db" ]; then have=yes; else have=no; fi
  printf 'test\t%s\t%s\t%s\t%s\t%s\n' "$pkg" "$LIMINWALL_PG_DSN" "$LIMINWALL_AUTH_TEST_PG_DSN" "$*" "$have" >> "$state/calls"
  if [ -n "${FAKE_BARRIER:-}" ]; then
    : > "$state/running/$db"
    i=0
    while [ ! -e "$state/reached" ]; do
      n=$(ls "$state/running" | wc -l)
      echo "$n" >> "$state/seen"
      if [ "$n" -ge "$FAKE_BARRIER" ]; then : > "$state/reached"; break; fi
      i=$((i + 1))
      if [ "$i" -ge 50 ]; then echo "$pkg" >> "$state/barrier-timeout"; break; fi
      sleep 0.1
    done
    echo "$(ls "$state/running" | wc -l)" >> "$state/seen"
    rm -f "$state/running/$db"
  fi
  if [ -n "${FAKE_HOLD:-}" ]; then
    : > "$state/running/$db"
    echo "$(ls "$state/running" | wc -l)" >> "$state/seen"
    sleep "$FAKE_HOLD"
    echo "$(ls "$state/running" | wc -l)" >> "$state/seen"
    rm -f "$state/running/$db"
  fi
  if grep -qxF "$pkg" "$state/fail"; then
    printf -- '--- FAIL: TestFake\nFAIL\t%s\t0.01s\n' "$pkg"
    exit 1
  fi
  printf 'ok  \t%s\t0.01s\n' "$pkg"
  ;;
*) echo "偽の go: 想定していない呼び出し: $*" >&2; exit 2 ;;
esac
"""

FAKE_CREATEDB = r"""
state=$FAKE_STATE
printf 'createdb\t%s\n' "$1" >> "$state/db-calls"
[ -e "$state/createdb-fails" ] && { echo 'createdb: 失敗' >&2; exit 1; }
[ -e "$state/dbs/$1" ] && { echo "createdb: $1 は既にある" >&2; exit 1; }
: > "$state/dbs/$1"
"""

FAKE_DROPDB = r"""
state=$FAKE_STATE
printf 'dropdb\t%s\n' "$1" >> "$state/db-calls"
[ -e "$state/dbs/$1" ] || { echo "dropdb: $1 がない" >&2; exit 1; }
rm -f "$state/dbs/$1"
"""


def find_command(name):
    # Windows では、PATH より先に System32 の bash.exe（WSL）を探すことがある。
    # PATH だけを順に探す shutil.which で、Git Bash などを明示して使う。
    found = shutil.which(name)
    if found is None:
        raise AssertionError(f"{name} が見つかりません")
    return found


class Run:
    """偽の道具を置いた 1 回分の実行。"""

    def __init__(self, testcase, pkgs, fail=(), jobs=None, barrier=None, hold=None, flags=()):
        temp = tempfile.TemporaryDirectory(prefix="liminwall-ci-go-test-")
        testcase.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.state = base / "state"
        fakebin = base / "bin"
        for d in (self.state, self.state / "dbs", self.state / "running", fakebin):
            d.mkdir()
        for name in ("calls", "db-calls", "seen"):
            (self.state / name).write_bytes(b"")
        (self.state / "pkgs").write_text("".join(p + "\n" for p in pkgs), encoding="utf-8", newline="\n")
        (self.state / "fail").write_text("".join(p + "\n" for p in fail), encoding="utf-8", newline="\n")
        for flag in flags:
            (self.state / flag).write_bytes(b"")
        for name, body in (("go", FAKE_GO), ("createdb", FAKE_CREATEDB), ("dropdb", FAKE_DROPDB)):
            target = fakebin / name
            with open(target, "w", encoding="utf-8", newline="\n") as f:
                f.write("#!/bin/sh\n" + body)
            target.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": str(fakebin) + os.pathsep + os.environ.get("PATH", ""),
            "FAKE_STATE": self.state.as_posix(),
        }
        if jobs is not None:
            self.env["LIMINWALL_TEST_JOBS"] = str(jobs)
        if barrier is not None:
            self.env["FAKE_BARRIER"] = str(barrier)
        if hold is not None:
            self.env["FAKE_HOLD"] = str(hold)

    def run(self, argv):
        result = subprocess.run(argv, cwd=ROOT, env=self.env, capture_output=True, timeout=300)
        self.code = result.returncode
        self.stdout = result.stdout.decode("utf-8", "replace")
        self.stderr = result.stderr.decode("utf-8", "replace")
        return self

    def lines(self, name):
        return (self.state / name).read_text(encoding="utf-8").splitlines()

    def test_calls(self):
        """go test の呼び出し（パッケージ・DSN・引数・DB があったか）。並べると順は決まらないので並べ替える。"""
        return sorted(self.lines("calls"))

    def failed_lines(self):
        return [line for line in self.stderr.splitlines() if line.startswith(FAILED_PREFIX)]

    def summary(self):
        return f"code={self.code}\nstdout:\n{self.stdout}\nstderr:\n{self.stderr}"


def run_old(testcase, pkgs, **kw):
    return Run(testcase, pkgs, **kw).run([find_command("bash"), "--noprofile", "--norc", "-eo", "pipefail", "-c", OLD_LOOP])


def run_new(testcase, pkgs, **kw):
    return Run(testcase, pkgs, **kw).run([find_command("sh"), str(SCRIPT)])


def random_case(rng):
    """パッケージの一覧と、落とすパッケージと、同時に動かす数を作る。server と db も混ぜる。"""
    names = ["server", "db", "agent", "traffic", "cmd/liminwall", "locale/localetest", "a", "b/c", "dbx", "server2"]
    count = rng.randint(1, min(6, len(names)))
    pkgs = ["example.com/m/" + n for n in rng.sample(names, count)]
    fail = [p for p in pkgs if rng.random() < 0.3]
    return pkgs, fail, rng.randint(1, 4)


class SameAsOldLoopTests(unittest.TestCase):
    """並べる前のループと、外から見える結果が同じであること。"""

    def assert_same(self, old, new):
        detail = f"\n--- 前\n{old.summary()}\n--- 後\n{new.summary()}"
        self.assertEqual(new.code, old.code, detail)
        self.assertEqual(new.test_calls(), old.test_calls(), detail)
        # どの go test も、自分の DB が作られたあとに呼ばれている。
        self.assertTrue(all(c.endswith("\tyes") for c in new.test_calls()), detail)
        self.assertEqual(sorted(new.lines("db-calls")), sorted(old.lines("db-calls")), detail)
        self.assertEqual(list((new.state / "dbs").iterdir()), [], "DB が消えずに残っている" + detail)
        self.assertEqual(new.failed_lines(), old.failed_lines(), detail)
        # 偽の go test の出力（ok と FAIL の行）が、どれも表示されている。
        for line in old.stdout.splitlines():
            self.assertIn(line, new.stdout.splitlines(), detail)

    def test_random_inputs_match_old_loop(self):
        cases = int(os.environ.get("LIMINWALL_TEST_PROPERTY_CASES", "25"))
        for seed in range(cases):
            pkgs, fail, jobs = random_case(random.Random(seed))
            with self.subTest(seed=seed, pkgs=pkgs, fail=fail, jobs=jobs):
                old = run_old(self, pkgs, fail=fail)
                new = run_new(self, pkgs, fail=fail, jobs=jobs)
                self.assert_same(old, new)

    def test_all_failing_packages_are_listed_after_running_everything(self):
        pkgs = ["example.com/m/a", "example.com/m/server", "example.com/m/b"]
        fail = ["example.com/m/a", "example.com/m/b"]
        new = run_new(self, pkgs, fail=fail, jobs=2)
        self.assertEqual(new.code, 1, new.summary())
        self.assertEqual(len(new.test_calls()), 3, new.summary())
        self.assertEqual(new.failed_lines(), [FAILED_PREFIX + p for p in fail], new.summary())
        self.assert_same(run_old(self, pkgs, fail=fail), new)


class FailureTests(unittest.TestCase):
    def test_createdb_failure_fails_the_step(self):
        new = run_new(self, ["example.com/m/a"], jobs=1, flags=("createdb-fails",))
        self.assertEqual(new.code, 1, new.summary())
        self.assertEqual(new.failed_lines(), [FAILED_PREFIX + "example.com/m/a"], new.summary())
        self.assertEqual(new.test_calls(), [], new.summary())

    def test_go_list_failure_fails_the_step(self):
        # 前のループは `for pkg in $(go list ./...)` で、一覧の失敗を見落として 0 で終わっていた。
        # 新しい手順は、何もテストせずに通ることがないよう、0 以外で終わる。
        new = run_new(self, ["example.com/m/a"], jobs=1, flags=("list-fails",))
        self.assertNotEqual(new.code, 0, new.summary())
        self.assertEqual(new.test_calls(), [], new.summary())


class ParallelTests(unittest.TestCase):
    """性能の回帰の試験：パッケージを同時に LIMINWALL_TEST_JOBS 個まで動かし、それを超えない。"""

    def test_runs_jobs_packages_at_the_same_time(self):
        pkgs = [f"example.com/m/p{i}" for i in range(6)]
        new = run_new(self, pkgs, jobs=3, barrier=3)
        self.assertEqual(new.code, 0, new.summary())
        self.assertFalse((new.state / "barrier-timeout").exists(),
                         "go test が同時に 3 個動かなかった（順に動いている）\n" + new.summary())
        seen = [int(n) for n in new.lines("seen")]
        self.assertEqual(max(seen), 3, new.summary())

    def test_never_exceeds_jobs(self):
        pkgs = [f"example.com/m/p{i}" for i in range(5)]
        new = run_new(self, pkgs, jobs=2, hold=0.3)
        seen = [int(n) for n in new.lines("seen")]
        self.assertLessEqual(max(seen), 2, new.summary())
        self.assertEqual(new.code, 0, new.summary())

    def test_server_and_db_start_first(self):
        pkgs = ["example.com/m/a", "example.com/m/db", "example.com/m/b", "example.com/m/server"]
        new = run_new(self, pkgs, jobs=1)
        order = [line.split("\t")[1] for line in new.lines("calls")]
        self.assertEqual(order, ["example.com/m/db", "example.com/m/server", "example.com/m/a", "example.com/m/b"])
        # 表示は、go list の順に戻す。
        shown = [line.split("\t")[1] for line in new.stdout.splitlines() if line.startswith("ok  \t")]
        self.assertEqual(shown, pkgs, new.summary())


if __name__ == "__main__":
    unittest.main()
