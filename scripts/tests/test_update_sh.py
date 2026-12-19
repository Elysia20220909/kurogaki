"""update.sh の carry_jwt_key（jwt.key を鍵のボリュームへ引き継ぐ）の試験。

本物の docker は呼ばない。PATH の先頭に偽の docker を置き、コンテナの /app と
鍵のボリューム（liminwall-keys）を一時フォルダーで表す。鍵のボリュームへ書く側の
シェル（`docker compose run ... sh -c`）は、パスを一時フォルダーへ置き換えて、
この機械の sh でそのまま動かす。標準ライブラリだけを使い、ネットワークには接続しない。
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
UPDATE_SH = ROOT / "update.sh"
RFC_0006 = ROOT / "docs" / "rfcs" / "0006-secrets-at-rest.md"
KEY = b"fake-key-for-tests\n"  # 試験用の偽の鍵。末尾の改行も、そのまま写すこと。

# 偽の docker。呼ばれた引数を calls に残す。知らない呼び出しは 99 で失敗する。
FAKE_DOCKER = textwrap.dedent(r"""
    #!/usr/bin/env bash
    set -u
    S="$FAKE_DOCKER_STATE"
    printf '%s\n' "$*" >> "$S/calls"
    flag(){ [ -e "$S/flags/$1" ]; }
    # コンテナの中のパスを、一時フォルダーのパスへ。
    map(){
      case "$1" in
        /app/keys|/app/keys/*)
          if flag mounts_keys; then printf '%s' "$S/volume${1#/app/keys}"; else printf '%s' "$S/container${1#/app}"; fi ;;
        /app|/app/*) printf '%s' "$S/container${1#/app}" ;;
        *) printf '%s' "$1" ;;
      esac
    }
    half(){ local n; n=$(wc -c < "$1"); head -c $(( n / 2 )) "$1"; }

    if [ "${1:-}" = compose ]; then
      shift
      sub="${1:-}"; shift
      case "$sub" in
        ps)
          all=0
          for a in "$@"; do case "$a" in -a|--all|-aq|-qa) all=1 ;; esac; done
          flag ps_fails && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
          flag exists || exit 0
          if [ "$all" = 1 ] || flag running; then
            echo fakecid
            flag two_containers && echo othercid
          fi
          exit 0 ;;
        exec)
          [ "${1:-}" = -T ] && shift
          [ "${1:-}" = liminwall ] || exit 99
          shift
          flag running || { echo "service \"liminwall\" is not running" >&2; exit 1; }
          cmd=("$1"); shift
          for a in "$@"; do cmd+=("$(map "$a")"); done
          if [ "${cmd[0]}" = cat ] && flag send_partial; then half "${cmd[1]}"; exit 1; fi
          exec "${cmd[@]}" ;;
        run)
          script=""; args=()
          while [ $# -gt 0 ]; do
            case "$1" in
              -c) script="$2"; shift 2; args=("$@"); break ;;
              *) shift ;;
            esac
          done
          [ -n "$script" ] || exit 99
          mkdir -p "$S/volume"
          script="${script//\/app\/keys/$S/volume}"
          if [ -e "$S/flags/run_keep_bytes" ]; then
            head -c "$(cat "$S/flags/run_keep_bytes")" | sh -c "$script" "${args[@]}"
          else
            sh -c "$script" "${args[@]}"
          fi
          exit $? ;;
      esac
      exit 99
    fi

    case "${1:-}" in
      inspect)
        flag exists || { echo "No such object" >&2; exit 1; }
        flag inspect_fails && { echo "Error response from daemon: failed" >&2; exit 1; }
        printf '/app/data\n/app/skills\n'
        flag mounts_keys && printf '/app/keys\n'
        # マウントの多いコンテナ。一覧（約 220 kB）は、パイプのバッファー（多くは 64 KiB）に収まらない。
        if flag many_mounts; then
          i=0
          while [ "$i" -lt 10000 ]; do printf '/mnt/volume-%05d/data\n' "$i"; i=$((i + 1)); done
        fi
        exit 0 ;;
      cp)
        shift
        [ "${1:-}" = -L ] && shift
        src="$1"
        case "$src" in fakecid:*) ;; *) exit 99 ;; esac
        flag exists || { echo "No such container" >&2; exit 1; }
        flag cp_fails && { echo "Error response from daemon: failed" >&2; exit 1; }
        p="$(map "${src#fakecid:}")"
        [ -f "$p" ] || { echo "Could not find the file ${src#fakecid:} in container fakecid" >&2; exit 1; }
        if flag send_partial; then
          tar -C "$(dirname "$p")" -cf "$S/archive.tar" "$(basename "$p")"
          half "$S/archive.tar"
          exit 1
        fi
        exec tar -C "$(dirname "$p")" -cf - "$(basename "$p")" ;;
    esac
    exit 99
""").lstrip()


def find_bash():
    bash = shutil.which("bash")
    if bash is None:
        raise RuntimeError("bash が見つかりません")
    # Windows の System32 の bash は WSL を起動する。この試験では使わない。
    if os.name == "nt" and "system32" in bash.lower():
        raise RuntimeError(f"WSL の bash は使いません: {bash}")
    return bash


class CarryJWTKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="liminwall-update-sh-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.state = root / "state"
        self.container = self.state / "container"
        self.volume = self.state / "volume"
        self.flags = self.state / "flags"
        for d in (self.container, self.volume, self.flags):
            d.mkdir(parents=True)
        bindir = root / "bin"
        bindir.mkdir()
        fake = bindir / "docker"
        fake.write_bytes(FAKE_DOCKER.encode())
        fake.chmod(0o755)
        self.bindir = bindir
        self.workdir = root / "work"
        self.workdir.mkdir()

    def set_flag(self, name, value=""):
        (self.flags / name).write_text(value)

    def container_with_key(self, *, running, key=KEY):
        self.set_flag("exists")
        if running:
            self.set_flag("running")
        (self.container / "jwt.key").write_bytes(key)

    def carry(self):
        env = dict(os.environ)
        env["PATH"] = str(self.bindir) + os.pathsep + env.get("PATH", "")
        env["FAKE_DOCKER_STATE"] = self.state.as_posix()
        return subprocess.run(
            [find_bash(), "-c", 'source "$1"; carry_jwt_key', "bash", UPDATE_SH.as_posix()],
            cwd=self.workdir, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=60,
        )

    def calls(self):
        path = self.state / "calls"
        return path.read_text() if path.exists() else ""

    def assertNoKeyInVolume(self, result):
        self.assertFalse((self.volume / "jwt.key").exists(),
                         f"jwt.key was written to the volume\n{result.stderr.decode(errors='replace')}")

    def test_update_sh_parses(self):
        result = subprocess.run([find_bash(), "-n", UPDATE_SH.as_posix()], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_carries_the_key_out_of_a_stopped_container(self):
        # 止まっている（クラッシュループ中を含む）コンテナの書き込み層にも、鍵は残っている。
        self.container_with_key(running=False)
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)
        self.assertFalse((self.volume / "jwt.key.tmp").exists())

    def test_carries_the_key_out_of_a_running_container(self):
        self.container_with_key(running=True)
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)

    def test_a_key_with_nul_bytes_is_carried_unchanged(self):
        # 手で作ったバイナリの鍵。bash の変数は NUL を持てないので、そのまま入れると NUL が消える。
        for running in (False, True):
            with self.subTest(running=running):
                self.setUp()
                key = b"fake\x00key\x00\xff\n"
                self.container_with_key(running=running, key=key)
                result = self.carry()
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                self.assertEqual((self.volume / "jwt.key").read_bytes(), key)

    def test_stops_when_the_key_cannot_be_taken_out(self):
        # コンテナはあるのに鍵を取り出せない。暗号化した API キーがありうるので、作り直させない。
        for running in (False, True):
            with self.subTest(running=running):
                self.setUp()
                self.container_with_key(running=running)
                self.set_flag("cp_fails")
                (self.container / "jwt.key").unlink()
                result = self.carry()
                self.assertNotEqual(result.returncode, 0)
                self.assertNoKeyInVolume(result)

    def test_does_nothing_when_the_container_already_uses_the_key_volume(self):
        self.set_flag("exists")
        self.set_flag("mounts_keys")
        (self.volume / "jwt.key").write_bytes(KEY)
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)
        self.assertNotIn("compose run", self.calls())

    def test_a_long_mount_list_still_shows_the_key_volume(self):
        # 一覧がパイプのバッファーに収まらないと、`printf ... | grep -q` は pipefail のもとで、
        # 一致しても失敗を返す（grep が先に終わり、書き終えていない printf が SIGPIPE で落ちる）。
        # 見落とすと、ボリュームにある鍵をコンテナから取り出そうとして止まる。
        self.set_flag("exists")
        self.set_flag("mounts_keys")
        self.set_flag("many_mounts")
        (self.volume / "jwt.key").write_bytes(KEY)
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)
        later = [line for line in self.calls().splitlines() if line.startswith(("cp", "compose run"))]
        self.assertEqual(later, [], "carry_jwt_key did not see the key volume in a long mount list")

    def test_does_nothing_without_a_container(self):
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertNoKeyInVolume(result)
        self.assertNotIn("compose run", self.calls())

    def test_a_send_that_fails_halfway_leaves_no_key(self):
        # 送り側が途中で失敗し、鍵の一部だけが流れた。それを jwt.key にしない。
        for running in (False, True):
            with self.subTest(running=running):
                self.setUp()
                self.container_with_key(running=running)
                self.set_flag("send_partial")
                result = self.carry()
                self.assertNotEqual(result.returncode, 0)
                self.assertNoKeyInVolume(result)

    def test_a_key_cut_short_on_the_way_is_not_moved_into_place(self):
        # 受け側に届いたのが一部だけ（送り側は成功したと思っている）。長さが合わないので mv しない。
        self.container_with_key(running=True)
        self.set_flag("run_keep_bytes", "10")
        result = self.carry()
        self.assertNotEqual(result.returncode, 0)
        self.assertNoKeyInVolume(result)
        self.assertFalse((self.volume / "jwt.key.tmp").exists(), "the partial key was left in the volume")

    def test_the_same_key_already_in_the_volume_is_kept(self):
        self.container_with_key(running=False)
        (self.volume / "jwt.key").write_bytes(KEY)
        result = self.carry()
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)

    def test_a_different_key_in_the_volume_stops_and_is_not_overwritten(self):
        self.container_with_key(running=True)
        other = b"other-fake-key"
        (self.volume / "jwt.key").write_bytes(other)
        result = self.carry()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.volume / "jwt.key").read_bytes(), other)

    def test_an_empty_key_is_not_carried(self):
        self.container_with_key(running=False, key=b"")
        result = self.carry()
        self.assertNotEqual(result.returncode, 0)
        self.assertNoKeyInVolume(result)

    def test_stops_when_the_containers_cannot_be_listed(self):
        # docker compose ps の失敗を「コンテナなし」と読み替えると、鍵を引き継がずに作り直してしまう。
        for running in (False, True):
            with self.subTest(running=running):
                self.setUp()
                self.container_with_key(running=running)
                self.set_flag("ps_fails")
                result = self.carry()
                self.assertNotEqual(result.returncode, 0)
                self.assertNoKeyInVolume(result)
                self.assertNotIn("compose run", self.calls())

    def test_stops_when_the_container_cannot_be_inspected(self):
        # コンテナはあるのに、鍵のボリュームを使っているか調べられない。引き継ぎ済みとは見なさない。
        for running in (False, True):
            with self.subTest(running=running):
                self.setUp()
                self.container_with_key(running=running)
                self.set_flag("inspect_fails")
                result = self.carry()
                self.assertNotEqual(result.returncode, 0)
                self.assertNoKeyInVolume(result)
                self.assertNotIn("compose run", self.calls())

    def test_stops_when_there_are_several_containers(self):
        # どのコンテナの鍵を引き継ぐか決められない。調べる前に止まる。
        self.container_with_key(running=True)
        self.set_flag("two_containers")
        result = self.carry()
        self.assertNotEqual(result.returncode, 0)
        self.assertNoKeyInVolume(result)
        later = [line for line in self.calls().splitlines() if line.startswith(("inspect", "cp", "compose run"))]
        self.assertEqual(later, [], "carry_jwt_key went on with several containers")


class JWTKeyPutTests(unittest.TestCase):
    """鍵のボリュームの側で鍵を受け取るシェル（JWT_KEY_PUT）を、そのまま動かす。

    RFC 0006 の手のコマンドでは、取り出しに失敗すると、空の入力と長さ 0 が届く。
    carry_jwt_key は空の鍵を送る前に止まるが、受け側も空の鍵を置かないこと。
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="liminwall-update-sh-put-")
        self.addCleanup(self.temp.cleanup)
        self.volume = Path(self.temp.name) / "volume"
        self.volume.mkdir()

    def put_script(self):
        result = subprocess.run(
            [find_bash(), "-c", 'source "$1"; printf %s "${JWT_KEY_PUT:-}"', "bash", UPDATE_SH.as_posix()],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        script = result.stdout.decode()
        self.assertIn("/app/keys/jwt.key", script, "JWT_KEY_PUT is not defined in update.sh")
        return script

    def put(self, data, length):
        script = self.put_script().replace("/app/keys", self.volume.as_posix())
        return subprocess.run(
            [find_bash(), "-c", 'exec sh -c "$1" sh "$2"', "bash", script, length],
            input=data, capture_output=True, timeout=60,
        )

    def test_puts_a_key_whose_length_matches(self):
        result = self.put(KEY, str(len(KEY)))
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertEqual((self.volume / "jwt.key").read_bytes(), KEY)
        self.assertFalse((self.volume / "jwt.key.tmp").exists())

    def test_an_empty_input_is_never_put(self):
        # 取り出しに失敗したときに届くもの。長さ 0 も、長さなしも、jwt.key にしない。
        for length in ("0", ""):
            with self.subTest(length=length):
                self.setUp()
                result = self.put(b"", length)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.volume / "jwt.key").exists(), "an empty jwt.key was put in the volume")
                self.assertFalse((self.volume / "jwt.key.tmp").exists())

    def test_the_manual_command_in_rfc_0006_uses_the_same_script(self):
        # 文書の手のコマンドと update.sh が、同じ受け側の文を使い続けること。
        self.assertIn("'" + self.put_script() + "'", RFC_0006.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
