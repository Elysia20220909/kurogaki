"""Private, non-Docker development setup. Python 3.10+, Linux / WSL only."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request


class SetupError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SetupError("管理者APIのリダイレクトを拒否しました。")


def require_user():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SetupError("Linux / WSL の通常ユーザーで実行してください（sudo 不要）。")


def log(message):
    print(f"[autosetup] {message}", flush=True)


def checked_path(path):
    """Reject symlinks at every existing component, including dangling links."""
    path = Path(os.path.abspath(path))
    for part in [*reversed(path.parents), path]:
        if part.is_symlink():
            raise SetupError(f"シンボリックリンクは使用できません: {part}")
    return path


def private_dir(path, *, parent=False):
    path = checked_path(path)
    if not path.exists():
        path.mkdir(mode=0o700)  # Never chown/chmod an existing directory tree.
    info = path.stat()
    mask = 0o022 if parent else 0o077
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & mask:
        raise SetupError(f"所有者または権限を確認してください（既存の権限は変更しません）: {path}")
    return path


def private_file(path, *, create=None):
    path = checked_path(path)
    if create is not None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(create)
            out.flush()
            os.fsync(out.fileno())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as src:
        info = os.fstat(src.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise SetupError(f"秘密ファイルの所有者・権限・リンク数を確認してください: {path}")
        return src.read()


def json_file(path, value=None):
    return json.loads(private_file(path, create=None if value is None else json.dumps(value)))


def port_available(port):
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            raise SetupError(f"ポート {port} は使用中です。既存プロセスは停止しません。") from None


def process_identity(pid):
    """Linux start ticks prevent treating a recycled PID as our server."""
    try:
        proc = Path(f"/proc/{int(pid)}")
        fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] == "Z":
            return None
        return {"pid": int(pid), "start": fields[19], "exe": os.readlink(proc / "exe"),
                "cmdline": (proc / "cmdline").read_bytes().decode().split("\0")[:-1]}
    except (OSError, ValueError, IndexError):
        return None


class Setup:
    HBA = "local all all scram-sha-256\nhost all all 127.0.0.1/32 scram-sha-256\n"

    def __init__(self, repo):
        self.repo = checked_path(repo)
        self.state = self.repo / ".local-runtime" / "dev-autosetup"
        self.pgdata = self.state / "postgres"
        self.binary = self.state / "liminwall"
        self.credfile = self.state / "admin-credentials.json"
        self.server = None
        self.setup_token = None
        self.pg_started = False
        self.password = os.environ.get("LIMINWALL_ADMIN_PASSWORD")
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("PG", "LIMINWALL_", "ANTHROPIC_", "OPENAI_"))}
        self.port = self.parse_port(os.environ.get("PGPORT", "55432"))
        addr = os.environ.get("HTTP_ADDR", "127.0.0.1:8787")
        if not re.fullmatch(r"127\.0\.0\.1:[0-9]+", addr):
            raise SetupError("HTTP_ADDR は 127.0.0.1:<port> を指定してください。")
        self.http_port = self.parse_port(addr.split(":")[1])
        self.addr, self.base = addr, f"http://{addr}"
        if "PGDATA" in os.environ and checked_path(os.environ["PGDATA"]) != self.pgdata:
            raise SetupError("既存DB保護のため PGDATA の外部指定は廃止しました。docs/guides/dev-autosetup.md を参照。")
        self.http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self.timeout = 30

    @staticmethod
    def parse_port(value):
        if not re.fullmatch(r"[0-9]+", value) or not 1 <= int(value) <= 65535:
            raise SetupError("ポートは 1〜65535 の数値で指定してください。")
        return int(value)

    def prepare(self):
        require_user()
        os.umask(0o077)
        private_dir(self.repo / ".local-runtime", parent=True)
        private_dir(self.state)
        checked_path(self.pgdata)
        lock = self.state / "setup.lock"
        if not lock.exists():
            private_file(lock, create="")
        private_file(lock)
        self.lock = open(lock, "r+")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("別のセットアップが実行中です。") from None
        settings = {"version": 1, "pgport": self.port, "http_addr": self.addr}
        marker = self.state / "settings.json"
        if marker.exists():
            if json_file(marker) != settings:
                raise SetupError("保存済み設定とポートが異なります。既存設定は変更しません。")
        else:
            if self.pgdata.exists():
                raise SetupError("管理対象外のPGDATAは採用しません。")
            json_file(marker, settings)
        pgbin = os.environ.get("PGBIN")
        if not pgbin:
            pg_config = shutil.which("pg_config")
            if pg_config:
                pgbin = subprocess.check_output([pg_config, "--bindir"], text=True).strip()
        if not pgbin:
            raise SetupError("PostgreSQL が必要です。PGBIN に bin ディレクトリを指定できます。")
        self.pgbin = Path(pgbin).absolute()
        for name in ("initdb", "pg_ctl", "psql", "createdb"):
            if not os.access(self.pgbin / name, os.X_OK):
                raise SetupError(f"実行ファイルが見つかりません: {name}")
        self.env["PGPASSFILE"] = str(self.state / "pgpass")
        dbfile = self.state / "db-credentials.json"
        if dbfile.exists():
            self.db = json_file(dbfile)
        else:
            if self.pgdata.exists():
                raise SetupError("DB資格情報がありません。再生成せずバックアップから復元してください。")
            self.db = json_file(dbfile, {"postgres": secrets.token_hex(32), "liminwall": secrets.token_hex(32)})
        if (not isinstance(self.db, dict) or set(self.db) != {"postgres", "liminwall"}
                or any(not isinstance(v, str) or not re.fullmatch(r"[a-f0-9]{64}", v) for v in self.db.values())):
            raise SetupError("DB資格情報の形式が不正です。")
        expected = {
            "pgpass": "".join(f"127.0.0.1:{self.port}:*:{u}:{p}\n" for u, p in self.db.items()),
            "initdb-password": self.db["postgres"] + "\n",
            "pg_hba.conf": self.HBA,
            "config.json": json.dumps({"database": {"host": "127.0.0.1", "port": self.port,
                "user": "liminwall", "password": self.db["liminwall"], "dbname": "liminwall", "sslmode": "disable"}}),
        }
        for name, value in expected.items():
            path = self.state / name
            if path.exists():
                if private_file(path) != value:
                    raise SetupError(f"保存済みファイルが変更されています。復元・確認してください: {name}")
            else:
                private_file(path, create=value)
        # The backend requires this token for /api/auth/init until the admin password is set.
        # Kept on disk so a rerun can still initialize a backend it started earlier.
        tokenfile = self.state / "setup-token"
        self.setup_token = private_file(tokenfile) if tokenfile.exists() else private_file(
            tokenfile, create=secrets.token_hex(32))
        if not re.fullmatch(r"[a-f0-9]{64}", self.setup_token):
            raise SetupError("初期化用トークンが不正です。保存済み状態を確認してください。")

    def run(self, args, *, input=None, check=True, env=None):
        # Never echo command, stderr, HTTP bodies, passwords, or tokens.
        result = subprocess.run([str(x) for x in args], input=input, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=self.env if env is None else env, cwd=self.repo, timeout=1800)
        if check and result.returncode:
            raise SetupError(f"{Path(args[0]).name} が失敗しました（出力は秘密情報保護のため非表示）。")
        return result

    def pg(self, name, *args, **kwargs):
        return self.run([self.pgbin / name, *args], **kwargs)

    def sql(self, query, *, user="postgres", database="postgres"):
        return self.pg("psql", "-X", "-w", "-h", "127.0.0.1", "-p", str(self.port),
                       "-U", user, "-d", database, "-At", "-v", "ON_ERROR_STOP=1", input=query).stdout.strip()

    def postgres(self):
        if not self.pgdata.exists():
            self.pg("initdb", "-D", str(self.pgdata), "-U", "postgres",
                    "--auth-local=scram-sha-256", "--auth-host=scram-sha-256",
                    "--pwfile", str(self.state / "initdb-password"))
        private_dir(self.pgdata)
        if not checked_path(self.pgdata / "PG_VERSION").is_file():
            raise SetupError("PostgreSQL初期化が未完了です。データを自動削除せず停止します。")
        # pg_ctl constructs a shell command internally: quote every postgres option.
        if self.pg("pg_ctl", "-D", str(self.pgdata), "status", check=False).returncode:
            port_available(self.port)
            options = shlex.join(["-p", str(self.port), "-k", str(self.state),
                "-c", "unix_socket_permissions=0700", "-c", "listen_addresses=127.0.0.1",
                "-c", f"hba_file={self.state / 'pg_hba.conf'}", "-c", "password_encryption=scram-sha-256"])
            self.pg_started = True
            pglog = self.state / "postgres.log"
            if not pglog.exists():
                private_file(pglog, create="")
            private_file(pglog)
            self.pg("pg_ctl", "-D", str(self.pgdata), "-o", options,
                    "-l", str(pglog), "-w", "-t", "30", "start")
        actual = self.sql("SELECT current_setting('data_directory') || chr(9) || "
                          "current_setting('hba_file') || chr(9) || current_setting('listen_addresses');")
        if actual != f"{self.pgdata}\t{self.state / 'pg_hba.conf'}\t127.0.0.1":
            raise SetupError("接続先DBまたは認証設定が管理対象と一致しません。")
        if self.sql("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL "
                    "OR auth_method IS DISTINCT FROM 'scram-sha-256';") != "0":
            raise SetupError("SCRAM以外の認証規則またはHBAエラーを検出しました。")
        # Also test active authentication, since pg_hba_file_rules reads the disk file.
        for host in ("127.0.0.1", str(self.state)):
            result = self.pg("psql", "-X", "-w", "-h", host, "-p", str(self.port),
                "-U", "postgres", "-d", "postgres", "-Atc", "SELECT 1;", check=False,
                env=self.env | {"PGPASSFILE": "/dev/null"})
            if result.returncode == 0:
                raise SetupError("パスワードなしのDB接続が成功したため停止します。")
        if self.sql("SELECT 1 FROM pg_roles WHERE rolname='liminwall';") != "1":
            self.sql(f"CREATE ROLE liminwall LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{self.db['liminwall']}';")
        if self.sql("SELECT 1 FROM pg_database WHERE datname='liminwall';") != "1":
            self.pg("createdb", "-w", "-h", "127.0.0.1", "-p", str(self.port),
                    "-U", "postgres", "-O", "liminwall", "liminwall")
        if self.sql("SELECT current_user;", user="liminwall", database="liminwall") != "liminwall":
            raise SetupError("アプリ用DB認証の確認に失敗しました。")
        log("PostgreSQL 準備完了（SCRAM認証・専用DB所有者）")

    def existing_server(self):
        record = self.state / "server.json"
        if not record.exists():
            return None
        saved = json_file(record)
        if not isinstance(saved, dict) or type(saved.get("pid")) is not int or saved["pid"] <= 0:
            raise SetupError("保存済みPIDの形式が不正です。")
        current = process_identity(saved.get("pid", 0))
        if current is None:
            record.unlink()
            return None
        if (saved != current or current["exe"] != str(self.binary)
                or current["cmdline"] != [str(self.binary), "-addr", self.addr, "-proxy", ""]):
            raise SetupError("保存済みPIDは別プロセスを指しています。停止せず中断します。")
        return current

    def build_start(self):
        port_available(self.http_port)
        for name in ("npm", "go"):
            if not shutil.which(name):
                raise SetupError(f"{name} をインストールしてください。")
        log("フロントエンドとバックエンドをビルド")
        self.run(["npm", "--prefix", str(self.repo / "web"), "ci", "--include=dev"])
        self.run(["npm", "--prefix", str(self.repo / "web"), "run", "build:static"])
        out = checked_path(self.repo / "web" / "out")
        if not (out / "index.html").is_file():
            raise SetupError("静的ビルド出力がありません。")
        dist = checked_path(self.repo / "internal" / "core" / "server" / "webui" / "dist")
        if dist.exists():
            shutil.rmtree(dist)
        shutil.copytree(out, dist)
        checked_path(self.binary)
        self.run(["go", "build", "-tags", "embedui", "-o", str(self.binary), "./cmd/liminwall"])
        backend_env = self.env | {"LIMINWALL_CONFIG": str(self.state / "config.json"),
                                  "LIMINWALL_SKILL_DIR": str(self.repo / "skills"),
                                  "LIMINWALL_SETUP_TOKEN": self.setup_token}
        backend_env.pop("PGPASSFILE", None)
        logfile = self.state / "liminwall.log"
        if not logfile.exists():
            private_file(logfile, create="")
        private_file(logfile)
        with open(logfile, "a") as output:
            self.server = subprocess.Popen([str(self.binary), "-addr", self.addr, "-proxy", ""],
                cwd=self.state, env=backend_env, stdin=subprocess.DEVNULL,
                stdout=output, stderr=output, start_new_session=True)

    def request(self, endpoint, payload=None):
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(self.base + endpoint, data=data,
                                     headers={"Content-Type": "application/json"})
        try:
            with self.http.open(req, timeout=2) as response:
                result = json.loads(response.read(1024 * 1024))
                if response.status != 200 or not isinstance(result, dict):
                    raise ValueError()
                return result
        except (OSError, urllib.error.URLError, ValueError):
            raise SetupError("管理者APIの通信・HTTP応答・JSON検証に失敗しました。") from None

    def wait_ready(self):
        for _ in range(self.timeout):
            if self.server.poll() is not None:
                raise SetupError("バックエンド起動失敗。専用の liminwall.log を確認してください。")
            try:
                result = self.request("/api/auth/status")
            except SetupError:
                time.sleep(1)
                continue
            if type(result.get("initialized")) is not bool:
                raise SetupError("管理者APIの状態が不正です。")
            time.sleep(0.1)
            if self.server.poll() is None:
                identity = process_identity(self.server.pid)
                if identity is None:
                    raise SetupError("起動したプロセスを確認できません。")
                json_file(self.state / "server.json", identity)
                return
            raise SetupError("バックエンドが終了しました。")
        raise SetupError("バックエンドの起動がタイムアウトしました。")

    def admin(self):
        status = self.request("/api/auth/status")
        if type(status.get("initialized")) is not bool:
            raise SetupError("管理者APIの状態が不正です。")
        saved = json_file(self.credfile) if self.credfile.exists() else None
        if saved is not None and (not isinstance(saved, dict) or saved.get("username") != "Liminwall"
                                  or not isinstance(saved.get("password"), str)):
            raise SetupError("保存済み管理者資格情報の形式が不正です。")
        password = self.password if self.password is not None else (saved or {}).get("password")
        if password is not None and (not password or len(password.encode()) > 72):
            raise SetupError("管理者パスワードは空でない72バイト以内の文字列を指定してください。")
        if not status["initialized"]:
            if saved and self.password is not None and self.password != saved["password"]:
                raise SetupError("保存済み資格情報と指定パスワードが異なります。上書きせず停止します。")
            password = password if password is not None else secrets.token_urlsafe(24)
            if len(password) < 8:  # the server's minimum, counted in characters
                raise SetupError("管理者パスワードは8文字以上を指定してください。")
            # Persist BEFORE init: retry an interrupted request with the same password.
            if saved is None:
                json_file(self.credfile, {"username": "Liminwall", "password": password})
            self.require_token(self.request(
                "/api/auth/init", {"password": password, "setup_token": self.setup_token}))
        elif password is None:
            log("管理者は設定済み。資格情報がないためログイン検証は未実施（初期化・再生成なし）")
            return
        self.require_token(self.request("/api/auth/login", {"username": "Liminwall", "password": password}))
        log("ログイン確認 OK（パスワード・JWTは表示しません）")

    @staticmethod
    def require_token(reply):
        if not isinstance(reply.get("token"), str) or not reply["token"]:
            raise SetupError("管理者APIが有効なtokenを返しませんでした。")

    def cleanup_failure(self):
        if self.server is not None:
            if self.server.poll() is None:
                self.server.terminate()
                try:
                    self.server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.server.kill()
                    self.server.wait()
            (self.state / "server.json").unlink(missing_ok=True)
        if self.pg_started:
            self.pg("pg_ctl", "-D", str(self.pgdata), "-m", "fast", "-w", "-t", "15", "stop", check=False)

    def execute(self):
        try:
            self.prepare()
            existing = self.existing_server()
            self.postgres()
            if existing is None:
                self.build_start()
                self.wait_ready()
            else:
                log("専用バックエンドは起動済み（停止・再ビルドなし）")
            self.admin()
            log(f"セットアップ完了 → {self.base}/ （ユーザー名 Liminwall）")
            if self.credfile.exists():
                log(f"資格情報の保存先: {self.credfile} （600）")
            log(f"DB・ログ・JWT・実行データの保存先: {self.state}")
        except BaseException:
            self.cleanup_failure()
            raise
        finally:
            if hasattr(self, "lock"):
                self.lock.close()


def main():
    if len(sys.argv) > 1:
        print("Usage: scripts/dev/dev-autosetup.sh (see docs/guides/dev-autosetup.md)")
        return 0 if sys.argv[1:] == ["--help"] else 2
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupted)
    try:
        Setup(Path(__file__).absolute().parent.parent.parent).execute()
    except (SetupError, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as err:
        log(str(err) if isinstance(err, SetupError) else "セットアップ中断。保存済み状態を保持しました。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
