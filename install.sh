#!/usr/bin/env bash
# Liminwall インストールスクリプト: ① すべて Docker  ② ローカルコンパイルで実行
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
# .env と config.json には DB のパスワードや API キーが入る。本人だけが読めるようにする。
umask 077

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# ── docker 環境の検出 ─────────────────────────────
# Docker は自動では入れない（ダウンロードしたスクリプトを root で実行しない）。
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker と docker compose を確認しました"; return
  fi
  warn "docker / docker compose が見つかりません"
  case "$(uname -s)" in
    Darwin) die "macOS では Docker Desktop をインストールしてください: https://www.docker.com/products/docker-desktop/" ;;
    # Windows の Git Bash（MINGW）・MSYS2・Cygwin。Linux 向けの Docker Engine の手順は使えない。
    MINGW*|MSYS*|CYGWIN*) die "Windows では Docker Desktop をインストールしてください: https://www.docker.com/products/docker-desktop/" ;;
    *)    die "Docker を公式の手順でインストールしてから、もう一度実行してください: https://docs.docker.com/engine/install/" ;;
  esac
}

# 環境変数 LIMINWALL_IMAGE または .env の LIMINWALL_IMAGE=... から使用するイメージ名を取り出す。
resolve_liminwall_image(){
  local val=""
  if [ -n "${LIMINWALL_IMAGE:-}" ]; then
    val="$LIMINWALL_IMAGE"
  elif [ -f .env ]; then
    local line
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%$'\r'}"
      line="${line#"${line%%[![:space:]]*}"}"
      case "$line" in
        LIMINWALL_IMAGE=*)
          val="${line#LIMINWALL_IMAGE=}"
          ;;
      esac
    done < .env
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [ "${#val}" -ge 2 ]; then
      case "$val" in
        \"*\") val="${val#\"}"; val="${val%\"}" ;;
        \'*\') val="${val#\'}"; val="${val%\'}" ;;
      esac
    fi
  fi
  printf '%s' "$val"
}

require_pinned_liminwall_image(){
  local image
  image="$(resolve_liminwall_image)"
  if [ -z "$image" ]; then
    die "上流の Docker イメージは既定では取得しません。日本語版は ./scripts/dev/local-start.sh で起動してください。上流のイメージを使う場合は、LIMINWALL_IMAGE に名前とダイジェスト（name@sha256:…）を指定してください"
  fi
  if [[ ! "$image" =~ ^[^[:space:]@]+@sha256:[0123456789abcdef]{64}$ ]]; then
    die "LIMINWALL_IMAGE はダイジェスト付き（name@sha256:<64桁の16進数>）で指定してください（現在: ${image}）"
  fi
}

# ── ① すべて Docker ──────────────────────────────
install_docker(){
  # 上流のイメージは第三者が配るもので、DB の接続情報と LLM の API キーを受け取る。
  # 既定では取得しない。運用者が名前をダイジェスト付きで指定したときだけ使う（.env でもよい）。
  require_pinned_liminwall_image
  ensure_docker
  if [ ! -f .env ]; then
    local pw key
    pw="$(ask 'Postgres のパスワード（Enter でランダム生成）' "$(rand)")"
    key="$(ask 'ANTHROPIC_API_KEY（空欄でもよく、あとから UI で設定できます）' '')"
    printf 'POSTGRES_PASSWORD=%s\nANTHROPIC_API_KEY=%s\n' "$pw" "$key" > .env
    chmod 600 .env
    ok ".env ファイルを作成しました（POSTGRES_PASSWORD を設定済み）"
  else
    info "既にある .env ファイルをそのまま使います"
  fi
  info "イメージを取得して起動します…"
  if ! docker compose pull || ! docker compose up -d; then
    die "指定したイメージを取得できないか、起動に失敗しました。日本語版は ./scripts/dev/local-start.sh で起動してください"
  fi
  ok "起動が完了しました → http://localhost:8787"
  info "ログの確認: docker compose logs -f liminwall"
}

# ── ② ローカルコンパイルで実行 ────────────────────────────
install_local(){
  echo "データベースのインストール方法:"
  echo "  1) 既存の PostgreSQL に接続"
  echo "  2) Docker で PostgreSQL を 1 つ起動（docker が必要）"
  case "$(ask '選択' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask 'Postgres のパスワード（Enter でランダム）' "$(rand)")"
      # このホストからだけ接続できればよい。全インターフェースには公開しない。
      docker run -d --name liminwall-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=liminwall -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=liminwall \
        -v liminwall-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=liminwall DB_PASS="$pw" DB_NAME=liminwall DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'データベースのアドレス' 127.0.0.1)"
      DB_PORT="$(ask 'ポート' 5432)"
      DB_USER="$(ask 'アカウント' liminwall)"
      DB_PASS="$(ask 'パスワード' '')"
      DB_NAME="$(ask 'データベース名' liminwall)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # config.json を作成
  cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  chmod 600 config.json
  ok "config.json ファイルを作成しました"

  # go 環境の確認
  command -v go >/dev/null 2>&1 || die "Go が見つかりません。先に Go (>=1.26) をインストールしてください: https://go.dev/dl/"
  ok "Go: $(go version)"

  # フロントエンドを埋め込むには、node で静的成果物を作る
  if command -v npm >/dev/null 2>&1; then
    info "フロントエンドの静的成果物をビルドします…"
    ( cd web && npm ci && npm run build:static )
    rm -rf internal/core/server/webui/dist && mkdir -p internal/core/server/webui && cp -r web/out internal/core/server/webui/dist
    info "フロントエンドを埋め込んだ単一バイナリをコンパイルします…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o liminwall ./cmd/liminwall
  else
    warn "npm が見つかりません: フロントエンドを埋め込まないバックエンドだけをコンパイルします（フロントエンドは npm run dev で別途実行）"
    CGO_ENABLED=0 go build -o liminwall ./cmd/liminwall
  fi
  ok "コンパイルが完了しました → ./liminwall"

  info "起動します…（Ctrl-C で終了）"
  ./liminwall
}

echo "=============================="
echo "  Liminwall インストール"
echo "  1) すべて Docker でインストール"
echo "  2) ローカル実行 (go コンパイル)"
echo "=============================="
case "$(ask '選択' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "無効な選択です" ;;
esac
