#!/usr/bin/env bash
# =============================================================================
# Liminwall 管理者パスワード再設定スクリプト
#
# ログインのユーザー名は Liminwall 固定です。パスワードのハッシュは、データベース settings テーブルの
# auth.password_hash キーに保存されます。このスクリプトはデータベースに接続し、pgcrypto で DB 内に bcrypt ハッシュを作って
# そのキーへ書き戻します。サーバーは bcrypt のハッシュを受け入れ、次にログインしたときに Argon2id へ作り直します
# （docs/rfcs/0007-password-hashing.md）。Argon2id を読めない古い版へ戻したときも、このスクリプトでログインを取り戻せます。
#
# デプロイ方法は二つです:
#   local（既定） -- ホストの psql でデータベースへ直接接続します。接続情報の優先順位は次のとおりです:
#                    コマンド引数 > --dsn/$LIMINWALL_PG_DSN > config.json の database.*
#   docker        -- `docker compose exec`（または `docker exec`）で postgres
#                    コンテナ内の psql を実行します（compose は既定で 5432 をホストに出さないため、コンテナ内で実行します）。
#
# 使用例:
#   ./scripts/ops/reset-password.sh              # ローカル。config.json/環境を自動で読み、新しいパスワードを対話入力
#   ./scripts/ops/reset-password.sh -p 'NewPass!' # ローカル。新しいパスワードを直接指定
#   ./scripts/ops/reset-password.sh --dsn postgres://u:p@h:5432/liminwall
#   ./scripts/ops/reset-password.sh -H 127.0.0.1 -P 5433 -U autopentest -W pass -d liminwall
#   ./scripts/ops/reset-password.sh -m docker    # docker デプロイ（.env の POSTGRES_* を読む）
#   ./scripts/ops/reset-password.sh -m docker -c pgコンテナ名 --exec docker
#
# セキュリティ: 新しいパスワードは環境変数 + psql \getenv で渡します（プロセス argv に入りません）。:'var' で
# 自動エスケープします（SQL インジェクション防止）。データベースパスワードは PGPASSWORD で渡し、同様に argv に入りません。
# =============================================================================
set -euo pipefail

PASS_KEY="auth.password_hash"
BCRYPT_COST=10

MODE=""            # local | docker（空なら自動判定）
DSN=""
HOST="" PORT="" USER="" DBPASS="" DBNAME="" SSLMODE=""
CONFIG=""
CONTAINER=""       # docker モードの postgres サービス/コンテナ名（既定 postgres）
EXEC_KIND=""       # compose | docker（docker モードでどの exec を使うか。空なら自動）
NEWPASS=""
ASSUME_YES=0

die() { echo "エラー: $*" >&2; exit 1; }
info() { echo "· $*" >&2; }

usage() { sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---- 引数の解析 -------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -m|--mode)        MODE="${2:-}"; shift 2 ;;
    --dsn)            DSN="${2:-}"; shift 2 ;;
    -H|--host)        HOST="${2:-}"; shift 2 ;;
    -P|--port)        PORT="${2:-}"; shift 2 ;;
    -U|--user)        USER="${2:-}"; shift 2 ;;
    -W|--db-password) DBPASS="${2:-}"; shift 2 ;;
    -d|--dbname)      DBNAME="${2:-}"; shift 2 ;;
    --sslmode)        SSLMODE="${2:-}"; shift 2 ;;
    --config)         CONFIG="${2:-}"; shift 2 ;;
    -c|--container)   CONTAINER="${2:-}"; shift 2 ;;
    --exec)           EXEC_KIND="${2:-}"; shift 2 ;;
    -p|--new-password) NEWPASS="${2:-}"; shift 2 ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    -h|--help)        usage ;;
    *) die "不明な引数です: $1（-h で使い方を確認）" ;;
  esac
done

# ---- config.json から database.* を読む（local モードで接続情報を明示していないときだけ） -----
# python3 でのパースを優先します（堅牢）。python3 がなければ grep で代替します（config.json は整った分離フィールドのため）。
read_config_json() {
  local path="$1"
  [[ -f "$path" ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$path" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1])).get("database", {})
except Exception:
    sys.exit(1)
# dsn を直接渡すか、フィールドを分けて渡せます
if d.get("dsn"):
    print("DSN\t" + d["dsn"]); sys.exit(0)
for k in ("host","port","user","password","dbname","sslmode"):
    if d.get(k) is not None:
        print(k.upper() + "\t" + str(d[k]))
PY
  else
    # ごく単純な後順位: キーごとに grep（値は文字列または数値）
    local k
    for k in host port user password dbname sslmode; do
      local v
      v=$(grep -oE "\"$k\"[[:space:]]*:[[:space:]]*(\"[^\"]*\"|[0-9]+)" "$path" 2>/dev/null \
            | head -1 | sed -E "s/.*:[[:space:]]*//; s/^\"//; s/\"$//") || true
      [[ -n "$v" ]] && echo -e "${k^^}\t$v"
    done
  fi
}

apply_config_fields() {
  local line key val
  while IFS=$'\t' read -r key val; do
    [[ -z "$key" ]] && continue
    case "$key" in
      DSN)      [[ -z "$DSN" ]] && DSN="$val" ;;
      HOST)     [[ -z "$HOST" ]] && HOST="$val" ;;
      PORT)     [[ -z "$PORT" ]] && PORT="$val" ;;
      USER)     [[ -z "$USER" ]] && USER="$val" ;;
      PASSWORD) [[ -z "$DBPASS" ]] && DBPASS="$val" ;;
      DBNAME)   [[ -z "$DBNAME" ]] && DBNAME="$val" ;;
      SSLMODE)  [[ -z "$SSLMODE" ]] && SSLMODE="$val" ;;
    esac
  done
}

# ---- モードの自動判定 ---------------------------------------------------------
if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN$HOST$USER$DBNAME" || -n "${LIMINWALL_PG_DSN:-}" || -f "${CONFIG:-config.json}" ]]; then
    MODE="local"
  elif command -v docker >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
    MODE="docker"
  else
    MODE="local"
  fi
fi
info "デプロイモード: $MODE"

# ---- 新しいパスワードの取得 -----------------------------------------------------------
if [[ -z "$NEWPASS" ]]; then
  read -r -s -p "新しいパスワード（ユーザー名は Liminwall 固定）:" NEWPASS; echo >&2
  [[ -n "$NEWPASS" ]] || die "パスワードは空にできません"
  read -r -s -p "確認のためもう一度:" NEWPASS2; echo >&2
  [[ "$NEWPASS" == "$NEWPASS2" ]] || die "二度の入力が一致しません"
fi
[[ -n "$NEWPASS" ]] || die "パスワードは空にできません"

# サーバーと同じ条件（8 文字以上、72 バイト以下）で検証します。72 バイトは bcrypt が読む上限です。
# 文字数は UTF-8 の継続バイト（0x80〜0xBF）を除いて数えるため、ロケールに依存しません。
PASS_CHARS=$(printf '%s' "$NEWPASS" | LC_ALL=C tr -d '\200-\277' | wc -c | tr -d ' ')
PASS_BYTES=$(printf '%s' "$NEWPASS" | wc -c | tr -d ' ')
(( PASS_CHARS >= 8 )) || die "パスワードは8文字以上にしてください"
(( PASS_BYTES <= 72 )) || die "パスワードは72バイト以下にしてください"

# 環境変数でパスワードを psql に渡します（\getenv で読み、argv/ps には入りません）
export LIMINWALL_RESET_NEWPASS="$NEWPASS"

# DB 内で bcrypt を作って upsert します。パスワードは :'newpw' で自動エスケープされます。CREATE EXTENSION は冪等で、
# データベースロールに拡張の作成権限がないとここで失敗します（案内は下の run の失敗分岐を参照）。
SQL=$(cat <<SQL
\\set ON_ERROR_STOP on
\\getenv newpw LIMINWALL_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('$PASS_KEY', crypt(:'newpw', gen_salt('bf', $BCRYPT_COST)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
SQL
)

# ---- 実行 -----------------------------------------------------------------
if [[ "$MODE" == "local" ]]; then
  # 接続情報の優先順位: コマンド引数 > --dsn/$LIMINWALL_PG_DSN > config.json
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    [[ -n "${LIMINWALL_PG_DSN:-}" ]] && DSN="$LIMINWALL_PG_DSN"
  fi
  if [[ -z "$DSN" && -z "$HOST$USER$DBNAME" ]]; then
    cfg="${CONFIG:-config.json}"
    if [[ -f "$cfg" ]]; then
      info "$cfg からデータベース設定を読みます"
      apply_config_fields < <(read_config_json "$cfg")
    fi
  fi

  command -v psql >/dev/null 2>&1 || die "このコンピュータで psql が見つかりません（postgresql-client を入れるか -m docker を使ってください）"

  declare -a PSQL_ARGS=()
  if [[ -n "$DSN" ]]; then
    PSQL_ARGS=("$DSN")
    target="$DSN"
  else
    [[ -n "$USER"   ]] || die "データベースユーザー（-U）がないか、有効な config.json/DSN がありません"
    [[ -n "$DBNAME" ]] || die "データベース名（-d）がないか、有効な config.json/DSN がありません"
    HOST="${HOST:-127.0.0.1}"; PORT="${PORT:-5432}"; SSLMODE="${SSLMODE:-disable}"
    PSQL_ARGS=(-h "$HOST" -p "$PORT" -U "$USER" -d "$DBNAME")
    [[ -n "$SSLMODE" ]] && export PGSSLMODE="$SSLMODE"
    [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
    target="$USER@$HOST:$PORT/$DBNAME"
  fi

  info "対象データベース: $target"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "このデータベースで Liminwall のパスワードを再設定しますか? [y/N]" ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "キャンセルしました"
  fi

  if ! printf '%s\n' "$SQL" | psql "${PSQL_ARGS[@]}" -v ON_ERROR_STOP=1 -q >/dev/null; then
    die "書き込みに失敗しました。pgcrypto の権限不足・未作成なら、拡張を作れるロールを使うか、先に CREATE EXTENSION pgcrypto を実行してください。"
  fi

else
  # ---- docker ----
  command -v docker >/dev/null 2>&1 || die "docker が見つかりません"
  CONTAINER="${CONTAINER:-postgres}"

  # exec の選び方: docker compose exec（サービス名）を優先し、なければ docker exec（コンテナ名）
  if [[ -z "$EXEC_KIND" ]]; then
    if docker compose version >/dev/null 2>&1 && [[ -f docker-compose.yml ]]; then
      EXEC_KIND="compose"
    else
      EXEC_KIND="docker"
    fi
  fi

  # コンテナ内 psql の資格情報: コマンド引数を優先し、次に .env の POSTGRES_*、最後に compose 既定（liminwall）
  if [[ -f .env ]]; then
    # shellcheck disable=SC1091
    set -a; . ./.env; set +a
  fi
  DUSER="${USER:-${POSTGRES_USER:-liminwall}}"
  DNAME="${DBNAME:-${POSTGRES_DB:-liminwall}}"
  [[ -n "$DBPASS" ]] && export PGPASSWORD="$DBPASS"
  [[ -z "${PGPASSWORD:-}" && -n "${POSTGRES_PASSWORD:-}" ]] && export PGPASSWORD="$POSTGRES_PASSWORD"

  info "対象: コンテナ $CONTAINER 内の psql -U $DUSER -d $DNAME（exec=$EXEC_KIND）"
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    read -r -p "このコンテナのデータベースで Liminwall のパスワードを再設定しますか? [y/N]" ans
    [[ "$ans" == "y" || "$ans" == "Y" ]] || die "キャンセルしました"
  fi

  # -e は名前だけを渡し値は渡しません → 現在の環境から継承するので、パスワードは docker コマンドの argv に出ません。
  declare -a EXEC_CMD
  if [[ "$EXEC_KIND" == "compose" ]]; then
    EXEC_CMD=(docker compose exec -T -e LIMINWALL_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  else
    EXEC_CMD=(docker exec -i -e LIMINWALL_RESET_NEWPASS -e PGPASSWORD "$CONTAINER"
              psql -U "$DUSER" -d "$DNAME" -v ON_ERROR_STOP=1 -q)
  fi

  if ! printf '%s\n' "$SQL" | "${EXEC_CMD[@]}" >/dev/null; then
    die "書き込みに失敗しました。コンテナ名（-c）、データベースアカウント（.env の POSTGRES_*）、ロールの pgcrypto 権限を確認してください。"
  fi
fi

unset LIMINWALL_RESET_NEWPASS
echo "✓ Liminwall 管理者パスワードを再設定しました。ユーザー名 Liminwall と新しいパスワードでログインしてください（サービスの再起動は不要です）。"
