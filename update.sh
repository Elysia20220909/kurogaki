#!/usr/bin/env bash
# Liminwall 更新スクリプト: ① Docker 更新（新しいイメージを取得して再構成）  ② ローカルコンパイル更新（バイナリを再ビルド）
# install.sh と対です。install は初回インストール、update は新しい版へのアップグレードを担当します。
# DB マイグレーションを別に実行する必要はありません。liminwall は起動のたびに schema.sql を冪等に再適用するので
# （ADD COLUMN/CREATE INDEX IF NOT EXISTS を含む）、「再起動がそのままマイグレーション」です。
# データ（pgdata ボリューム、./data、jwt.key の liminwall-keys ボリューム、./skills）は影響を受けません。
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── 任意: リポジトリを最新コードへ同期する（compose・スクリプト・ローカルコンパイルのソースがこれで更新される） ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "git 作業コピーではないため git pull をスキップします"; return; }
  [ "$(ask '最新コードを取得しますか (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull を早送りで進められませんでした（ローカル変更があるか、ブランチが分岐しています）。自分で解決してから再試行してください。今回は現在のコードをそのまま使います"
  fi
}

# ── jwt.key を、鍵のボリュームへ引き継ぐ（RFC 0006） ───────────────────────────────
# jwt.key は、保存した API キーなどの暗号化に使う。以前の構成では、鍵はコンテナの中（/app/jwt.key）だけに
# あり、コンテナを作り直すと消えた。作り直す前に、コンテナから鍵のボリューム（liminwall-keys）へ写す。
# 止まっているコンテナ（クラッシュループ中を含む）の書き込み層にも鍵は残っているので、docker cp で取り出す。
# 鍵はホストのディスクに置かず、メモリとパイプで渡す。写せなかったときは、作り直す前に止まる。

# 鍵のボリュームの側で、標準入力の鍵を受け取るシェル（$1 は送った長さ）。RFC 0006 の手のコマンドも同じ文を使う。
# ボリュームにすでに鍵があるとき（前回、写したあとで作り直しに失敗したなど）は、上書きしない。
# 同じ鍵なら引き継ぎ済みとして進み、違う鍵なら止まる。
# 一時ファイルに受け、送った長さ（$1 バイト）と一致したときだけ名前を変える。途中で切れた鍵を jwt.key にしない。
# 長さが 0 のとき（手のコマンドで取り出しに失敗したときなど）は、受け取らない。空の jwt.key を置かない。
JWT_KEY_PUT='umask 077; if [ -e /app/keys/jwt.key ]; then cmp -s - /app/keys/jwt.key; else [ "$1" -gt 0 ] && cat > /app/keys/jwt.key.tmp && [ $(wc -c < /app/keys/jwt.key.tmp) -eq "$1" ] && mv /app/keys/jwt.key.tmp /app/keys/jwt.key || { rm -f /app/keys/jwt.key.tmp; exit 1; }; fi'
carry_jwt_key(){
  local cid mounts key len
  local manual="docs/rfcs/0006-secrets-at-rest.md の「コンテナで動かすとき」"
  cid="$(docker compose ps -aq liminwall)" || die "liminwall のコンテナを調べられませんでした。コンテナは作り直していません"
  # コンテナがなければ、引き継ぐ鍵もない（初回）。
  if [ -z "$cid" ]; then info "liminwall のコンテナがないため、jwt.key の引き継ぎは要りません"; return 0; fi
  case "$cid" in *[[:space:]]*) die "liminwall のコンテナが複数あります。コンテナは作り直していません。$manual を見て、手で引き継いでください" ;; esac
  # すでに鍵のボリュームを使っているコンテナなら、鍵はボリュームにある。何もしない。
  mounts="$(docker inspect --format '{{range .Mounts}}{{println .Destination}}{{end}}' "$cid")" \
    || die "liminwall のコンテナを調べられませんでした。コンテナは作り直していません"
  if printf '%s\n' "$mounts" | grep -qx /app/keys; then
    info "liminwall のコンテナは鍵のボリューム（liminwall-keys）を使っているので、jwt.key の引き継ぎは要りません（上流のイメージでは鍵はボリュームに残らず、作り直すと新しくなります。$manual）"
    return 0
  fi

  info "jwt.key を、鍵のボリューム（liminwall-keys）へ引き継ぎます…"
  # 取り出せないときは止まる。このコンテナが API キーを暗号化していれば、作り直すと開けなくなる。
  # bash の変数は NUL を持てないので、base64 で持ってから戻す（手で作ったバイナリの鍵もそのまま保つ）。
  if ! key="$(docker cp "$cid:/app/jwt.key" - | tar -xOf - jwt.key | base64)"; then
    die "コンテナから jwt.key を取り出せませんでした。コンテナは作り直していません。$manual を見て、確かめてから、もう一度実行してください"
  fi
  [ -n "$key" ] || die "コンテナの jwt.key が空です。コンテナは作り直していません。$manual を見てください"
  len=$(( $(printf '%s\n' "$key" | base64 -d | wc -c) ))
  [ "$len" -gt 0 ] || die "コンテナの jwt.key が空です。コンテナは作り直していません。$manual を見てください"
  if ! printf '%s\n' "$key" | base64 -d | docker compose run --rm --no-deps -T --entrypoint sh liminwall -c "$JWT_KEY_PUT" sh "$len"; then
    die "jwt.key を鍵のボリュームへ引き継げませんでした。コンテナは作り直していません。$manual を見て、手で引き継いでから、もう一度実行してください"
  fi
  ok "jwt.key を引き継ぎました"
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

# ── ① Docker 更新 ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose が見つかりません。先に ./install.sh でインストール・デプロイしてください"
  [ -f .env ] || die ".env が見つかりません。先に ./install.sh で初回デプロイを完了してください"
  # 上流のイメージは第三者が配るもので、DB の接続情報と LLM の API キーを受け取る。
  # 既定では取得しない。運用者が名前をダイジェスト付きで指定したときだけ使う（.env でもよい）。
  require_pinned_liminwall_image

  # liminwall だけを更新する。postgres は 16-alpine 固定なので追従しない（取得しても帯域の無駄で、
  # メジャー版が変わると互換性のリスクもある）。liminwall は depends_on postgres を宣言しているので、
  # サービス名を付けて up すると、pg が止まっていれば自動で起動し、既に動いていれば再構成しない。
  info "新しいイメージを取得します（liminwall のみ）…"
  if ! docker compose pull liminwall; then
    die "指定したイメージを取得できません。日本語版は「2) ローカル更新（go で再コンパイル）」でビルドしてください"
  fi
  carry_jwt_key
  info "再構成して起動します（liminwall は再起動時に schema を自動でマイグレーションします）…"
  docker compose up -d liminwall
  ok "更新完了 → http://localhost:8787"
  info "ログ: docker compose logs -f liminwall"
  info "古いイメージの整理（任意）: docker image prune -f"
}

# ── ② ローカルコンパイル更新 ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go が見つかりません（>=1.26）: https://go.dev/dl/"
  [ -f config.json ] || warn "config.json が見つかりません。初回デプロイなら ./install.sh を使ってください"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "フロントエンドの静的成果物を再ビルドします…"
    ( cd web && npm ci --ignore-scripts && npm run build:static )
    rm -rf internal/core/server/webui/dist && cp -r web/out internal/core/server/webui/dist
    info "フロントエンドを埋め込んだ単一バイナリを再コンパイルします…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o liminwall ./cmd/liminwall
  else
    warn "npm が見つかりません。フロントエンドを埋め込まないバックエンドだけをコンパイルします（フロントエンドは npm run dev で別途実行してください）"
    CGO_ENABLED=0 go build -o liminwall ./cmd/liminwall
  fi
  ok "コンパイル完了 → ./liminwall"
  warn "変更を適用するには、実行中の liminwall プロセスを再起動してください（再起動時に schema を自動でマイグレーションします）"
}

# 読み込まれた（source）ときは、ここで戻る。試験は関数だけを使う（scripts/tests/test_update_sh.py）。
# （return が通るのは、読み込まれたときだけ。標準入力から流して実行したときも、メニューへ進む。）
if (return 0 2>/dev/null); then return 0; fi

echo "=============================="
echo "  Liminwall 更新"
echo "  1) Docker 更新（新しいイメージを取得して再構成）"
echo "  2) ローカル更新（go で再コンパイル）"
echo "=============================="
case "$(ask '選択' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "無効な選択です" ;;
esac
