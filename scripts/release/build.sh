#!/usr/bin/env bash
# Liminwall cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./scripts/release/build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   LIMINWALL_TARGET_OS=linux             One target OS in single-target mode.
#   LIMINWALL_TARGET_ARCH=amd64           One target arch in single-target mode.
#   LIMINWALL_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   LIMINWALL_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   LIMINWALL_OUTPUT=/path/to/liminwall       Explicit binary path in single-target mode.
#   LIMINWALL_OUTPUT_DIR=dist             Directory for default binary paths.
#   LIMINWALL_PACKAGE=1                   Create a zip archive for each target.
#   LIMINWALL_PACKAGE_DIR=dist            Directory for release archives.
#   LIMINWALL_COMPRESS=off                UPX mode: off, auto, or required.
#   LIMINWALL_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   LIMINWALL_SKIP_FRONTEND=1             Reuse internal/core/server/webui/dist (for CI artifact builds).
#   LIMINWALL_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   LIMINWALL_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
使い方:
  ./scripts/release/build.sh                         現在のシステム・現在のアーキテクチャでコンパイル
  ./scripts/release/build.sh --target linux/amd64   指定した対象を一つコンパイル
  ./scripts/release/build.sh --release               対応するすべての対象をコンパイルしてパッケージ化

オプション:
  --release              Linux, macOS, Windows の amd64/arm64 をビルドして zip を作成
  --target OS/ARCH       単一の対象を指定します。例: windows/amd64
  --upx                  UPX でバイナリを強制圧縮します（一部の Linux 環境では互換性に影響することがあります）
  --no-compress          UPX を使わず Go linker だけで縮小したあと zip を圧縮
  --help                 ヘルプを表示

複数対象の一覧は LIMINWALL_TARGETS で上書きできます。例:
  LIMINWALL_TARGETS=linux/amd64,windows/amd64 ./scripts/release/build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
LIMINWALL_RELEASE="${LIMINWALL_RELEASE:-0}"
LIMINWALL_COMPRESS="${LIMINWALL_COMPRESS:-off}"
LIMINWALL_PACKAGE="${LIMINWALL_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      LIMINWALL_RELEASE=1
      LIMINWALL_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target には OS/ARCH 引数が必要です"
      target_arg="$2"
      case "$target_arg" in
        */*)
          LIMINWALL_TARGET_OS="${target_arg%%/*}"
          LIMINWALL_TARGET_ARCH="${target_arg##*/}"
          LIMINWALL_TARGETS="$target_arg"
          ;;
        *) die "対象は OS/ARCH 形式である必要があります。例: linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      LIMINWALL_COMPRESS=0
      shift
      ;;
    --upx)
      LIMINWALL_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "不明な引数です: $1（使い方は --help を参照）" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go が見つかりません（このプロジェクトには Go 1.26 以上が必要です）"

LIMINWALL_GOSUMDB="${LIMINWALL_GOSUMDB:-sum.golang.org}"
if [ -z "${LIMINWALL_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    LIMINWALL_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    LIMINWALL_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
LIMINWALL_BUILD_VERSION="${LIMINWALL_BUILD_VERSION#v}"
LIMINWALL_OUTPUT_DIR="${LIMINWALL_OUTPUT_DIR:-dist}"
LIMINWALL_PACKAGE_DIR="${LIMINWALL_PACKAGE_DIR:-$LIMINWALL_OUTPUT_DIR}"
LIMINWALL_UPX_ARGS="${LIMINWALL_UPX_ARGS:---best --lzma}"

if [ "${LIMINWALL_RELEASE}" = "1" ]; then
  LIMINWALL_TARGETS="${LIMINWALL_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  LIMINWALL_TARGET_OS="${LIMINWALL_TARGET_OS:-$(GOSUMDB="$LIMINWALL_GOSUMDB" go env GOOS)}"
  LIMINWALL_TARGET_ARCH="${LIMINWALL_TARGET_ARCH:-$(GOSUMDB="$LIMINWALL_GOSUMDB" go env GOARCH)}"
  LIMINWALL_TARGETS="${LIMINWALL_TARGETS:-${LIMINWALL_TARGET_OS}/${LIMINWALL_TARGET_ARCH}}"
fi

if [ "${LIMINWALL_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d internal/core/server/webui/dist ] || die "LIMINWALL_SKIP_FRONTEND=1 ですが internal/core/server/webui/dist がありません"
else
  command -v npm >/dev/null 2>&1 || die "npm が見つかりません（フロントエンドの静的ビルドには Node.js/npm が必要です）"
  command -v rsync >/dev/null 2>&1 || die "rsync が見つかりません"
  info "フロントエンドの静的リソースをビルドします"
  if [ "${LIMINWALL_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci --ignore-scripts)
  fi
  (cd web && npm run build:static)
  info "フロントエンドのリソースを internal/core/server/webui/dist へ同期します"
  mkdir -p internal/core/server/webui/dist
  rsync -a --delete web/out/ internal/core/server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$LIMINWALL_COMPRESS" in
    0|off|false|none)
      info "UPX をスキップします: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "LIMINWALL_COMPRESS は off, auto, required のいずれかである必要があります" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$LIMINWALL_COMPRESS" = "required" ]; then
      die "LIMINWALL_COMPRESS=required ですが upx が見つかりません"
    fi
    warn "upx が見つからないため、linker 圧縮の結果をそのまま残します: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$LIMINWALL_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$LIMINWALL_COMPRESS" = "required" ]; then
      die "UPX 圧縮に失敗しました: $binary"
    fi
    warn "UPX がこの対象形式に対応していないため、圧縮していないバイナリをそのまま残します: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX 圧縮完了: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="liminwall-${LIMINWALL_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${LIMINWALL_PACKAGE_DIR}/${package_name}"
  archive="${LIMINWALL_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "パッケージ化には zip が必要です"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # デーモン起動スクリプトが正式な入口です。画面のワンクリック更新は、プロセス終了後にこのスクリプトが再起動して初めて動きます。
  # liminwall 本体を直接実行すると、更新後に再起動されません。対象システムに合う一式だけを含めます。
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$LIMINWALL_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "リリースアーカイブ: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "不正な対象です: $target（OS/ARCH 形式である必要があります）" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "未対応のシステムです: $goos（linux, darwin, windows に対応）" ;;
  esac

  binary_name="liminwall"
  [ "$goos" = "windows" ] && binary_name="liminwall.exe"
  if [ -n "${LIMINWALL_OUTPUT:-}" ] && [ "$LIMINWALL_RELEASE" != "1" ]; then
    output="$LIMINWALL_OUTPUT"
  else
    output="${LIMINWALL_OUTPUT_DIR}/liminwall-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "${goos}/${goarch} をコンパイル、バージョン ${LIMINWALL_BUILD_VERSION}"
  GOSUMDB="$LIMINWALL_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${LIMINWALL_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/liminwall

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$LIMINWALL_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "コンパイル完了: $output"
}

write_checksums() {
  [ "$LIMINWALL_PACKAGE" = "1" ] || return 0
  checksum_file="$LIMINWALL_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$LIMINWALL_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$LIMINWALL_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum も shasum も見つからないため SHA256SUMS をスキップします"
    return 0
  fi
  ok "チェックサムファイル: $checksum_file"
}

mkdir -p "$LIMINWALL_OUTPUT_DIR"
if [ "$LIMINWALL_PACKAGE" = "1" ]; then mkdir -p "$LIMINWALL_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$LIMINWALL_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "LIMINWALL_TARGETS は空にできません"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$LIMINWALL_PACKAGE" = "1" ]; then
  write_checksums
  info "リリースパッケージを作成しました: $LIMINWALL_PACKAGE_DIR"
fi
