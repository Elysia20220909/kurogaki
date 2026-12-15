#!/bin/sh
# 下書きのリリースに署名して公開する。release.yml がタグから作った下書きに対して、
# 管理者の手元で実行する（秘密鍵は GitHub に置かない）。
#
# 使い方: scripts/release/sign-release.sh v1.2.3
#   LIMINWALL_RELEASE_KEY     Ed25519 秘密鍵（既定: ~/.config/liminwall-release/release.pem）
#   LIMINWALL_RELEASE_PQ_KEY  ML-DSA-87 秘密鍵（既定: ~/.config/liminwall-release/release-mldsa87.key.pem、RFC 0008）
#   LIMINWALL_RELEASE_PQ_PUB  ML-DSA-87 公開鍵（既定: ~/.config/liminwall-release/release-mldsa87.pub.pem）
#   LIMINWALL_BIN             ML-DSA-87 署名に使う liminwall バイナリ（既定: ./liminwall）
#   LIMINWALL_REQUIRE_PQ_SIGN 既定 1（ML-DSA-87 鍵が無い場合に失敗させる。0 で明示的に省略可）
#
# 必要なもの: gh（ログイン済み）、openssl 3 以降、liminwall バイナリ（ML-DSA-87 署名用）。
set -eu

tag=${1:?使い方: scripts/release/sign-release.sh vMAJOR.MINOR.PATCH}
repo=Elysia20220909/liminwall
key=${LIMINWALL_RELEASE_KEY:-$HOME/.config/liminwall-release/release.pem}
pq_key=${LIMINWALL_RELEASE_PQ_KEY:-$HOME/.config/liminwall-release/release-mldsa87.key.pem}
pq_pub=${LIMINWALL_RELEASE_PQ_PUB:-$HOME/.config/liminwall-release/release-mldsa87.pub.pem}
liminwall_bin=${LIMINWALL_BIN:-./liminwall}
require_pq=${LIMINWALL_REQUIRE_PQ_SIGN:-1}
[ -r "$key" ] || { echo "秘密鍵を読めません: $key" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

gh release download "$tag" --repo "$repo" --pattern SHA256SUMS --dir "$tmp"
echo "署名する SHA256SUMS:"
cat "$tmp/SHA256SUMS"

openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp/SHA256SUMS" -out "$tmp/sig.bin"
# 上げる前に、自分の署名を自分の公開鍵で確かめる。
openssl pkey -in "$key" -pubout -out "$tmp/pub.pem"
openssl pkeyutl -verify -rawin -pubin -inkey "$tmp/pub.pem" -in "$tmp/SHA256SUMS" -sigfile "$tmp/sig.bin" >/dev/null
openssl base64 -A -in "$tmp/sig.bin" > "$tmp/SHA256SUMS.sig"

gh release upload "$tag" "$tmp/SHA256SUMS.sig" --repo "$repo"

if [ -r "$pq_key" ]; then
  [ -x "$liminwall_bin" ] || { echo "ML-DSA-87 署名用の liminwall バイナリを実行できません: $liminwall_bin" >&2; exit 1; }
  "$liminwall_bin" pq sign -key "$pq_key" -in "$tmp/SHA256SUMS" -out "$tmp/SHA256SUMS.mldsa87.sig"
  if [ -n "$pq_pub" ] && [ -r "$pq_pub" ]; then
    "$liminwall_bin" pq verify -pub "$pq_pub" -in "$tmp/SHA256SUMS" -sig "$tmp/SHA256SUMS.mldsa87.sig"
  fi
  gh release upload "$tag" "$tmp/SHA256SUMS.mldsa87.sig" --repo "$repo"
  echo "ハイブリッド署名（Ed25519 + ML-DSA-87）をアップロードしました"
elif [ "$require_pq" = "1" ]; then
  echo "LIMINWALL_REQUIRE_PQ_SIGN=1 ですが ML-DSA-87 秘密鍵を読めません: $pq_key" >&2
  exit 1
fi

# ここで初めて /releases/latest に出て、利用者の更新確認に届く。
gh release edit "$tag" --repo "$repo" --draft=false
echo "公開しました: $tag"
