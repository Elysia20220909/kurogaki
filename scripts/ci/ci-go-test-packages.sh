#!/bin/sh
# CI の go ジョブ：Go のパッケージごとに新しいデータベースを作り、パッケージを並べてテストする。
# パッケージ同士が DB を共有すると干渉するため（docs/guides/local-development.md）、DB はパッケージごとに分ける。
# テストが取る advisory lock も DB ごとに効くので、別々の DB のパッケージを並べても互いを待たない。
# 出力はパッケージごとにまとめ、終わったあとに go list の順で表示する（並べた出力が混ざらないように）。
# 落ちたパッケージがあっても全部を動かし、最後に一覧を出して 1 で終わる。
#
# 使い方: PGHOST・PGUSER（createdb と dropdb が使う）を設定して ./scripts/ci-go-test-packages.sh
#   LIMINWALL_TEST_JOBS  同時に動かすパッケージの数（既定は CPU の数）
set -eu

# パッケージ 1 つ分。xargs がこのスクリプト自身を `--one <パッケージ> <出力先>` で呼ぶ。
if [ "${1:-}" = --one ]; then
  pkg=$2 out=$3
  db="ci_$(printf '%s' "$pkg" | sha256sum | cut -c1-16)"
  started=$(date +%s)
  createdb "$db"
  dsn="postgres://liminwall@localhost:5432/${db}?sslmode=disable"
  status=0
  LIMINWALL_PG_DSN="$dsn" LIMINWALL_AUTH_TEST_PG_DSN="$dsn" go test -count=1 -timeout 10m "$pkg" >"$out/$db.log" 2>&1 || status=$?
  dropdb "$db"
  printf '%s\n' "$status" >"$out/$db.status"
  if [ "$status" -eq 0 ]; then result=ok; else result=FAIL; fi
  printf '%-4s %s (%ss)\n' "$result" "$pkg" "$(($(date +%s) - started))"
  exit 0
fi

jobs=${LIMINWALL_TEST_JOBS:-$(nproc)}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

pkgs=$(go list ./...)
printf '%s 個のパッケージを、同時に %s 個ずつテストします。\n' "$(printf '%s\n' "$pkgs" | wc -l)" "$jobs"
# いちばん時間のかかる server と db を先に始め、全体の長さをその 2 つに近づける。
printf '%s\n' "$pkgs" |
  awk '/\/(server|db)$/ { print; next } { rest[++n] = $0 } END { for (i = 1; i <= n; i++) print rest[i] }' |
  xargs -P "$jobs" -I{} sh "$0" --one {} "$out" || true

failed=
for pkg in $pkgs; do
  db="ci_$(printf '%s' "$pkg" | sha256sum | cut -c1-16)"
  cat "$out/$db.log" 2>/dev/null || true
  # 結果が残っていなければ（createdb などが失敗した）、落ちたものとして数える。
  if [ "$(cat "$out/$db.status" 2>/dev/null || true)" != 0 ]; then
    failed="$failed $pkg"
  fi
done
if [ -n "$failed" ]; then
  # shellcheck disable=SC2086 # パッケージの名前に空白は入らない。1 つずつ 1 行にする。
  printf 'テストが失敗したパッケージ: %s\n' $failed >&2
  exit 1
fi
