#!/bin/sh
# `go list ./...` と同じパッケージを、web/node_modules などを歩かずに並べる。
# web/ には go.mod がないので、Go は ./... を展開するとき web/node_modules の数万のファイルまで歩き、
# 手元（とくに Windows）では、それだけで数十秒から数分かかる。go の道具には、これで明示して渡す。
#   go test $(./scripts/ci/go-packages.sh)
#   go vet -tags offensive $(./scripts/ci/go-packages.sh -tags offensive)
# 引数は go list にそのまま渡す（-tags など）。CI の go ジョブが、./... の結果と一致することを確かめる。
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"

# Go の決まりと同じく、testdata と、. か _ で始まるディレクトリは見ない。
# node_modules には .go のファイルがない前提で歩かない（Go は歩くだけで、パッケージとしては拾わない）。
files=$(find . \( -name node_modules -o -name testdata -o -name '.?*' -o -name '_*' \) -prune \
  -o -type f \( -name '*.go' -o -name go.mod \) -print)
# 入れ子の go.mod があれば、その下は別のモジュールなので ./... には入らない。同じく除く。
dirs=$(printf '%s\n' "$files" | awk '
  { dir = $0; sub(/\/[^\/]*$/, "", dir) }
  /\/go\.mod$/ { if (dir != ".") nested[dir] = 1; next }
  { found[dir] = 1 }
  END {
    for (d in found) {
      skip = 0
      # Go のモジュールモードの ./... は、モジュール直下の vendor/ 配下（./vendor/*）を省く（./vendor 自体は残す）。
      if (index(d, "./vendor/") == 1) skip = 1
      for (n in nested) if (d == n || index(d, n "/") == 1) skip = 1
      if (!skip) print d
    }
  }' | sort)
[ -n "$dirs" ] || exit 0
# ./... は、ビルドの条件ですべてのファイルが外れるディレクトリを黙って飛ばす。明示すると誤りになるので、
# -e で一覧を取り、そういうディレクトリだけを除く。ほかの誤り（構文の誤りなど）があるパッケージは残し、
# それを受け取った go の道具が誤りを出す。
# shellcheck disable=SC2086 # ディレクトリの名前に空白は入らない。
pkgs=$(go list -e "$@" \
  -f '{{if or .GoFiles .CgoFiles .TestGoFiles .XTestGoFiles (not .IgnoredGoFiles) (not .Error)}}{{.ImportPath}}{{end}}' \
  $dirs)
printf '%s\n' "$pkgs" | sed '/^$/d'
