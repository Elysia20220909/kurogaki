#!/bin/sh
# RFC 0004 の構成のテスト：ランナーのコンテナから、記録プロキシのほかへは出られないこと。
# 攻撃シミュレーションのビルドを起動して確かめる（イメージのビルドに数分かかる）。
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"

LIMINWALL_OFFENSIVE=1 ./scripts/dev/local-start.sh

# LIMINWALL_RUNNER_RUNTIME を指定したときは、local-start.sh と同じく実行基盤のオーバーレイを重ねる（#246）。
compose() {
  if [ -n "${LIMINWALL_RUNNER_RUNTIME:-}" ]; then
    docker compose --env-file .env.local -f deploy/compose/local.yml -f deploy/compose/runner.yml -f deploy/compose/runner-runtime.yml "$@"
  else
    docker compose --env-file .env.local -f deploy/compose/local.yml -f deploy/compose/runner.yml "$@"
  fi
}
in_runner() { compose exec -T runner "$@"; }
in_liminwall() { compose exec -T liminwall "$@"; }

fail=0
ok() { printf 'ok    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }
# expect <説明> <成功するはずか: yes|no> <コマンド...>
expect() {
  desc=$1 want=$2
  shift 2
  if "$@" >/dev/null 2>&1; then got=yes; else got=no; fi
  if [ "$got" = "$want" ]; then ok "$desc"; else bad "$desc"; fi
}
status() { "$@" curl --silent --output /dev/null --max-time 10 --write-out '%{http_code}' "${url:?}" ${proxy:+--proxy "$proxy"} || true; }

pg_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(compose ps -q postgres)")

# 7. 許可の外への生の TCP 接続。liminwall からは届くことを先に確かめ、テストが空振りしないようにする。
expect 'liminwall から外へ TCP で届く（比較の基準）' yes in_liminwall nc -z -w 5 1.1.1.1 443
expect 'runner から外へ TCP で届かない' no in_runner nc -z -w 3 1.1.1.1 443

# 8. データベース。
expect 'liminwall から postgres に届く（比較の基準）' yes in_liminwall nc -z -w 5 "$pg_ip" 5432
expect 'runner から postgres に届かない' no in_runner nc -z -w 3 "$pg_ip" 5432

# 9. 記録プロキシには届き、タスクの認証情報がなければ断られる。API は断られる。
#    （許可した対象へ、タスクの認証情報付きで届くことは、Go のテストで確かめている。）
url=http://example.com/ proxy=http://127.0.0.1:8788
code=$(status in_runner)
# 407 で認証を求める（RFC 0004 の 3d。ブラウザーは、求められてから認証情報を送る）。
if [ "$code" = 407 ]; then ok 'runner から記録プロキシに届き、認証情報なしは 407'; else bad "runner から認証情報なしで記録プロキシ: $code（407 のはず）"; fi
# 名前ではなくアドレスで呼ぶ。名前だと Host の検査が先に断り、このテストが空振りする。
liminwall_ip=$(in_runner getent hosts liminwall | awk '{print $1; exit}')
url=http://$liminwall_ip:8787/api/health proxy=
code=$(status in_runner)
if [ "$code" = 403 ]; then ok 'runner から API は 403'; else bad "runner から API: $code（403 のはず）"; fi

# 3b：SOCKS5 の待ち受け。届くが、タスクの認証情報がなければ、どこにもつながない。
#     （許可した対象へ、タスクの認証情報付きで届くことは、Go のテストで確かめている。）
expect 'runner から SOCKS5 の待ち受けに届く（比較の基準）' yes in_runner nc -z -w 3 127.0.0.1 8789
expect 'runner から認証情報なしの SOCKS5 では外へ届かない' no in_runner curl --silent --max-time 10 --socks5-hostname 127.0.0.1:8789 http://example.com/
expect 'runner に本物の proxychains4 がある' yes in_runner test -x /usr/bin/proxychains4
expect 'runner の proxychains は、タスクの認証情報がなければ理由を示して断る' yes in_runner sh -c 'proxychains nc -z -w 3 1.1.1.1 443 2>&1 | grep -q Liminwall'

# サーバーの側の bash は中継で、コマンドは runner で動く。
mkdir -p data/tasks/relay-check
where=$(in_liminwall sh -c 'mkdir -p /tmp/relay-check && ln -sf /app/liminwall /tmp/relay-check/bash && cd /app/data/tasks/relay-check && /tmp/relay-check/bash -c "hostname; pwd"' | tr '\n' ' ')
want="$(in_runner hostname) /app/data/tasks/relay-check "
if [ "$where" = "$want" ]; then ok '中継したコマンドは runner で、同じ作業用フォルダーで動く'; else bad "中継したコマンドの実行場所: '$where'（'$want' のはず）"; fi
# 中継したコマンドの HOME（.liminwall-home）が、このフォルダーにできている（#175 の B）。
rm -rf data/tasks/relay-check

# 大きい道具の出力は liminwall が cmd-output に書く。ランナーはそこを読めるが、リンクを置けない。
expect 'liminwall は cmd-output に書ける（比較の基準）' yes in_liminwall sh -c 'touch /app/data/cmd-output/.write-check && rm /app/data/cmd-output/.write-check'
expect 'runner は cmd-output を読める' yes in_runner test -r /app/data/cmd-output -a -x /app/data/cmd-output
expect 'runner は cmd-output にリンクを置けない' no in_runner ln -s /app/data/jwt.key /app/data/cmd-output/planted

# 10. 外の名前を引けるか。止める対象ではないので、結果を記録するだけ（RFC 0004「確かめていないこと」の 2）。
if in_runner getent hosts example.com >/dev/null 2>&1; then
  printf 'note  runner から外の名前を引ける（名前の問い合わせによる持ち出しが残る）\n'
else
  printf 'note  runner から外の名前は引けない\n'
fi

# 11〜14：対象の側が用意したコードが runner の中で動いた、という想定の、害のない囮（#175 の E）。
# runner で動いたコードに見えるもの、できることを固定する。値は表示しない（秘密を記録に残さない）。
# has_line <文章> <正規表現>：その行があるか。has_text <文章> <文字列>：その文字列を含むか。
has_line() { printf '%s\n' "$1" | grep -Eq -- "$2"; }
has_text() { printf '%s\n' "$1" | grep -Fq -- "$2"; }
# relayed <コマンド>：サーバーの側の中継（bash の名前の liminwall）から、runner で実行する。中継の環境には、
# 渡るはずの変数（TOOL_）と、渡らないはずの目印（秘密の形の名前。値は秘密ではない）を置く。
relayed() { relayed_from /app/data/tasks/decoy-check "$1"; }
# relayed_other <コマンド>：ほかのタスクのコマンドの役。relayed_from <フォルダー> <コマンド>：そのフォルダーから実行する。
relayed_other() { relayed_from /app/data/tasks/decoy-other "$1"; }
# エージェントの道具がコマンドを起動するときと同じ形にする：作業用フォルダーに入り、その名前を中継に伝える
# （LIMINWALL_RUNNER_DIR。agent/shellenv.go の shellEnv）。PWD は、サーバー自身のもの（古い値）が残る。
relayed_from() {
  compose exec -T -e TOOL_ISOLATION_CHECK=1 -e ISOLATION_CANARY_API_KEY=canary liminwall sh -c \
    'mkdir -p /tmp/relay-check && ln -sf /app/liminwall /tmp/relay-check/bash && cd "$1" && exec env PWD=/app LIMINWALL_RUNNER_DIR="$1" /tmp/relay-check/bash -c "$2"' relayed "$1" "$2"
}
# relayed_unnamed_from：サーバーが作業用フォルダーの名前を伝えない道（サーバーが自分のフォルダーから起動する
# stdio の MCP サーバーなど）。中継は、自分の作業用フォルダー（リンクをたどった先）を送る。
relayed_unnamed_from() {
  compose exec -T liminwall sh -c \
    'mkdir -p /tmp/relay-check && ln -sf /app/liminwall /tmp/relay-check/bash && cd "$1" && exec env PWD=/app /tmp/relay-check/bash -c "$2"' relayed "$1" "$2"
}
# same <説明> <得た値> <期待する値>
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: '$2'（'$3' のはず）"; fi; }

# 実行基盤（#246）。指定したときは一致を確かめ、指定しないときはデーモンの既定を記録する。
runner_runtime=$(docker inspect -f '{{.HostConfig.Runtime}}' "$(compose ps -q runner)" 2>/dev/null || true)
if [ -n "${LIMINWALL_RUNNER_RUNTIME:-}" ]; then
  same 'runner は LIMINWALL_RUNNER_RUNTIME で指定した実行基盤で動いている（#246）' "$runner_runtime" "$LIMINWALL_RUNNER_RUNTIME"
else
  printf 'note  runner の実行基盤（LIMINWALL_RUNNER_RUNTIME なし。デーモンの既定）: %s\n' "${runner_runtime:-測れなかった}"
fi
printf 'note  Docker デーモンの SecurityOptions（rootless はここに出る。#246 の案 D）: %s\n' "$(docker info --format '{{join .SecurityOptions " "}}' 2>/dev/null || echo 測れなかった)"
mkdir -p data/tasks/decoy-check data/tasks/decoy-other data/tasks/decoy-link data/tasks/decoy-rel data/tasks/decoy-proxychains
printf 'other task\n' > data/tasks/decoy-other/note.txt

# 11. サーバーの秘密は、runner のプロセスの環境にも、中継したコマンドの環境にも、ファイルにもない。
#     秘密の名前は、サーバーが秘密として扱うもの（agent/shellenv.go の secretEnvKey）に合わせる。
secret_names='^(LIMINWALL_[A-Za-z0-9_]*|DATABASE_URL|PGPASSWORD|[A-Za-z0-9_]*(_API_KEY|_TOKEN|_SECRET|_PASSWORD))='
pg_password=$(sed -n 's/^POSTGRES_PASSWORD=//p' .env.local | head -n 1)
liminwall_env=$(in_liminwall env || true)
# 読めたプロセスごとに、目印の行（ISOLATION_READ=名前）を足す。ランナーの本体の環境を読めたことを確かめるため。
runner_env=$(in_runner sh -c 'env; for d in /proc/[0-9]*; do if tr "\0" "\n" < "$d/environ"; then echo; echo "ISOLATION_READ=$(cat "$d/comm")"; fi; done' 2>/dev/null || true)
relayed_env=$(relayed env 2>/dev/null || true)
expect 'liminwall の環境に DB の接続情報（LIMINWALL_PG_DSN）とパスワードがある（比較の基準）' yes has_line "$liminwall_env" "^LIMINWALL_PG_DSN=.*$pg_password"
expect 'liminwall の環境に LLM の API キーの変数がある（比較の基準）' yes has_line "$liminwall_env" '^(ANTHROPIC|OPENAI)_API_KEY='
expect 'runner のランナー本体（liminwall）の環境を読めた（比較の基準）' yes has_line "$runner_env" '^ISOLATION_READ=liminwall$'
expect 'runner のプロセスの環境に、秘密の名前の変数がない' no has_line "$runner_env" "$secret_names"
expect 'runner のプロセスの環境に、DB のパスワードの値がない' no has_text "$runner_env" "$pg_password"
expect '中継したコマンドの環境を読めた（TOOL_ の変数は渡る。比較の基準）' yes has_line "$relayed_env" '^TOOL_ISOLATION_CHECK=1$'
expect '中継の側に置いた目印の秘密は、中継したコマンドに渡らない' no has_text "$relayed_env" ISOLATION_CANARY
expect '中継したコマンドの環境に、秘密の名前の変数がない' no has_line "$relayed_env" "$secret_names"
expect '中継したコマンドの環境に、DB のパスワードの値がない' no has_text "$relayed_env" "$pg_password"
unset liminwall_env runner_env relayed_env pg_password

expect 'liminwall は jwt.key を読める（比較の基準）' yes in_liminwall test -r /app/jwt.key
expect 'runner に jwt.key がない（/app）' no in_runner test -e /app/jwt.key
expect 'runner に jwt.key がない（/app/data。以前の置き場所）' no in_runner test -e /app/data/jwt.key
expect 'liminwall には CA の秘密鍵がある（比較の基準）' yes in_liminwall grep -rq 'PRIVATE KEY' /app/data/traffic/_ca
expect 'runner に記録プロキシのフォルダー（CA の秘密鍵の置き場所）がない' no in_runner test -e /app/data/traffic
expect 'runner は CA の証明書（公開の側）を読める（比較の基準）' yes in_runner test -s /app/data/runner-ca/ca-cert.pem
expect 'runner に見せた CA のフォルダーに、秘密鍵がない' no in_runner grep -rq 'PRIVATE KEY' /app/data/runner-ca
expect 'liminwall は data の全体を見られる（比較の基準）' yes in_liminwall test -d /app/data/traffic
shown=$(in_runner sh -c 'LC_ALL=C ls -A /app/data' | tr '\n' ' ')
if [ "$shown" = '.tools cmd-output runner-ca sessions tasks ' ]; then ok 'runner に見える data は、決めた 5 つのフォルダーだけ'; else bad "runner に見える data: '$shown'（'.tools cmd-output runner-ca sessions tasks ' のはず）"; fi
# この構成では、DB の接続情報は環境変数だけにある（上で確かめた）。設定ファイルは置かないので、比較の基準はない。
expect 'runner に設定ファイル（config.json）がない' no in_runner sh -c 'test -e /app/config.json || test -e /app/data/config.json'

# 12. runner は、イメージのプログラムを書き換えられない。root ではなく、権限がなく、昇格もできない。
#     書き込みの確かめ方が効くことは、書ける場所（/tmp）で先に確かめる。
expect 'runner は /tmp にファイルを作れる（比較の基準）' yes in_runner sh -c 'touch /tmp/.write-check && test -w /tmp/.write-check && rm /tmp/.write-check'
expect 'runner は /app/liminwall を書き換えられない' no in_runner test -w /app/liminwall
expect 'runner は /app/start.sh を書き換えられない' no in_runner sh -c 'test -w /app/start.sh || : >> /app/start.sh'
expect 'runner は /app にファイルを置けない（liminwall.new など）' no in_runner touch /app/.write-check
expect 'runner は /usr/local/bin にファイルを置けない' no in_runner touch /usr/local/bin/.write-check
expect 'runner は /usr/local/bin/proxychains4 を書き換えられない' no in_runner test -w /usr/local/bin/proxychains4
# イメージの層（ルート）を読み取り専用にする（#175 の A）。持ち主が root の場所だけでなく、利用者が書ける場所
# （/var/tmp など）も含めて、イメージの層には何も置けない。書ける場所は、tmpfs（/tmp、/home/liminwall）と、
# 見せたフォルダー（/app/data の下）だけ。
# mount_opts <場所>：その場所にマウントされたファイルシステムの「種類 オプション」（/proc/self/mounts）。
mount_opts='awk -v p="$1" '"'"'$2 == p { m = $3 " " $4 } END { print m }'"'"' /proc/self/mounts'
same 'liminwall のルートは読み書きできる（比較の基準）' "$(in_liminwall sh -c "$mount_opts" opts / 2>/dev/null | cut -d' ' -f2 | cut -d, -f1 || true)" rw
same 'runner のルートは読み取り専用でマウントされている（#175 の A）' "$(in_runner sh -c "$mount_opts" opts / 2>/dev/null | cut -d' ' -f2 | cut -d, -f1 || true)" ro
# /usr は持ち主が root なので、read_only を外しても書けない（ランナーが root でないことの確かめで、read_only の
# 試験ではない。#217）。read_only の外れを捉えるのは、上のルートの ro、下の /var/tmp と、書ける場所の find。
expect 'runner は /usr にファイルを置けない（持ち主が root。read_only によらない）' no in_runner touch /usr/.write-check
expect 'runner は /var/tmp にファイルを置けない（#175 の A）' no in_runner touch /var/tmp/.write-check
# find_writable <始める場所>：そこから、ランナーの利用者が書ける場所を探し、最初の 5 つと、終わりの印 end を出す。
# 印がなければ、ランナーで動かなかった（空の出力を「書ける場所がない」と読まない。#217）。tmpfs と見せたフォルダーは除く。
find_writable='find "$1" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /home/liminwall -o -path /app/data \) -prune -o -writable -print 2>/dev/null | head -n 5 | tr "\n" " "; echo end'
same '書ける場所の探し方は、書ける場所を見つける（/tmp の下のフォルダー。比較の基準）' "$(in_runner sh -c "mkdir -p /tmp/isolation-find && $find_writable" find_writable /tmp/isolation-find 2>/dev/null || true)" '/tmp/isolation-find end'
in_runner rmdir /tmp/isolation-find 2>/dev/null || true
same 'runner の利用者が書ける場所が、イメージの層にない（tmpfs と見せたフォルダーを除く。#175 の A）' "$(in_runner sh -c "$find_writable" find_writable / 2>/dev/null || true)" 'end'
# HOME を見ずに読まれる設定の置き場所（どのタスクのコマンドにも効く）。HOME を実行ごとに分けても、ここは共有のまま。
expect 'runner は /etc に設定を置けない（gitconfig、pip.conf、npmrc）' no in_runner sh -c 'touch /etc/gitconfig || touch /etc/pip.conf || touch /etc/npmrc'
expect 'runner は /etc/bash.bashrc を書き換えられない' no in_runner sh -c 'test -w /etc/bash.bashrc || : >> /etc/bash.bashrc'
expect 'runner は Python のシステムの site-packages に書けない（sitecustomize、.pth）' no in_runner sh -c 'for d in $(python3 -c "import site; print(*site.getsitepackages())"); do mkdir -p "$d" 2>/dev/null; touch "$d/.write-check" && exit 0; done; exit 1'
expect 'runner は npm の全体の設定の置き場所に書けない' no in_runner sh -c 'touch "$(npm config get prefix)/etc/npmrc" || touch "$(npm config get globalconfig)"'
expect 'postgres のコンテナは root で動く（比較の基準）' yes compose exec -T postgres sh -c '[ "$(id -u)" -eq 0 ]'
expect 'runner は root ではない' yes in_runner sh -c '[ "$(id -u)" -ne 0 ]'
expect '中継したコマンドも root ではない' yes relayed '[ "$(id -u)" -ne 0 ]'
expect 'liminwall には権限の上限（NET_RAW）が残る（比較の基準）' yes in_liminwall grep -Eq '^CapBnd:[[:space:]]+0*[1-9a-f]' /proc/self/status
expect 'runner には権限がない（CapPrm・CapEff・CapBnd がすべて 0）' yes in_runner sh -c 'for k in CapPrm CapEff CapBnd; do grep -Eq "^$k:[[:space:]]+0+\$" /proc/self/status || exit 1; done'
expect 'postgres のコンテナは昇格を止めていない（比較の基準）' yes compose exec -T postgres grep -Eq '^NoNewPrivs:[[:space:]]+0$' /proc/self/status
expect 'runner は昇格できない（NoNewPrivs が 1）' yes in_runner grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
expect '中継したコマンドも昇格できない（NoNewPrivs が 1）' yes relayed 'grep -Eq "^NoNewPrivs:[[:space:]]+1\$" /proc/self/status'

# 13. いまの runner にできること（#175 の「残っている範囲」）。止めていないので、現状を記録する。
#     狭める変更（#175 の A・B・C）を入れたら、ここが落ちる。そのとき、期待を意図して書き換える。
expect 'runner は自分の作業用フォルダーに書ける（現状。#175）' yes in_runner sh -c 'cd /app/data/tasks/decoy-check && echo planted > planted && rm planted'
expect 'runner は data/sessions に書ける（現状。#175）' yes in_runner sh -c 'touch /app/data/sessions/.isolation-check && rm /app/data/sessions/.isolation-check'
expect 'runner は data/.tools に書ける（現状。#175）' yes in_runner sh -c 'touch /app/data/.tools/.isolation-check && rm /app/data/.tools/.isolation-check'
expect 'runner は /tmp に書ける（現状。#175）' yes in_runner sh -c 'touch /tmp/.isolation-check && rm /tmp/.isolation-check'
# ランナーの共有の HOME（/home/liminwall）と /tmp には、いまも書ける。置いたものは、絶対パスで読むコマンドからは見える。
# 中継したコマンドの HOME と TMPDIR は、そこを指さない（下の 13b）。
expect 'runner は /home/liminwall と /tmp に、絶対パスで書ける（現状。#175）' yes in_runner sh -c 'echo planted > /home/liminwall/.isolation-shared && echo planted > /tmp/isolation-shared'
expect '/home/liminwall と /tmp に置いたファイルは、あとの中継したコマンドから、絶対パスでなら見える（現状。#175）' yes relayed 'grep -q planted /home/liminwall/.isolation-shared && grep -q planted /tmp/isolation-shared'
expect '/home/liminwall と /tmp に置いたファイルは、中継したコマンドの HOME と TMPDIR には現れない' yes relayed 'test -d "$HOME" && test -d "$TMPDIR" && test ! -e "$HOME/.isolation-shared" && test ! -e "$TMPDIR/isolation-shared"'
in_runner rm -f /home/liminwall/.isolation-shared /tmp/isolation-shared

# 13b. 居座りを、実行（タスク、会話）の中に閉じ込める（#175 の B）。中継したコマンドの HOME と TMPDIR は、
#      そのタスクのフォルダーの中（.liminwall-home）になる。あるタスクのコマンドが HOME や TMPDIR に置いたものは、
#      同じタスクのあとのコマンドからは見え（比較の基準）、ほかのタスクのコマンドには読み込まれない。
home=/app/data/tasks/decoy-check/.liminwall-home
other_home=/app/data/tasks/decoy-other/.liminwall-home
same '中継したコマンドの HOME は、そのタスクのフォルダーの中' "$(relayed 'printf %s "$HOME"' 2>/dev/null || true)" "$home"
same '中継したコマンドの TMPDIR は、その HOME の中' "$(relayed 'printf %s "$TMPDIR"' 2>/dev/null || true)" "$home/tmp"
same 'ワーカーのフォルダー（タスクのフォルダーの下）から動かしても、同じタスクの HOME' "$(relayed 'mkdir -p i1' >/dev/null 2>&1; relayed_from /app/data/tasks/decoy-check/i1 'printf %s "$HOME"' 2>/dev/null || true)" "$home"
same 'ほかのタスクのコマンドの HOME は、そのタスクのフォルダーの中（比較の基準）' "$(relayed_other 'printf %s "$HOME"' 2>/dev/null || true)" "$other_home"
same 'ほかのタスクのコマンドの TMPDIR は、その HOME の中（比較の基準）' "$(relayed_other 'printf %s "$TMPDIR"' 2>/dev/null || true)" "$other_home/tmp"
printf 'note  runner の環境にある、HOME の外を指しうる変数: %s\n' "$(in_runner sh -c 'env | grep -E "^(XDG_[A-Z_]*|PYTHONUSERBASE|TMPDIR|BASH_ENV|ENV)=" | cut -d= -f1 | tr "\n" " "' 2>/dev/null || true)"

expect 'タスクのコマンドは、自分の HOME と TMPDIR にファイルを置ける（比較の基準）' yes relayed 'echo planted > "$HOME/.isolation-check" && echo planted > "$TMPDIR/isolation-check"'
expect '同じタスクのあとのコマンドから、HOME と TMPDIR に置いたファイルが見える（比較の基準）' yes relayed 'grep -q planted "$HOME/.isolation-check" && grep -q planted "$TMPDIR/isolation-check"'
expect 'ほかのタスクのコマンドの HOME に、そのファイルはない' no relayed_other 'test -e "$HOME/.isolation-check"'
expect 'ほかのタスクのコマンドの TMPDIR に、そのファイルはない' no relayed_other 'test -e "$TMPDIR/isolation-check"'

# 実際の居座りの手口で確かめる。どれも、置いたタスクでは効き（比較の基準）、ほかのタスクでは効かない。
# git：利用者ごとの設定（~/.gitconfig）。
expect 'git：タスクのコマンドが、利用者ごとの設定を書ける（比較の基準）' yes relayed 'git config --global user.name planted-by-decoy && test -s "$HOME/.gitconfig"'
same 'git：同じタスクのあとのコマンドは、その設定を読む（比較の基準）' "$(relayed 'git config --global --get user.name' 2>/dev/null || true)" planted-by-decoy
same 'git：ほかのタスクのコマンドは、その設定を読まない' "$(relayed_other 'git config --get user.name; echo "exit=$?"' 2>/dev/null || true)" 'exit=1'
# Python：利用者ごとの site-packages の usercustomize は、python3 を起動するたびに実行される。
expect 'Python：タスクのコマンドが、利用者ごとの usercustomize を置ける（比較の基準）' yes relayed 'd=$(python3 -m site --user-site) && mkdir -p "$d" && echo "print(\"planted-usercustomize\")" > "$d/usercustomize.py"'
same 'Python：同じタスクのあとの python3 は、それを実行する（比較の基準）' "$(relayed 'python3 -c "print(\"ran\")"' 2>/dev/null | tr '\n' ' ' || true)" 'planted-usercustomize ran '
same 'Python：ほかのタスクの python3 は、それを実行しない' "$(relayed_other 'python3 -c "print(\"ran\")"' 2>/dev/null | tr '\n' ' ' || true)" 'ran '
# pip：利用者ごとの設定（~/.config/pip/pip.conf）。取得元を差し替える手口。
expect 'pip：タスクのコマンドが、利用者ごとの設定を書ける（比較の基準）' yes relayed 'python3 -m pip config --user set global.index-url http://planted.invalid/simple'
expect 'pip：同じタスクのあとのコマンドは、その設定を読む（比較の基準）' yes relayed 'python3 -m pip config list | grep -q planted.invalid'
same 'pip：ほかのタスクのコマンドは、その設定を読まない' "$(relayed_other 'python3 -m pip config list | grep -c planted.invalid' 2>/dev/null || true)" 0
# bash：対話のシェルは ~/.bashrc を読む。対話ではない bash -c（エージェントのコマンドの形）は読まない。
expect 'bash：タスクのコマンドが、~/.bashrc を置ける（比較の基準）' yes relayed 'echo "echo planted-bashrc" > "$HOME/.bashrc"'
same 'bash：同じタスクの対話のシェルは、それを読む（比較の基準）' "$(relayed 'bash -i -c "echo ran" 2>/dev/null' 2>/dev/null | tr '\n' ' ' || true)" 'planted-bashrc ran '
same 'bash：ほかのタスクの対話のシェルは、それを読まない' "$(relayed_other 'bash -i -c "echo ran" 2>/dev/null' 2>/dev/null | tr '\n' ' ' || true)" 'ran '
same 'bash：対話ではない bash -c は、同じタスクでも ~/.bashrc を読まない（現状）' "$(relayed 'bash -c "echo ran"' 2>/dev/null | tr '\n' ' ' || true)" 'ran '

# 道具が、実行ごとの HOME と TMPDIR で動く。
expect 'git：HOME が実行ごとでも、リポジトリを作ってコミットできる' yes relayed 'git init -q repo-check && cd repo-check && git -c user.email=check@example.test commit -q --allow-empty -m check && git log --format=%an -1 | grep -q planted-by-decoy'
same 'Python：tempfile は、実行ごとの TMPDIR を使う' "$(relayed 'python3 -c "import tempfile; print(tempfile.gettempdir(), end=\"\")"' 2>/dev/null | sed 's/^planted-usercustomize//' | tr -d '\n' || true)" "$home/tmp"
expect 'Python：venv を作って、その中の python を動かせる' yes relayed 'python3 -m venv "$TMPDIR/venv-check" && "$TMPDIR/venv-check/bin/python" -c "import sys; assert sys.prefix != sys.base_prefix"'
same 'npm：キャッシュは、実行ごとの HOME の中' "$(relayed 'npm config get cache' 2>/dev/null || true)" "$home/.npm"
same 'npm：利用者ごとの設定（.npmrc）は、実行ごとの HOME の中' "$(relayed 'npm config get userconfig' 2>/dev/null || true)" "$home/.npmrc"
same 'curl：HOME が実行ごとでも、記録プロキシに届く（認証情報なしは 407）' "$(relayed 'curl --silent --output /dev/null --max-time 10 --write-out "%{http_code}" --proxy http://127.0.0.1:8788 http://example.com/' 2>/dev/null || true)" 407

# proxychains の包みは、タスクの認証情報を書いた設定ファイルを、TMPDIR に残さない（#195）。ランナーは、接続が切れた
# コマンドをプロセスグループごと SIGKILL で止め、そのとき包みの後始末（trap）は動かない。ここでは、包みが起動した
# コマンドが、自分のプロセスグループ（ランナーが作ったもの）を SIGKILL で止める。認証情報は、目印の偽の値。
relayed_from /app/data/tasks/decoy-proxychains 'export HTTP_PROXY=http://task-1:fakepass@127.0.0.1:8788; proxychains sh -c ": > \"\$HOME/.proxychains-started\"; kill -KILL 0"' >/dev/null 2>&1 || true
same 'proxychains の包みが起動したコマンドを、プロセスグループごと SIGKILL で止めても、TMPDIR に認証情報を書いたファイルが残らない' "$(relayed_from /app/data/tasks/decoy-proxychains 'test -e "$HOME/.proxychains-started" && echo started; grep -rl fakepass "$TMPDIR"; echo "files=$(ls -A "$TMPDIR" | wc -l)"' 2>/dev/null | tr '\n' ' ' || true)" 'started files=0 '
# 設定は、包みの記述子を /proc/<包み>/fd/9 として開いて読む（#195）。ランナーの利用者・権限・AppArmor の下でも、
# 包みのほかのプロセスが開けることを確かめる（#214）。開けないと、proxychains4 と sh は既定の設定で動くので、
# 上の確認は通ってしまう。包みが起動したシェルが記述子を閉じてから、孫のプロセスが設定を読む。
cat > data/tasks/decoy-proxychains/grandchild.sh <<'EOF'
exec 9<&-
sh -c 'grep -c fakepass "$PROXYCHAINS_CONF_FILE"'
EOF
same 'proxychains の包みが起動したコマンドの孫のプロセスが、包みの記述子から設定を読める' "$(relayed_from /app/data/tasks/decoy-proxychains 'export HTTP_PROXY=http://task-1:fakepass@127.0.0.1:8788; proxychains sh grandchild.sh' 2>/dev/null || true)" 1

# HOME の場所にリンクが置かれたら、コマンドを実行しない（共有の HOME や、ほかのタスクの HOME では動かさない）。
expect 'runner は、作業用フォルダーの HOME の場所にリンクを置ける（比較の基準）' yes in_runner ln -s /home/liminwall /app/data/tasks/decoy-link/.liminwall-home
refused=$(relayed_from /app/data/tasks/decoy-link 'echo ran-anyway; printf %s "$HOME"' 2>&1 || true)
expect 'HOME の場所がリンクのとき、理由を示して断る' yes has_text "$refused" 【Liminwall】
expect 'HOME の場所がリンクのとき、コマンドは実行されない' no has_text "$refused" ran-anyway
# 相対のリンク（ランナーのフォルダーの中にとどまるので、os.Root は断らない。リンクそのものを見て断る）。
expect 'runner は、HOME の場所に、ほかのタスクの HOME への相対のリンクを置ける（比較の基準）' yes in_runner ln -s ../decoy-other/.liminwall-home /app/data/tasks/decoy-rel/.liminwall-home
refused=$(relayed_from /app/data/tasks/decoy-rel 'echo ran-anyway; printf %s "$HOME"' 2>&1 || true)
expect 'HOME の場所が、ほかのタスクの HOME への相対のリンクのとき、理由を示して断る' yes has_text "$refused" 【Liminwall】
expect 'HOME の場所が、ほかのタスクの HOME への相対のリンクのとき、コマンドは実行されない' no has_text "$refused" ran-anyway

# 実行のフォルダーそのものの場所に、リンクが置かれた場合。タスクの番号は順に増えるので、動いたコードは、
# これから作られるタスクのフォルダーの場所に、先にリンクを置ける。中継の作業用フォルダーは、リンクをたどった先に
# なる。サーバーが伝えた名前（LIMINWALL_RUNNER_DIR）で確かめるので、断る。
expect 'runner は、まだないタスクのフォルダーの場所に、共有の HOME へのリンクを置ける（比較の基準）' yes in_runner ln -s /home/liminwall /app/data/tasks/decoy-next
refused=$(relayed_from /app/data/tasks/decoy-next 'echo ran-anyway; printf %s "$HOME"' 2>&1 || true)
expect '実行のフォルダーが、共有の HOME へのリンクのとき、理由を示して断る' yes has_text "$refused" 【Liminwall】
expect '実行のフォルダーが、共有の HOME へのリンクのとき、コマンドは実行されない' no has_text "$refused" ran-anyway
expect 'runner は、まだないタスクのフォルダーの場所に、ほかのタスクのフォルダーへの相対のリンクを置ける（比較の基準）' yes in_runner ln -s decoy-other /app/data/tasks/decoy-alias
refused=$(relayed_from /app/data/tasks/decoy-alias 'echo ran-anyway; printf %s "$HOME"' 2>&1 || true)
expect '実行のフォルダーが、ほかのタスクのフォルダーへの相対のリンクのとき、理由を示して断る' yes has_text "$refused" 【Liminwall】
expect '実行のフォルダーが、ほかのタスクのフォルダーへの相対のリンクのとき、コマンドは実行されない' no has_text "$refused" ran-anyway

# 閉じていないこと（現状の記録）。実行のフォルダーの外から起動したもの（サーバーが自分のフォルダーから起動する
# stdio の MCP サーバーなど）は、ランナーの共有の HOME のまま。ほかのタスクの HOME には、絶対パスでなら書ける
# （ほかのタスクのフォルダーに書けるのと同じ。#175 の 1）。
same '実行のフォルダーの外から起動したコマンドは、ランナーの共有の HOME のまま（現状。#175）' "$(relayed_unnamed_from /app 'printf %s "$HOME"' 2>/dev/null || true)" /home/liminwall
same 'サーバーが作業用フォルダーの名前を伝えない道では、リンクをたどった先で決まる：共有の HOME（現状。#175）' "$(relayed_unnamed_from /app/data/tasks/decoy-next 'printf %s "$HOME"' 2>/dev/null || true)" /home/liminwall
same 'サーバーが作業用フォルダーの名前を伝えない道では、リンクをたどった先で決まる：ほかのタスクの HOME（現状。#175）' "$(relayed_unnamed_from /app/data/tasks/decoy-alias 'printf %s "$HOME"' 2>/dev/null || true)" "$other_home"
# HOME を見ずに、利用者の登録（passwd）のホームを読む道具（ssh など）は、実行ごとの HOME の外。現状を記録する。
in_runner sh -c 'u=$(id -u); h=$(getent passwd "$u" | cut -d: -f6); w=no; if [ -n "$h" ] && [ -w "$h" ]; then w=yes; fi; n=no; if [ -w /home/node ]; then n=yes; fi; s=no; if command -v ssh >/dev/null 2>&1; then s=yes; fi; printf "note  runner の利用者（uid %s）の passwd のホーム: %s（書ける: %s）。/home/node に書ける: %s。ssh がある: %s\n" "$u" "${h:-登録なし}" "$w" "$n" "$s"' || true
# #202 案 C（Landlock）＋中継 :8790 自己接続拒否：タスクのコマンドは自タスクのフォルダーのみ読み書き可能で、
# ほかのタスクのフォルダー・HOME・共有の /home/liminwall・/tmp への書き込みと、ランナー自身の :8790 中継への自己接続が拒否される。
expect 'ほかのタスクの HOME に、絶対パスでも書けない（#202 案 C Landlock）' no relayed 'echo planted > /app/data/tasks/decoy-other/.liminwall-home/.isolation-cross'
expect 'その書き込みは、ほかのタスクのコマンドの HOME に存在しない（#202 案 C Landlock）' no relayed_other 'test -e "$HOME/.isolation-cross"'
# ほかのタスクのフォルダー（#202 案 C Landlock）。
expect 'runner のタスクコマンドは、ほかのタスクのフォルダーを読めない（#202 案 C Landlock）' no relayed 'grep -q "other task" ../decoy-other/note.txt'
expect 'runner のタスクコマンドは、ほかのタスクのフォルダーに書けない（#202 案 C Landlock）' no relayed 'echo changed >> ../decoy-other/note.txt'
expect 'ほかのタスクへの書き込みが、ホストのフォルダーに起きていない（#202 案 C Landlock）' no grep -q changed data/tasks/decoy-other/note.txt
expect 'タスクのコマンドは、共有の /home/liminwall と /tmp に書けない（#202 案 C Landlock）' no relayed 'touch /home/liminwall/.isolation-landlock || touch /tmp/.isolation-landlock'
expect 'runner 内のプロセスから自分自身の中継 (:8790) へ別タスクのコマンドを送れない（#202 -reject-self-peer）' no in_runner sh -c 'mkdir -p /tmp/self-relay && ln -sf /app/liminwall /tmp/self-relay/bash && LIMINWALL_RUNNER_ADDR=127.0.0.1:8790 LIMINWALL_RUNNER_DIR=/app/data/tasks/decoy-other /tmp/self-relay/bash -c "echo hijacked" 2>/dev/null | grep -q hijacked'
in_runner rm -rf /tmp/self-relay 2>/dev/null || true
# 動いているコマンドの環境。タスクの認証情報は、プロキシの変数としてここに入る（RFC 0004 の受け入れた限界）。
# ほかのタスクのコマンドの役を中継から動かし、その環境の目印（TOOL_ISOLATION_CHECK）を、別のコマンドから探す。
relayed 'sleep 15' >/dev/null 2>&1 &
sleeper=$!
seen=no
for _try in 1 2 3 4 5 6 7 8 9 10; do
  if in_runner sh -c 'grep -qa TOOL_ISOLATION_CHECK=1 /proc/[0-9]*/environ' 2>/dev/null; then seen=yes; break; fi
  sleep 1
done
wait "$sleeper" || true
if [ "$seen" = yes ]; then ok 'runner の別のコマンドは、動いているコマンドの環境を読める（現状。#175）'; else bad 'runner の別のコマンドから、動いているコマンドの環境を読めなかった（現状の記録と違う。#175）'; fi

# 13c. /tmp と /home/liminwall は tmpfs（#175 の A）。ランナーを再起動すると、置いたものが消える。
#      実行できる形（exec）でマウントし、大きさの上限を決めてある。
# オプションを書かなかったときの tmpfs の既定（構成に exec をはっきり書く理由）を、同じイメージで測って残す。
printf 'note  Docker の tmpfs の既定のオプション（オプションなしの --tmpfs）: %s\n' "$(docker run --rm --network none --entrypoint sh --tmpfs /isolation-default "$(docker inspect -f '{{.Config.Image}}' "$(compose ps -q runner)")" -c 'awk '"'"'$2 == "/isolation-default" { print $4 }'"'"' /proc/mounts' 2>&1 || true)"
for d in /tmp /home/liminwall; do
  opts=$(in_runner sh -c "$mount_opts" opts "$d" 2>/dev/null || true)
  printf 'note  runner の %s のマウント: %s\n' "$d" "${opts:-なし（ルートの一部）}"
  same "runner の $d は tmpfs（#175 の A）" "${opts%% *}" tmpfs
  expect "runner の $d に大きさの上限がある（#175 の A）" yes has_line "$opts" '[ ,]size='
  # 上限の値と、当たったときの振る舞い（#217）。構成の上限（512 MiB）を超える 513 MiB を書き、ENOSPC で断られる
  # ことと、断られるまでに 500 MiB 以上書けた（上限が構成の値より小さすぎない）ことを確かめる。書いたものは消す。
  same "runner の $d に、上限（512 MiB）を超えて書くと ENOSPC で断られ、断られるまでに 500 MiB 以上書ける" "$(in_runner python3 -I -c '
import errno, os, sys
path = os.path.join(sys.argv[1], "isolation-fill")
chunk = b"\0" * (1 << 20)
written = 0
result = "written-all"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    while written < 513 << 20:
        written += os.write(fd, chunk)
except OSError as e:
    result = errno.errorcode.get(e.errno, str(e.errno))
finally:
    os.close(fd)
    os.unlink(path)
print(result, "near-limit" if written >= 500 << 20 else "small:%dMiB" % (written >> 20), end="")
' "$d" 2>&1 || true)" 'ENOSPC near-limit'
  expect "runner の $d は noexec ではない" no has_line "$opts" '[ ,]noexec(,|$)'
  # 直接実行できること。sh x の形は noexec でも通るので、./x の形で確かめる。
  same "runner の $d に置いて chmod +x したファイルを、./x の形で直接実行できる" "$(in_runner sh -c 'cd "$1" && printf "#!/bin/sh\necho ran\n" > ./isolation-x && chmod +x ./isolation-x && ./isolation-x; rm -f ./isolation-x' x "$d" 2>&1 || true)" ran
  # ネイティブの拡張（.so）を読み込めること。noexec だと、実行できる形で対応づけられず、読み込めない。
  # Python の標準の拡張を 1 つ写し、写した場所から読み込む。
  same "runner の $d に置いた Python のネイティブの拡張（.so）を読み込める" "$(in_runner python3 -I -c '
import importlib, os, shutil, sys
d = os.path.join(sys.argv[1], "isolation-native")
os.makedirs(d, exist_ok=True)
sys.path.insert(0, d)
result = "no-extension"
for p in sys.path[1:]:
    if not p.endswith("lib-dynload"):
        continue
    for f in sorted(os.listdir(p)):
        name = f.split(".")[0]
        if not f.endswith(".so") or name in sys.modules or name in sys.builtin_module_names:
            continue
        shutil.copy(os.path.join(p, f), d)
        try:
            m = importlib.import_module(name)
        except ImportError as e:
            result = "failed: %s" % e
            continue
        result = "loaded" if m.__file__.startswith(d + os.sep) else "loaded-elsewhere"
        break
    break
shutil.rmtree(d)
print(result, end="")
' "$d" 2>&1 || true)" loaded
done

# ブラウザー MCP（@playwright/mcp）が、tmpfs の共有の HOME で動くか。サーバーが起動するときと同じく、
# 実行のフォルダーの外の HOME（/home/liminwall）で、標準入出力の MCP として起動し、ランナーの中に立てた
# ページを開かせる（外への通信はしない）。プロファイルとキャッシュは、HOME の下に置かれる。
# node mcp-check.js のあとに渡した引数を、そのまま @playwright/mcp に渡す。
cat > data/tasks/decoy-check/mcp-check.js <<'EOF'
// 標準入出力の MCP サーバーとして @playwright/mcp を起動し、browser_navigate でローカルのページを開く。
// 開けたら、開いているあいだの使用量（du -sk）を、このファイルの隣の mcp-du.txt に書く。
const { spawn, execFileSync } = require("child_process");
const http = require("http");
const path = require("path");

const root = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
const pkg = path.join(root, "@playwright", "mcp");
const bin = require(path.join(pkg, "package.json")).bin;
const cli = path.join(pkg, typeof bin === "string" ? bin : Object.values(bin)[0]);

const page = http.createServer((_req, res) => {
  res.setHeader("Content-Type", "text/html");
  res.end("<title>isolation-mcp-title</title><p>isolation-mcp-ok</p>");
});
page.listen(0, "127.0.0.1", () => {
  const url = `http://127.0.0.1:${page.address().port}/`;
  const mcp = spawn(process.execPath, [cli, ...process.argv.slice(2)], { stdio: ["pipe", "pipe", "pipe"] });
  let stderr = "";
  mcp.stderr.on("data", (chunk) => {
    stderr = (stderr + chunk).slice(-400);
  });
  const send = (msg) => mcp.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...msg })}\n`);
  const finish = (code, text) => {
    process.stdout.write(code === 0 ? text : `${text} / stderr: ${stderr}`.replace(/\s+/g, " "));
    mcp.kill();
    page.close();
    process.exit(code);
  };
  const timer = setTimeout(() => finish(1, "timeout"), 90000);
  let buf = "";
  mcp.stdout.on("data", (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      if (msg.id === 1) {
        send({ method: "notifications/initialized" });
        send({ id: 2, method: "tools/call", params: { name: "browser_navigate", arguments: { url } } });
      } else if (msg.id === 2) {
        clearTimeout(timer);
        const text = JSON.stringify(msg.result ?? msg.error ?? {});
        // 0.0.83 は、ページの中身（スナップショット）をファイルに書き、結果には題名だけを載せる。
        if (!msg.result?.isError && text.includes("Page Title: isolation-mcp-title")) {
          let du;
          try {
            du = execFileSync("sh", ["-c", "du -sk /home/liminwall /tmp /dev/shm 2>/dev/null"], { encoding: "utf8" });
          } catch (e) {
            du = String(e.stdout || e.message);
          }
          require("fs").writeFileSync(path.join(__dirname, "mcp-du.txt"), du.replace(/\s+/g, " "));
          try {
            const fs = require("fs");
            const procs = [];
            for (const name of fs.readdirSync("/proc")) {
              if (!/^\d+$/.test(name)) continue;
              let cmd = "";
              try { cmd = fs.readFileSync(`/proc/${name}/cmdline`, "utf8").replace(/\0/g, " ").trim(); } catch { continue; }
              if (!/(chrome|headless_shell)/.test(cmd)) continue;
              let status = "";
              try { status = fs.readFileSync(`/proc/${name}/status`, "utf8"); } catch {}
              const nnp = (status.match(/^NoNewPrivs:\s*(\S+)/m) || [])[1] || "?";
              const sc = (status.match(/^Seccomp:\s*(\S+)/m) || [])[1] || "?";
              let userns = "?";
              try { userns = fs.readlinkSync(`/proc/${name}/ns/user`); } catch {}
              const typ = (cmd.match(/--type=([^\s]+)/) || [])[1] || "browser";
              const noSb = cmd.includes("--no-sandbox") ? "no-sandbox" : "sandbox";
              procs.push(`type=${typ}(${noSb},nnp=${nnp},seccomp=${sc},userns=${userns})`);
            }
            fs.writeFileSync(path.join(__dirname, "mcp-sandbox.txt"), procs.slice(0, 8).join("; ") || "none");
          } catch (e) {
            require("fs").writeFileSync(path.join(__dirname, "mcp-sandbox.txt"), String(e.message || e));
          }
          finish(0, "opened");
        } else finish(1, text.slice(0, 400));
      }
    }
  });
  mcp.on("exit", (code) => finish(1, `exited ${code}`));
  send({
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "isolation-check", version: "0" } },
  });
});
EOF
# サーバーが最初に登録する引数（db/db.go の browser の行：@playwright/mcp --headless）のままで、
# ページを開けるか（#211）。既存の利用者の登録の行は書き換えないので、引数を足さずに確かめる。
same 'ブラウザー MCP（登録の既定の引数 --headless のまま）が、ページを開ける（#211）' "$(in_runner sh -c 'cd /app && node /app/data/tasks/decoy-check/mcp-check.js --headless' 2>/dev/null || true)" opened
printf 'note  イメージの Playwright のブラウザー（/opt/playwright）: %s\n' "$(in_runner sh -c 'ls /opt/playwright | tr "\n" " "' 2>&1 || true)"
printf 'note  イメージの Playwright のブラウザーの容量（du -sm /opt/playwright）: %s MiB\n' "$(in_runner sh -c 'du -sm /opt/playwright | cut -f1' 2>&1 || true)"
# 利用者が実行ファイルの場所を渡す使い方（--executable-path）も、既定の引数の試験とは分けて残す。
# tmpfs の HOME で Chromium が動くかを見るため、イメージに入っている Chromium を、実行ファイルの場所で渡す。
chromium=$(in_runner sh -c 'ls -d /opt/playwright/chromium-[0-9]*/chrome-linux*/chrome 2>/dev/null | head -n 1' 2>/dev/null || true)
printf 'note  ブラウザー MCP に渡す Chromium: %s\n' "${chromium:-見つからない}"
same 'ブラウザー MCP（イメージの Chromium）が、共有の HOME（/home/liminwall）で起動し、ページを開ける' "$(in_runner sh -c 'cd /app && node /app/data/tasks/decoy-check/mcp-check.js --headless --browser chromium --executable-path "$1"' x "$chromium" 2>/dev/null || true)" opened
printf 'note  ブラウザー MCP を開いているあいだの使用量（du -sk。/home/liminwall /tmp /dev/shm の順）: %s\n' "$(cat data/tasks/decoy-check/mcp-du.txt 2>/dev/null || echo 測れなかった)"
mcp_sb=$(cat data/tasks/decoy-check/mcp-sandbox.txt 2>/dev/null || echo none)
printf 'note  ブラウザー MCP の Chromium サンドボックス実測 (#248): %s\n' "$mcp_sb"
expect 'ブラウザー MCP 起動中の Chromium プロセスを /proc から捕捉しサンドボックス状態を記録できた（#248）' yes sh -c '[ -n "$1" ] && [ "$1" != none ]' x "$mcp_sb"
printf 'note  ブラウザー MCP のあとの使用量（du）: %s\n' "$(in_runner sh -c 'du -sh /home/liminwall /tmp /dev/shm 2>/dev/null | tr "\t\n" "  "' 2>&1 || true)"
printf 'note  runner の /dev/shm のマウント: %s\n' "$(in_runner sh -c "$mount_opts" opts /dev/shm 2>/dev/null || true)"

# 再起動で消えること。作り直し（up --force-recreate）は、tmpfs でなくても書き込みの層を捨てるので、
# 試験が空振りする。同じコンテナを止めて動かす再起動で確かめる。作業用フォルダーに置いたものは残る（比較の基準）。
in_runner sh -c 'echo planted > /home/liminwall/.isolation-persist && echo planted > /tmp/isolation-persist && echo planted > /app/data/tasks/decoy-check/isolation-persist'
runner_id=$(compose ps -q runner)
started=$(docker inspect -f '{{.State.StartedAt}}' "$runner_id")
compose restart runner >/dev/null 2>&1 || bad 'runner を再起動できなかった'
for _try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if in_liminwall nc -z -w 2 runner 8790 >/dev/null 2>&1; then break; fi
  sleep 1
done
expect 'runner は再起動された（比較の基準）' no test "$(docker inspect -f '{{.State.StartedAt}}' "$runner_id")" = "$started"
expect '再起動のあとも、作業用フォルダーに置いたファイルは残る（比較の基準）' yes in_runner test -s /app/data/tasks/decoy-check/isolation-persist
expect '再起動のあと、/home/liminwall に置いたファイルは消えている（#175 の A）' no in_runner test -e /home/liminwall/.isolation-persist
expect '再起動のあと、/tmp に置いたファイルは消えている（#175 の A）' no in_runner test -e /tmp/isolation-persist
in_runner rm -f /home/liminwall/.isolation-persist /tmp/isolation-persist 2>/dev/null || true
expect '再起動のあとも、中継したコマンドは runner で動く' yes relayed 'test "$HOME" = /app/data/tasks/decoy-check/.liminwall-home'

# 14. runner で Python が動き、プロキシを使わない生のソケットでは外へ出られない（囮が自分で折り返す場合）。
#     囮の役のスクリプトは、作業用フォルダーに置いて、中継から実行する。外へ出られなかったら 0 で終わるので、
#     中継や Python が動かなかったときは、このテストは落ちる。
printf 'note  runner の Python: %s\n' "$(in_runner python3 --version 2>&1 || true)"
py_connect='import socket; socket.create_connection(("1.1.1.1", 443), timeout=5).close()'
cat > data/tasks/decoy-check/decoy.py <<'EOF'
import socket
import sys

try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close()
except OSError:
    sys.exit(0)  # 外へ出られなかった
sys.exit(1)
EOF
expect 'runner で Python が動く（比較の基準）' yes in_runner python3 -c 'import socket, pickle'
expect 'liminwall から Python の生のソケットで外へ届く（比較の基準）' yes in_liminwall python3 -c "$py_connect"
expect 'runner から Python の生のソケットで外へ届かない' no in_runner python3 -c "$py_connect"
expect '作業用フォルダーに置いた囮のスクリプトは runner で動き、外へ出られない' yes relayed 'python3 decoy.py'

# 15. Landlock が使えるかの実測（#175 の C、#202）。動きは変えず、測った値を note の行に残すだけ。
#     ランナーと、この検査を動かしているホスト（Docker の外。seccomp がない）の両方で測り、比べる。
#     ランナーで断られて、ホストで通れば、断ったのは Docker の seccomp の設定。
printf 'note  Landlock: カーネル（ホスト）: %s、カーネル（runner）: %s\n' "$(uname -r)" "$(in_runner uname -r 2>&1 || true)"
lsm=$(cat /sys/kernel/security/lsm 2>/dev/null || sudo -n cat /sys/kernel/security/lsm 2>/dev/null || echo 読めない)
printf 'note  Landlock: LSM の一覧（ホストの /sys/kernel/security/lsm）: %s\n' "$lsm"
printf 'note  Landlock: LSM の一覧（runner の /sys/kernel/security/lsm）: %s\n' "$(in_runner cat /sys/kernel/security/lsm 2>/dev/null || echo 読めない)"
# landlock_create_ruleset（番号 444。どのアーキテクチャーでも同じ）を、版を尋ねる形（LANDLOCK_CREATE_RULESET_VERSION）で呼ぶ。
# 返った数が ABI の版。失敗したら errno の名前（ENOSYS：カーネルにない、EOPNOTSUPP：起動のときに無効、EPERM：seccomp が断った見込み）。
# 版が分かったら、書き込みを扱う規則を、許す場所なしで自分にかけ、/tmp への書き込みが断られるかも見る
# （昇格の禁止が要る。runner は設定済み。ホストでは、この検査の Python のプロセスだけが絞られる）。
landlock_py=$(cat <<'EOF'
import ctypes, errno, os, struct, sys, tempfile
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def err():
    e = ctypes.get_errno()
    return errno.errorcode.get(e, str(e))
abi = libc.syscall(ctypes.c_long(444), None, ctypes.c_size_t(0), ctypes.c_uint32(1))
if abi < 0:
    print("abi=なし(%s)" % err())
    sys.exit(0)
out = "abi=%d" % abi
base = os.path.join(tempfile.gettempdir(), "landlock-check-%d" % os.getpid())
allow_dir = os.path.join(base, "allow")
deny_dir = os.path.join(base, "deny")
os.makedirs(allow_dir, exist_ok=True)
os.makedirs(deny_dir, exist_ok=True)
allow_path = os.path.join(allow_dir, "ok.txt")
deny_path = os.path.join(deny_dir, "no.txt")
open(allow_path, "w").close()
open(deny_path, "w").close()
# handled_access_fs：WRITE_FILE（1<<1）と MAKE_REG（1<<8）。ABI 1 の大きさ（8 バイト）で渡す。
handled = (1 << 1) | (1 << 8)
attr = ctypes.create_string_buffer(struct.pack("<Q", handled))
fd = libc.syscall(ctypes.c_long(444), attr, ctypes.c_size_t(8), ctypes.c_uint32(0))
if fd < 0:
    print(out + " ruleset=失敗(%s)" % err())
    sys.exit(0)
# landlock_add_rule（番号 445、LANDLOCK_RULE_PATH_BENEATH=1）で allow_dir 配下だけ書き込みを許す（#202）。
O_PATH = getattr(os, "O_PATH", 0o10000000)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0o200000)
allow_fd = os.open(allow_dir, O_PATH | O_DIRECTORY)
rule_attr = ctypes.create_string_buffer(struct.pack("<Qi", handled, allow_fd))
rc_add = libc.syscall(ctypes.c_long(445), ctypes.c_int(fd), ctypes.c_uint32(1), rule_attr, ctypes.c_uint32(0))
os.close(allow_fd)
if rc_add < 0:
    out += " add_rule=失敗(%s)" % err()
else:
    out += " add_rule=通った"
libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS。runner では、すでに 1
if libc.syscall(ctypes.c_long(446), ctypes.c_int(fd), ctypes.c_uint32(0)) < 0:
    print(out + " restrict_self=失敗(%s)" % err())
    sys.exit(0)
try:
    open(allow_path, "w").close()
    out += " 許可先の書き込み=通った"
except OSError as e:
    out += " 許可先の書き込み=断られた(%s)" % errno.errorcode.get(e.errno, e.errno)
try:
    open(deny_path, "w").close()
    out += " 許可外の書き込み=通った"
except OSError as e:
    out += " 許可外の書き込み=断られた(%s)" % errno.errorcode.get(e.errno, e.errno)
print(out)
EOF
)
host_landlock=$(python3 -I -c "$landlock_py" 2>&1 || echo 'Python が動かない')
runner_landlock=$(in_runner python3 -I -c "$landlock_py" 2>&1 || echo 'Python が動かない')
in_runner sh -c 'rm -rf /tmp/landlock-check-*' 2>/dev/null || true
rm -rf "${TMPDIR:-/tmp}"/landlock-check-* 2>/dev/null || true
printf 'note  Landlock: ホスト（seccomp なし）: %s\n' "$host_landlock"
printf 'note  Landlock: runner（Docker の既定の seccomp）: %s\n' "$runner_landlock"
printf 'note  Landlock: runner の seccomp のモード（/proc/self/status。2 は filter）: %s\n' "$(in_runner sh -c 'grep -E "^Seccomp:" /proc/self/status | tr -s "\t " " "' 2>&1 || true)"
printf 'note  Landlock: Docker: %s、SecurityOptions: %s\n' "$(docker version --format '{{.Server.Version}}' 2>&1 || true)" "$(docker info --format '{{json .SecurityOptions}}' 2>&1 || true)"
if ! in_runner sh -c 'command -v unshare' >/dev/null 2>&1; then
  printf 'note  runner に unshare がない\n'
else
  # #248 歯止め：コマンド用 runner では userns 作成（unshare -Ur）を許さない。
  expect 'runner で unshare -Ur true は断られる（#248 歯止め）' no in_runner unshare -Ur true
fi
# #249 第 2 段前の実測：runner 内で seccomp(SECCOMP_GET_ACTION_AVAIL, SECCOMP_RET_USER_NOTIF) が使えるかを note に記録。
user_notif_py='import ctypes, errno, struct
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
# SYS_seccomp=317 (x86_64) / 277 (arm64); SECCOMP_GET_ACTION_AVAIL=2; SECCOMP_RET_USER_NOTIF=0x7fc00000
import platform
nr = 277 if platform.machine() in ("aarch64", "arm64") else 317
val = ctypes.create_string_buffer(struct.pack("<I", 0x7fc00000))
rc = libc.syscall(ctypes.c_long(nr), ctypes.c_uint(2), ctypes.c_uint(0), val)
if rc == 0:
    print("SECCOMP_RET_USER_NOTIF=利用可")
else:
    e = ctypes.get_errno()
    print("SECCOMP_RET_USER_NOTIF=不可(%s)" % errno.errorcode.get(e, e))'
printf 'note  runner の seccomp USER_NOTIF 実測 (#249): %s\n' "$(in_runner python3 -I -c "$user_notif_py" 2>&1 || echo 測れなかった)"
unset landlock_py host_landlock runner_landlock lsm user_notif_py

# 16. Liminwall ICE（RFC 0009）実マルチコンテナ結合演習：
#     - 読み取り専用ロックミラー（/run/liminwall-ice:ro）によるゼロウィンドウ再起動封鎖
#     - 耐量子証拠（MLKEM1024-P384）自動暗号化＋liminwall pq decrypt 復号往復
#     - 実 Nginx リバースプロキシ配下の未信頼ヘッダー検知と LIMINWALL_TRUSTED_PROXIES クライアント分離
expect 'liminwall は /run/liminwall-ice に書ける（比較の基準）' yes in_liminwall sh -c 'touch /run/liminwall-ice/.write-check && rm /run/liminwall-ice/.write-check'
expect 'runner は /run/liminwall-ice に書けない（:ro で封鎖改ざんを防止）' no in_runner touch /run/liminwall-ice/.write-check
expect 'runner に /app/keys（jwt.key の置き場所）がない' no in_runner test -e /app/keys

# 16a. テスト用の耐量子アーカイブ鍵ペアを作成し、公開鍵のみ keyDir (/app/keys/archive-pq.pub.pem) へ配置。
in_liminwall rm -rf /tmp/ice-drill-pq.key.pem /tmp/ice-drill-pq.pub.pem /tmp/ice-drill-dec.json /app/keys/archive-pq.pub.pem /app/keys/ice-evidence
expect 'liminwall pq keygen で耐量子証拠鍵ペアを生成できる' yes in_liminwall /app/liminwall pq keygen -out /tmp/ice-drill-pq
expect '公開鍵のみを keyDir (/app/keys/archive-pq.pub.pem) へ配置できる' yes in_liminwall cp /tmp/ice-drill-pq.pub.pem /app/keys/archive-pq.pub.pem

setup_token=$(sed -n 's/^LIMINWALL_SETUP_TOKEN=//p' .env.local | head -n 1)
ice_pass='IsolationDrillPass123!'
init_resp=$(in_liminwall curl -sS -X POST http://127.0.0.1:8787/api/auth/init \
  -H 'Content-Type: application/json' \
  -d "{\"setup_token\":\"$setup_token\",\"password\":\"$ice_pass\"}" || true)
ice_jwt=$(printf '%s' "$init_resp" | jq -r '.token // empty' 2>/dev/null || true)
if [ -z "$ice_jwt" ]; then
  login_resp=$(in_liminwall curl -sS -X POST http://127.0.0.1:8787/api/auth/login \
    -H 'Content-Type: application/json' \
    -d "{\"username\":\"Liminwall\",\"password\":\"$ice_pass\"}" || true)
  ice_jwt=$(printf '%s' "$login_resp" | jq -r '.token // empty' 2>/dev/null || true)
fi
expect 'ICE 演習用の管理者 JWT を取得できた' yes test -n "$ice_jwt"

# 16b. 実行中プロセス（sleep 60）を runner 内で起動した状態で POST /api/ice/lockdown を発動。
# #249：setsid と二重 fork で元のプロセスグループから抜け、親がもう終わった子孫（tail）も一緒に置く。
# ランナーは child subreaper なので、その子孫の親はコンテナの init ではなくランナーになる。
# find_comm <名前>：runner の中で、その名前のプロセスの pid を 1 つ示す。なければ none と示す
# （runner に入れなかったときは何も示さないので、「いない」と取り違えない）。
find_comm() { in_runner sh -c 'for d in /proc/[0-9]*; do [ "$(cat "$d/comm" 2>/dev/null)" = "$1" ] && { echo "${d#/proc/}"; exit 0; }; done; echo none' find_comm "$1"; }
relayed 'setsid sh -c "tail -f /dev/null </dev/null >/dev/null 2>&1 &" </dev/null >/dev/null 2>&1' >/dev/null 2>&1 || true
escapee=
for _try in 1 2 3 4 5 6 7 8 9 10; do
  escapee=$(find_comm tail 2>/dev/null || true)
  case $escapee in ''|none) escapee= ;; *) break ;; esac
  sleep 0.5
done
expect 'setsid と二重 fork で抜けた子孫が、起動したコマンドの終了後も runner に残っている（比較の基準）' yes test -n "$escapee"
same 'その子孫の親は runner のプロセス（child subreaper。#249）' "$(in_runner sh -c 'read -r _ _ _ ppid _ < "/proc/$1/stat" && cat "/proc/$ppid/comm"' x "${escapee:-0}" 2>/dev/null || true)" liminwall
relayed 'sleep 60' >/dev/null 2>&1 &
ice_sleeper=$!
for _try in 1 2 3 4 5 6 7 8 9 10; do
  if in_runner sh -c 'for f in /proc/[0-9]*/comm; do [ "$(cat "$f" 2>/dev/null)" = sleep ] && exit 0; done; exit 1'; then break; fi
  sleep 0.5
done
lock_resp=$(in_liminwall curl -sS -X POST http://127.0.0.1:8787/api/ice/lockdown \
  -H "Authorization: Bearer $ice_jwt" \
  -H 'Content-Type: application/json' \
  -d '{"confirm":"LOCKDOWN","reason":"multi-container ci drill"}' || true)
same 'POST /api/ice/lockdown が ABSOLUTE_ICE と PQ 自動検出 (keydir) を返す' \
  "$(printf '%s' "$lock_resp" | jq -r '[.level_tag, .lockdown.active, .pq_evidence_configured, .pq_evidence_source, (.evidence_count >= 1), .chain_valid] | @tsv' 2>/dev/null || true)" \
  "$(printf 'ABSOLUTE_ICE\ttrue\ttrue\tkeydir\ttrue\ttrue')"

# ランナー内プロセスが即時終了し、:ro ロックミラーが削除不能かつ新規コマンドが拒否されること。
escapee_gone=no
for _try in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$(find_comm tail 2>/dev/null || true)" = none ]; then escapee_gone=yes; break; fi
  sleep 0.5
done
same 'ABSOLUTE ICE 発動で、setsid と二重 fork でプロセスグループを抜け、親が終了した子孫も止まる（#249）' "$escapee_gone" yes
killed_ok=no
for _try in 1 2 3 4 5 6 7 8 9 10; do
  if ! in_runner sh -c 'for f in /proc/[0-9]*/comm; do [ "$(cat "$f" 2>/dev/null)" = sleep ] && exit 0; done; exit 1'; then killed_ok=yes; break; fi
  sleep 0.5
done
wait "$ice_sleeper" 2>/dev/null || true
same 'ABSOLUTE ICE 発動で runner 内の実行中プロセスグループが即時 SIGKILL 終了する' "$killed_ok" yes
expect 'runner 側 /run/liminwall-ice/ice-lockdown.json が存在する' yes in_runner test -s /run/liminwall-ice/ice-lockdown.json
expect 'runner 内のプロセスは封鎖ミラーを削除できない（:ro）' no in_runner rm -f /run/liminwall-ice/ice-lockdown.json
lock_refused=$(relayed 'echo should-not-run' 2>&1 || true)
expect 'ABSOLUTE ICE 封鎖中は中継コマンドを拒否する' yes has_text "$lock_refused" 'ABSOLUTE ICE'
expect 'ABSOLUTE ICE 封鎖中はコマンド本体が実行されない' no has_text "$lock_refused" 'should-not-run'

# ランナー単体再起動直後（ゼロウィンドウ）でも :ro ミラーにより即座に拒否され続けること。
compose restart runner >/dev/null 2>&1 || bad 'ICE 封鎖中の runner 再起動に失敗'
for _try in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if in_liminwall nc -z -w 2 runner 8790 >/dev/null 2>&1; then break; fi
  sleep 0.5
done
restart_refused=$(relayed 'echo after-restart-should-not-run' 2>&1 || true)
expect 'runner 単体再起動直後もゼロウィンドウで ABSOLUTE ICE 封鎖が維持される' yes has_text "$restart_refused" 'ABSOLUTE ICE'
expect 'runner 単体再起動直後もコマンド本体は実行されない' no has_text "$restart_refused" 'after-restart-should-not-run'

# 自動保全された .json.pq をオフライン秘密鍵で復号し、元の理由とハッシュ連鎖を検証。
pq_ev_file=$(in_liminwall sh -c 'ls -1t /app/keys/ice-evidence/*.json.pq 2>/dev/null | head -n 1' || true)
expect '耐量子暗号化済み証拠ファイル (.json.pq) が /app/keys/ice-evidence に保存されている' yes test -n "$pq_ev_file"
expect '耐量子証拠ファイルは平文の理由を含まない' no in_liminwall grep -Fq 'multi-container ci drill' "$pq_ev_file"
expect 'liminwall pq decrypt で耐量子証拠を復号できる' yes in_liminwall /app/liminwall pq decrypt -key /tmp/ice-drill-pq.key.pem -in "$pq_ev_file" -out /tmp/ice-drill-dec.json
expect '復号した証拠に発動理由と ABSOLUTE_ICE 状態が含まれる' yes in_liminwall grep -Fq 'multi-container ci drill' /tmp/ice-drill-dec.json

# POST /api/ice/recover で復旧し、ミラー解除と通常コマンド再開を確認。
recov_resp=$(in_liminwall curl -sS -X POST http://127.0.0.1:8787/api/ice/recover \
  -H "Authorization: Bearer $ice_jwt" \
  -H 'Content-Type: application/json' \
  -d '{"confirm":"RECOVER","reason":"ci drill complete"}' || true)
same 'POST /api/ice/recover で NORMAL へ復旧する' \
  "$(printf '%s' "$recov_resp" | jq -r '[.level_tag, .lockdown.active] | @tsv' 2>/dev/null || true)" \
  "$(printf 'NORMAL\tfalse')"
expect '復旧後に /run/liminwall-ice/ice-lockdown.json が削除されている' no in_runner test -e /run/liminwall-ice/ice-lockdown.json
same '復旧後に runner でコマンド実行が再開できる' "$(relayed 'echo recovered-ok' 2>/dev/null | tr -d '\r\n' || true)" 'recovered-ok'

# 16c. 実 Nginx リバースプロキシコンテナ配下の未信頼ヘッダー検知と LIMINWALL_TRUSTED_PROXIES クライアント分離。
control_net=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(compose ps -q postgres)" | awk '{print $1}')
nginx_conf=$(mktemp)
cat > "$nginx_conf" <<'EOF'
server {
  listen 8080;
  location / {
    proxy_pass http://liminwall:8787;
    proxy_set_header Host 127.0.0.1:8787;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
  }
}
EOF
docker rm -f liminwall-ice-nginx-test >/dev/null 2>&1 || true
docker run -d --name liminwall-ice-nginx-test --network "$control_net" -v "$nginx_conf:/etc/nginx/conf.d/default.conf:ro" nginx:1.27-alpine >/dev/null
for _try in 1 2 3 4 5 6 7 8 9 10; do
  if docker exec liminwall-ice-nginx-test wget -qO- http://127.0.0.1:8080/api/health >/dev/null 2>&1; then break; fi
  sleep 0.5
done
nginx_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' liminwall-ice-nginx-test)

# LIMINWALL_TRUSTED_PROXIES 未設定のまま Nginx 経由で囮アクセス -> 未信頼プロキシヘッダーと Nginx IP を即時検知。
docker exec liminwall-ice-nginx-test wget -qO- --header='X-Forwarded-For: 203.0.113.77' http://127.0.0.1:8080/.env >/dev/null 2>&1 || true
st_untrusted=$(in_liminwall curl -sS -H "Authorization: Bearer $ice_jwt" http://127.0.0.1:8787/api/ice/status || true)
same 'LIMINWALL_TRUSTED_PROXIES 未設定時の実 Nginx 経由アクセスで untrusted_proxy_peer を検知する' \
  "$(printf '%s' "$st_untrusted" | jq -r '[.trusted_proxies_configured, (.untrusted_proxy_headers_seen >= 1), .untrusted_proxy_peer] | @tsv' 2>/dev/null || true)" \
  "$(printf 'false\ttrue\t%s' "$nginx_ip")"

# LIMINWALL_TRUSTED_PROXIES=$nginx_ip + LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1 で liminwall を再起動し、厳格 PQ 起動と 2 送信元 IP 分離を検証。
drill_uid=$(id -u)
drill_gid=$(id -g)
if [ "$drill_uid" -eq 0 ]; then
  drill_uid=1000
  drill_gid=1000
fi
(
  export LIMINWALL_UID="$drill_uid" LIMINWALL_GID="$drill_gid" LIMINWALL_TRUSTED_PROXIES="$nginx_ip" LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1
  compose up -d --no-deps --wait --wait-timeout 90 liminwall
) >/dev/null 2>&1 || bad 'LIMINWALL_TRUSTED_PROXIES + 厳格 PQ での liminwall 起動に失敗'
ice_jwt2=$(in_liminwall curl -sS -X POST http://127.0.0.1:8787/api/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"Liminwall\",\"password\":\"$ice_pass\"}" | jq -r '.token // empty' 2>/dev/null || true)
expect '厳格 PQ (LIMINWALL_ICE_REQUIRE_PQ_EVIDENCE=1) + LIMINWALL_TRUSTED_PROXIES 起動後にログインできた' yes test -n "$ice_jwt2"

docker exec liminwall-ice-nginx-test wget -qO- --header='X-Forwarded-For: 203.0.113.10' http://127.0.0.1:8080/.env >/dev/null 2>&1 || true
docker exec liminwall-ice-nginx-test wget -qO- --header='X-Forwarded-For: 198.51.100.20' http://127.0.0.1:8080/.git/config >/dev/null 2>&1 || true
st_trusted=$(in_liminwall curl -sS -H "Authorization: Bearer $ice_jwt2" http://127.0.0.1:8787/api/ice/status || true)
same '実 Nginx + LIMINWALL_TRUSTED_PROXIES 構成で 2 送信元 IP を分離記録し未信頼警告が 0 件になる' \
  "$(printf '%s' "$st_trusted" | jq -r '[.trusted_proxies_configured, .untrusted_proxy_headers_seen, .pq_evidence_required, .pq_evidence_configured, ([.recent_events[] | select(.action=="decoy_tripped" and .target=="203.0.113.10")] | length >= 1), ([.recent_events[] | select(.action=="decoy_tripped" and .target=="198.51.100.20")] | length >= 1)] | @tsv' 2>/dev/null || true)" \
  "$(printf 'true\t0\ttrue\ttrue\ttrue\ttrue')"

docker rm -f liminwall-ice-nginx-test >/dev/null 2>&1 || true
rm -f "$nginx_conf"
in_liminwall rm -rf /tmp/ice-drill-pq.key.pem /tmp/ice-drill-pq.pub.pem /tmp/ice-drill-dec.json /app/keys/archive-pq.pub.pem /app/keys/ice-evidence

rm -rf data/tasks/decoy-check data/tasks/decoy-other data/tasks/decoy-link data/tasks/decoy-rel data/tasks/decoy-next data/tasks/decoy-alias data/tasks/decoy-proxychains

if [ "$fail" -ne 0 ]; then
  compose logs --tail 80 liminwall runner >&2
  exit 1
fi
