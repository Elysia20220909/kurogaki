#!/bin/sh
# RFC 0004（3b）：コマンドの TCP 接続を、タスクの SOCKS5 の待ち受け経由にする。
# イメージの中では proxychains / proxychains4 の名前で置く。使い方は本物と同じ：
#   proxychains nmap -sT -Pn -n 192.0.2.10
# タスクの認証情報は、サーバーがコマンドに渡す HTTP_PROXY（http://task-N:秘密@127.0.0.1:8788）
# から取る。接続先は、タスクの許可ルールで判定される。タスクに属さないチャットの HTTP_PROXY は
# http://chat@… で、タスクの認証情報ではない（SOCKS5 の待ち受けも断る）。
set -eu

rest=${HTTP_PROXY:-}
rest=${rest#*://}
cred=${rest%@*}
if [ -z "$rest" ] || [ "$cred" = "$rest" ] || [ "${cred#task-}" = "$cred" ]; then
  echo '【Liminwall】proxychains: タスクの認証情報（HTTP_PROXY）がありません。タスクのコマンドからだけ使えます。' >&2
  exit 126
fi

# 設定には認証情報が入るので、名前の付いたファイルには置かない（#195）。ランナーは、接続が切れたコマンドを
# プロセスグループごと SIGKILL で止め、そのとき後始末（trap）は動かない。一時ファイルを記述子 9 で
# 開いてから消し、消したあとで設定を書く。この包みが終わるまで記述子を持ち、終われば（SIGKILL でも）、中身は
# カーネルが消す。
# 本物の proxychains4 は、設定のパスを PROXYCHAINS_CONF_FILE に入れてコマンドを exec するだけで、設定を読むのは、
# 各プロセスに読み込まれたライブラリ（コマンドが起動した子のプロセスも、もう一度読む）。そこで、どのプロセスからも
# 開ける /proc/<この包み>/fd/9 を渡す。子のプロセスが記述子を閉じても（Python の subprocess など）読める。
conf=$(mktemp)
exec 9<>"$conf"
rm -f "$conf"
# proxy_dns：名前は SOCKS5 の待ち受けに渡し、サーバーの側で引く（ランナーからは外の名前を引けない）。
printf 'strict_chain\nproxy_dns\ntcp_connect_time_out 8000\ntcp_read_time_out 15000\n[ProxyList]\nsocks5 127.0.0.1 %s %s %s\n' \
  "${LIMINWALL_SOCKS_PORT:-8789}" "${cred%%:*}" "${cred#*:}" >&9
# 包みは、記述子を持つ親として残る。コマンドには記述子を渡さないが、`コマンド 9<&-` とは書かない。dash は、
# コマンドの向け直しを fork の前に包み自身で行うので、コマンドが動くあいだ、包みの記述子 9 も閉じてしまう。
# 閉じるのは、サブシェルの中だけにする。最後のコマンドにしないのは、シェルが fork せずに置き換わらないため。
# 終了コードは、そのまま返す（$$ は、サブシェルの中でも、この包みを指す）。
status=0
(exec 9<&-; exec /usr/bin/proxychains4 -q -f "/proc/$$/fd/9" "$@") || status=$?
exit "$status"
