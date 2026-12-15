#!/bin/sh
# Liminwall デーモン起動スクリプト（Linux / macOS / Docker ENTRYPOINT）
#
# 使い方:
#   ./start.sh                       フォアグラウンド実行（Ctrl-C で停止）
#   nohup ./start.sh >liminwall.log 2>&1 &   バックグラウンド常駐
#   ./start.sh -addr :9000           追加の引数はそのまま liminwall へ渡す
#
# このスクリプトがすることは一つだけです。liminwall を実行し、プロセスが終わったら終了コードを見て、再起動するかを決めます。
#
#   0      ユーザーが正常停止     → ループ終了
#   75     プログラムが再起動を要求 → すぐ再実行（画面の「ワンクリック更新」または「ロールバック」）
#   それ以外  異常終了          → バックオフ後に再実行（1→2→4…最大 60 秒）
#
# ダウンロード・SHA256 チェックサム検証・バージョン入れ替えは、ここでは故意に行いません。そのロジックを sh と bat の二本に置くと、
# いちばん間違えてはいけない部分が二重になります。動かないバイナリへ一度入れ替わると、このスクリプトはそれを忠実に
# 繰り返し起動し、ユーザーはマシンへ入って手で戻すしかありません。検証と入れ替えはすべて Go（selfupdate パッケージ）に置き、
# liminwall が起動時に自分で処理します。スクリプトは単純なままにします。
set -u

cd "$(dirname "$0")" || exit 1

BIN=./liminwall
[ -x "$BIN" ] || { echo "[liminwall] 実行ファイルが見つかりません: $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# 停止シグナルを liminwall 本体へ転送します。
#
# Docker ではこれが必須です。docker stop は SIGTERM を PID 1（このスクリプト）にだけ送り、
# 子プロセスには送りません。転送しないと liminwall はシグナルを受け取れず、穏やかに終了できず、
# 10 秒後に SIGKILL で強制終了され、実行中の作業が途中で切れます。
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# シグナルは wait を中断し、128 より大きい値を返します。このとき子プロセスはまだ穏やかな終了の途中なので、
	# もう一度 wait しないと本当の終了コードを得られません。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[liminwall] 停止しました"
		exit 0
	fi

	case "$code" in
		0)
			echo "[liminwall] 正常終了"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/ロールバックの準備ができています。再実行すると liminwall が起動時にバージョン入れ替えを完了します（selfupdate.Bootstrap を参照）。
			echo "[liminwall] 再起動要求（新しい版を適用）…"
			delay=1
			;;
		*)
			echo "[liminwall] 異常終了 (code=$code)。${delay}s 後に再起動" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
