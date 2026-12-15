@echo off
rem コンソールを UTF-8 にします。そうしないと、このファイルの日本語が別コードページの端末で崩れます。
chcp 65001 >nul 2>&1
rem Liminwall デーモン起動スクリプト（Windows）
rem
rem 使い方:
rem   start.bat                  フォアグラウンド実行（Ctrl-C で停止）
rem   start.bat -addr :9000      追加の引数はそのまま liminwall へ渡す
rem
rem このスクリプトがすることは一つだけです。liminwall.exe を実行し、プロセスが終わったら終了コードを見て、再起動するかを決めます。
rem
rem   0      ユーザーが正常停止  -> ループ終了
rem   75     プログラムが再起動を要求 -> すぐ再実行（画面の「ワンクリック更新」または「ロールバック」）
rem   それ以外  異常終了       -> バックオフ後に再実行（1->2->4…最大 60 秒）
rem
rem ダウンロード・SHA256 チェックサム検証・バージョン入れ替えはここでは行わず、すべて liminwall が起動時に自分で処理します
rem （selfupdate パッケージ）。スクリプトは単純なままにします。詳しくは start.sh 先頭の説明を参照してください。

setlocal enabledelayedexpansion
cd /d "%~dp0"

set "BIN=liminwall.exe"
if not exist "%BIN%" (
	echo [liminwall] 実行ファイルが見つかりません: %BIN% 1>&2
	exit /b 1
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [liminwall] 正常終了
	exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
	rem 更新/ロールバックの準備ができています。再実行すると liminwall が起動時にバージョン入れ替えを完了します。
	echo [liminwall] 再起動要求: 新しい版を適用…
	set /a delay=1
	goto loop
)

echo [liminwall] 異常終了 ^(code=!code!^), !delay!s 後に再起動 1>&2
rem timeout はリダイレクトされたコンソールで失敗するため、ping で代用します（N 秒の遅延には N+1 回必要）。
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
