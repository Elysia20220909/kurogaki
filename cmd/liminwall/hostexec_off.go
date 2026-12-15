//go:build !hostexec

package main

// offensive のビルドは、コマンドをランナー（別のコンテナ）でだけ実行する（RFC 0004）。
// -tags hostexec は開発とテストのための抜け道で、今までどおりサーバーと同じ場所で実行する。
// 環境変数や設定では、こちらに切り替わらない。
const hostExecBuild = false
