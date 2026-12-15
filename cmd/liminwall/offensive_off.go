//go:build !offensive

package main

// 既定のビルドは防御専用（RFC 0003）。攻撃シミュレーションは -tags offensive でだけ有効になる。
const offensiveBuild = false
