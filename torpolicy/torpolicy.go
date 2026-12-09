// Package torpolicy は、Tor を経由・対象とする操作を拒否するための判定を集めた、
// リポジトリの他のパッケージに依存しない葉パッケージである（docs/whitehat-policy.md
// §2-3「監査性」、§2-6「検知回避をしない」）。
//
// 許可された診断は、どこから来た操作かを対象の所有者が追えてこそ正当である。
// 出どころを隠す経路（Tor）と、所有も許可も証明できない対象（.onion）は、
// 本プロジェクトの用途に要らないので、3 つの入口で拒否する。
//
//   - 出口プロキシ: ProxyIsTor（設定の保存時・起動時の読み込み時）
//   - 診断対象:     HostIsOnion（スコープ登録時）
//   - ツール呼び出し: CommandUsesTor / InputTargetsOnion（guard の PreToolUse。
//     worker・chat に加え、planner・main agent のセッションにも床だけを掛ける）
//
// これは DB の遮断ルール（利用者が無効化・削除できる）とは別の、コード側の固定の
// 床である。設定で外せない。
//
// 限界（正直に書く）: 判定は文字列と既定ポートに基づく。別名にしたバイナリや
// 既定以外のポートで動かした Tor はすり抜ける。出口プロキシと URL の判定
// （ProxyIsTor・HostIsOnion・InputTargetsOnion）は、同じ宛先の別の綴り（先頭に 0 を
// 付けたポート、% で書いた名前、IDNA で写すと .onion になる全角の綴り）も拒む（#233）。
// シェルのコマンドの判定（CommandUsesTor）は正規表現の文字列照合なので、その
// 別の綴りをまだ見逃す。これは「うっかりと安易な悪用を止める柵」であり、
// 対象を限定する本命は段階 3 のスコープ allowlist である。
// Tor 出口ノード一覧との照合は、外部通信が要りローカル優先の設計と合わないため、
// 意図して入れていない。
package torpolicy

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// Tor の既定 SOCKS ポート（9050: tor デーモン、9150: Tor Browser）。
// 先頭の 0 を除いた数字で引く（dial は 09050 も 9050 としてつなぐ。#233）。
var torSocksPorts = map[string]bool{"9050": true, "9150": true}

// HostIsOnion は、ホスト名（ポート・スキーム・パスが付いていてもよい）が
// .onion のものかを返す。
//
// 同じ宛先の別の綴りも .onion とみなす（#233）。net/http は、URL の名前の % を
// 戻し（url.Parse）、ASCII 以外を含む名前を IDNA（UTS #46 の Lookup）で写してから
// つなぐ。そのため、全角の終止符（．）・句点（。）・全角の ｏｎｉｏｎ も .onion へ届く。
// 写しが失敗しても、写した結果が .onion なら止める側に倒す（net/http 以外の
// クライアントは、写しの失敗の扱いが違い得るため）。
func HostIsOnion(raw string) bool {
	h := hostPart(raw)
	if nameIsOnion(h) {
		return true
	}
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" && nameIsOnion(u.Hostname()) {
		return true // url.Parse が読む名前（% を戻した名前など）
	}
	return false
}

// hostPart は、URL・host:port・名前だけのどの形からも、小文字にした名前の部分を取り出す。
func hostPart(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return h
}

// nameIsOnion は、名前（ポートやパスを含まない）が .onion かを返す。ASCII 以外を
// 含む名前は、net/http と同じ IDNA の写しのあとでも確かめる（net/http も、ASCII
// だけの名前は写さない）。
func nameIsOnion(h string) bool {
	if isOnion(h) {
		return true
	}
	if isASCII(h) {
		return false
	}
	mapped, _ := idna.Lookup.ToASCII(h)
	return isOnion(mapped)
}

func isOnion(h string) bool {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h == "onion" || strings.HasSuffix(h, ".onion")
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// ProxyIsTor は、プロキシ URL が Tor を指すとみなせるかを返す。
// SOCKS 系スキームで既定の Tor ポート（9050 / 9150。先頭に 0 を付けた書き方も）を
// 指す場合と、プロキシのホスト自体が .onion の場合が該当する。空文字（直結）は false。
func ProxyIsTor(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if HostIsOnion(u.Hostname()) {
		return true
	}
	return strings.HasPrefix(strings.ToLower(u.Scheme), "socks") && torSocksPorts[strings.TrimLeft(u.Port(), "0")]
}

// RedactProxy は、ログに書くためにプロキシ URL から認証情報（user:pass@）を除き、
// scheme://host:port だけを返す。解析できない値は中身を出さず "(解析できない値)" にする。
func RedactProxy(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "(解析できない値)"
	}
	return u.Scheme + "://" + u.Host
}

var (
	// コマンドの先頭位置（行頭、または ; & | ( ` $( の直後）に置かれた Tor 系の
	// 実行ファイル。sudo / env VAR=… / パス付き（/usr/bin/tor）も拾う。
	reTorBinary = regexp.MustCompile(`(?i)(?:^|[;&|(\n` + "`" + `])\s*(?:(?:sudo|nohup|exec|command)\s+|env\s+(?:\S+=\S*\s+)*)*(?:[^\s;&|]*/)?(tor|torsocks|torify|tor-resolve)(?:\s|$|[;&|)])`)
	// SOCKS プロキシ URL が Tor の既定ポートを指す（curl -x socks5h://127.0.0.1:9050 など）。
	reTorSocksURL = regexp.MustCompile(`(?i)socks[45]?[ah]?://[^\s'"]*:(?:9050|9150)(?:[^0-9]|$)`)
	// curl の --socks5 / --socks5-hostname / --socks4a と、--proxy 無しで host:port を渡す形。
	reTorSocksFlag = regexp.MustCompile(`(?i)--socks[45]a?(?:-hostname)?[=\s]+['"]?[^\s'"]*:(?:9050|9150)(?:[^0-9]|$)`)
	// .onion を宛先とする URL（スキーム付き）。接続しないコマンド（grep・echo など）の
	// 引数に現れるだけのものは、commandConnectsToOnion が区画ごとに見分けて除く。
	reOnionURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://(?:[^\s/'"@]*@)?[a-z0-9.-]*\.onion(?:[:/?#'"\s]|$)`)
)

// CommandUsesTor は、シェルコマンドが Tor を経由する・Tor を起動する・.onion へ
// 接続する形かを返す。該当したときは監査ログ向けの短い種別も返す。
//
// 正規表現は、一致に必ず要る部分文字列が無いときは走らせない（mayRunTorBinary など）。
// 正規表現だけで判定したときと結果は変わらない。上の正規表現を変えるときは、
// 前段の確かめが一致の必要条件のままかを見直す（command_reference_test.go が比べる）。
func CommandUsesTor(cmd string) (bool, string) {
	switch {
	case strings.TrimSpace(cmd) == "":
		return false, ""
	case mayRunTorBinary(cmd) && reTorBinary.MatchString(cmd):
		return true, "tor-binary"
	case mayUseTorSocksPort(cmd) && (reTorSocksURL.MatchString(cmd) || reTorSocksFlag.MatchString(cmd)):
		return true, "tor-socks-proxy"
	case mayContainOnionURL(cmd) && commandConnectsToOnion(cmd):
		return true, "onion-url"
	}
	return false, ""
}

// mayRunTorBinary は、reTorBinary が一致するための必要条件を返す。一致するなら、
// 実行ファイル名は大文字小文字を問わない "tor" で始まり、その直前は文字列の先頭か
// torNameBefore のバイト、直後は文字列の終わりか torNameAfter のバイトである。
// (?i) の t・o・r と同じに扱われる文字は ASCII の大文字小文字だけなので、
// バイトの比較で足りる（TestPrefilterLettersFoldOnlyToASCII が確かめる）。
//
// 探し方は Horspool 法である。3 バイトの窓の末尾のバイトを見て、t なら 2、o なら 1、
// それ以外（r を含む）なら 3 バイト進める。b|0x20 が 't' になるのは T と t だけ
// （o・r も同じ）なので、この比較は大文字小文字を問わない一致と等しい。
func mayRunTorBinary(cmd string) bool {
	for end := 2; end < len(cmd); {
		switch cmd[end] | 0x20 {
		case 't':
			end += 2
			continue
		case 'o':
			end++
			continue
		case 'r':
			start := end - 2
			if cmd[start]|0x20 == 't' && cmd[end-1]|0x20 == 'o' &&
				(start == 0 || torNameBefore(cmd[start-1])) && (end+1 == len(cmd) || torNameAfter(cmd[end+1])) {
				return true
			}
		}
		end += 3
	}
	return false
}

// torNameBefore は、reTorBinary で実行ファイル名の直前に来うるバイトかを返す。
// パスの / と、\s（\t \n \f \r と空白）と、コマンドの区切り ; & | ( ` である。
func torNameBefore(b byte) bool {
	switch b {
	case '/', '\t', '\n', '\f', '\r', ' ', ';', '&', '|', '(', '`':
		return true
	}
	return false
}

// torNameAfter は、reTorBinary で "tor" の直後に来うるバイトかを返す。名前の終わり
// （\s と ; & | )）と、torsocks・torify・tor-resolve の 4 文字目である。(?i) の s は
// ſ（U+017F、UTF-8 で C5 BF）とも一致するので、その先頭のバイトも含める。
func torNameAfter(b byte) bool {
	switch b {
	case '\t', '\n', '\f', '\r', ' ', ';', '&', '|', ')', 's', 'S', 0xC5, 'i', 'I', '-':
		return true
	}
	return false
}

// mayUseTorSocksPort は、reTorSocksURL と reTorSocksFlag が一致するための必要条件を返す。
// どちらも ":9050" か ":9150" を含む。スキームやオプションの "socks" は、(?i) で
// ſ・K（U+212A）とも一致するため、前段の確かめには使わない。
// 2 つのポートを一度の走査で探す（: ごとに後ろの 4 バイトを見る）。
func mayUseTorSocksPort(cmd string) bool {
	for s := cmd; ; {
		i := strings.IndexByte(s, ':')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if len(s) >= 4 && s[0] == '9' && (s[1] == '0' || s[1] == '1') && s[2] == '5' && s[3] == '0' {
			return true
		}
	}
}

// mayContainOnionURL は、reOnionURL が一致するための必要条件を返す。一致するなら
// "://" と、大文字小文字を問わない ".onion" を含む（o・n・i も ASCII の大文字小文字だけと同じに扱われる）。
func mayContainOnionURL(cmd string) bool {
	if !strings.Contains(cmd, "://") {
		return false
	}
	for s := cmd; ; {
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if len(s) >= 5 && s[0]|0x20 == 'o' && s[1]|0x20 == 'n' && s[2]|0x20 == 'i' && s[3]|0x20 == 'o' && s[4]|0x20 == 'n' {
			return true
		}
	}
}

// passivePrograms は、引数に URL があってもそこへ接続しないコマンドである。
// ログの調査（grep 'http://x.onion/' access.log）や、見つけた指標の記録
// （printf … >> findings.txt）を止めないために使う。ここに無いコマンドは、
// 接続し得るものとして扱う（分からないものは止める側に倒す）。
//
// 引数の中から別のコマンドを走らせられるプログラムは、ここに入れない。
// awk（system()）、sed（e コマンド）、find（-exec）、xargs などである。
// それらの引数に .onion の URL があれば、接続し得るものとして止める。
var passivePrograms = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true,
	"echo": true, "printf": true, "cat": true, "tee": true,
	"head": true, "tail": true, "sort": true, "uniq": true, "wc": true, "cut": true, "tr": true,
	"jq": true, "strings": true,
	"ls": true, "cd": true, "pwd": true, "touch": true, "mkdir": true, "test": true, "[": true, "true": true, ":": true,
}

// commandConnectsToOnion は、.onion の URL を含むコマンドが接続し得るかを返す。
// コマンドを引用符の外の ; | & 改行で区切り、区画ごとに先頭のプログラムを見る。
// すべての区画が passivePrograms のプログラムで、どこにも置換（$( )・`・<( )・>( )）が
// 無いときだけ、URL は宛先ではないとみなす。一つでも他のプログラムがあれば止める。
// URL を含む区画だけを見ると、echo URL | xargs curl のように、URL を次の区画の
// プログラムへ渡して接続する形を見逃すためである。
func commandConnectsToOnion(cmd string) bool {
	if !reOnionURL.MatchString(cmd) {
		return false
	}
	if hasSubstitution(cmd) {
		return true // 置換の中で接続し得る
	}
	for _, seg := range splitShellSegments(cmd) {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		if !passivePrograms[segmentProgram(seg)] {
			return true
		}
	}
	return false
}

// hasSubstitution は、区画に別のコマンドを走らせる置換があるかを返す。
// コマンド置換（$( ) と `）と、プロセス置換（<( ) と >( )）を見る。
func hasSubstitution(seg string) bool {
	for _, s := range []string{"$(", "`", "<(", ">("} {
		if strings.Contains(seg, s) {
			return true
		}
	}
	return false
}

// splitShellSegments は、引用符（' と "）の外にある ; | & 改行でコマンドを区切る。
// シェルの完全な解析ではない。引用符が閉じていなければ、残りを一つの区画として返す。
func splitShellSegments(cmd string) []string {
	var segs []string
	var quote rune
	start := 0
	for i, r := range cmd {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ';' || r == '|' || r == '&' || r == '\n':
			segs = append(segs, cmd[start:i])
			start = i + 1
		}
	}
	return append(segs, cmd[start:])
}

// segmentProgram は、区画の先頭のプログラム名（パスを除いた名前）を返す。
// sudo などの前置きと、VAR=値 の代入は読み飛ばす。
func segmentProgram(seg string) string {
	for _, f := range strings.Fields(seg) {
		f = strings.TrimLeft(f, "({")
		switch {
		case f == "", f == "sudo", f == "nohup", f == "exec", f == "command", f == "env", f == "time":
			continue
		case strings.Contains(f, "=") && !strings.HasPrefix(f, "="):
			continue // VAR=値
		}
		if i := strings.LastIndex(f, "/"); i >= 0 {
			f = f[i+1:]
		}
		return strings.ToLower(f)
	}
	return ""
}

// InputTargetsOnion は、URL を宛先として接続するツール（WebFetch、ブラウザーの
// navigate など）の入力 JSON で、最上位の "url" が .onion を指すかを返す。
// スキームの無い "abc.onion/path" も宛先として扱う。
func InputTargetsOnion(input []byte) bool {
	if len(input) == 0 {
		return false
	}
	var in struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return false
	}
	return HostIsOnion(in.URL)
}
