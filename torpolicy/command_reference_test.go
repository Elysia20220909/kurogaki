package torpolicy

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// commandUsesTorReference は、前段の確かめを入れる前の CommandUsesTor の写しである。
// CommandUsesTor は利用者が外せない床なので、判定と種別が 1 件でもこれと違えば失敗にする。
// 正規表現と commandConnectsToOnion は本体と同じものを使い、前段の確かめだけを比べる。
func commandUsesTorReference(cmd string) (bool, string) {
	switch {
	case strings.TrimSpace(cmd) == "":
		return false, ""
	case reTorBinary.MatchString(cmd):
		return true, "tor-binary"
	case reTorSocksURL.MatchString(cmd), reTorSocksFlag.MatchString(cmd):
		return true, "tor-socks-proxy"
	case commandConnectsToOnion(cmd):
		return true, "onion-url"
	}
	return false, ""
}

// referenceCorpus は、差分の試験とファジングの種に使う入力である。既存の試験の例に、
// 大文字小文字・Unicode の大文字小文字の同一視（ſ は s、K は k と同じに扱われる）・
// 全角・不正な UTF-8・区切りの文字・エスケープの違いを足した。
var referenceCorpus = []string{
	"", " ", "\t\n", "tor", "TOR", "Tor", "tOr", " tor", "tor ", "x tor", "xtor", "torx",
	"tor --SocksPort 9999 &", "sudo tor -f /etc/tor/torrc", "/usr/bin/tor", "/usr/bin/TOR\n",
	"cd /tmp && torsocks curl https://a.com", "echo hi; torify nmap -sT a.com",
	"env FOO=1 torsocks wget https://a.com", "x=$(tor-resolve a.com)", "a|tor", "a&tor", "a;tor", "(tor)",
	"`tor`", "a\ntor", "a\rtor", "a\ftor", "a\vtor", "a\u00a0tor", "a\u3000tor", "TorSocks curl x",
	"torſocks curl x", "TORſOCKS curl x", "torsoc\u212as curl x", "TORIFY nmap", "tor-RESOLVE a.com",
	"\uff54\uff4f\uff52", "t\\or", "'tor'", "\"tor\"", "\xfftor", "\xff tor", "tor\xff", "tor\x00",
	"nohup exec command tor", "env A=1 B= tor", "sudo  /opt/x/tor;", "torch train.py", "tornado run",
	"curl -x socks5h://127.0.0.1:9050 https://a.com", "curl --socks5-hostname 127.0.0.1:9150 https://a.com",
	"curl --socks5=localhost:9050 https://a.com", "ALL_PROXY=socks5://127.0.0.1:9050 nuclei -u a.com",
	"curl -x SOCKS5H://127.0.0.1:9050 x", "curl -x ſocks5h://127.0.0.1:9050 x", "curl -x soc\u212as5://h:9150 x",
	"curl --ſocks5 h:9050 x", "curl --SOCKS4A='h:9150' x", "curl --soc\u212as5-hostname h:9050",
	"curl -x socks5://h:90500 x", "curl -x socks5://h:9050", "curl -x socks5://h:\uff19\uff10\uff15\uff10 x",
	"curl -x socks5://h%3A9050 x", "curl -x socks5://h:9050/ x", "curl -x socks5://10.0.0.1:19050 https://acme.com/",
	"curl http://abcdefghijklmnop.onion/", "wget 'https://user@xyz.onion:8443/x'", "curl HTTP://X.ONION/",
	"curl http://x.Onion", "curl http://x.\uff4fnion/", "curl http://x%2eonion/", "curl http://x\\.onion/",
	"curl \u212a://x.onion/", "curl ſ://x.onion/", "grep -F 'http://abcdefghijklmnop.onion/' access.log",
	"echo $(curl http://abcdefghijklmnop.onion/)", "echo http://abcdefghijklmnop.onion/ | xargs curl",
	"cat <(curl http://abcdefghijklmnop.onion/)", "printf '%s' 'http://a.onion/' >> f.txt",
	"curl https://acme.com/abc.onion", "grep -rn '\\.onion' access.log", "nmap -p 9050,9150 acme.com",
	"curl http://acme.com:9050/", "apt list --installed | grep tor", "./monitor --mode storage",
	"ls /etc/tor", "cat tor", "vectorize input.txt",
	"nmap -sV -p 1-1000 --open -T4 10.0.0.5 && curl -s -k https://10.0.0.5:8443/api/v1/users?page=2 | jq '.data[] | {id, email}'",
}

func checkAgainstReference(t *testing.T, cmd string) {
	t.Helper()
	got, gotKind := CommandUsesTor(cmd)
	want, wantKind := commandUsesTorReference(cmd)
	if got != want || gotKind != wantKind {
		t.Fatalf("CommandUsesTor(%q) = (%v, %q), 前段の確かめを入れる前は (%v, %q)", cmd, got, gotKind, want, wantKind)
	}
}

func TestCommandUsesTorMatchesReferenceCorpus(t *testing.T) {
	for _, cmd := range referenceCorpus {
		checkAgainstReference(t, cmd)
	}
}

// 実行ファイル名の直前・直後の 1 バイトを 256 通りすべて試す。名前は大文字小文字と
// ſ（s と同じに扱われる）の違いを含める。
func TestCommandUsesTorMatchesReferenceAroundBinaryName(t *testing.T) {
	names := []string{"tor", "TOR", "Tor", "torsocks", "TORSOCKS", "torſocks", "torsoc\u212as", "torify", "TorIfy", "tor-resolve", "TOR-RESOLVE"}
	for _, name := range names {
		for b := 0; b < 256; b++ {
			c := string([]byte{byte(b)})
			for _, cmd := range []string{
				c + name, "x" + c + name, name + c, name + c + "x", "x " + name + c, c + name + c,
			} {
				checkAgainstReference(t, cmd)
			}
		}
	}
}

// ポートとスキームの周りの 1 バイトを 256 通りすべて試す。
func TestCommandUsesTorMatchesReferenceAroundSocksAndOnion(t *testing.T) {
	for b := 0; b < 256; b++ {
		c := string([]byte{byte(b)})
		for _, cmd := range []string{
			"curl -x socks5h://h" + c + "9050 x", "curl -x socks5h://h:9050" + c, "curl --socks5" + c + "h:9150",
			"curl -x socks5h:" + c + "/h:9050", "curl http:/" + c + "x.onion/", "curl http://x" + c + "onion/",
			"curl http://x.onion" + c, "curl" + c + "http://x.onion/", c + "tor --version",
		} {
			checkAgainstReference(t, cmd)
		}
	}
}

// tokenCommand は、判定に効く断片をつないだコマンドを作る（testing/quick の入力）。
// 一様な乱数の文字列では正規表現がほぼ一致しないため、断片を並べて境界の近くを試す。
type tokenCommand string

var commandTokens = []string{
	"tor", "TOR", "Tor", "torsocks", "torſocks", "torify", "tor-resolve", "socks", "SOCKS", "ſocks", "soc\u212as",
	"socks5h", "socks4a", "--socks5", "--socks5-hostname", "-x", "://", ":", "9050", "9150", "90500", "19050",
	".onion", ".ONION", ".Onion", ".\uff4fnion", "onion", "abc", "x", "127.0.0.1", "@", "/", "/usr/bin/", "sudo",
	"env", "A=1", "nohup", "curl", "wget", "grep", "echo", "cat", "xargs", "bash", "$(", ")", "`", "<(", ">(",
	"(", "{", ";", "&", "&&", "|", "\n", "\r", "\t", " ", " ", " ", "'", "\"", "\\", "=", "-", "\xff", "\u00a0",
	"\u3000", "\uff54\uff4f\uff52", "%2e", "%3A",
}

func (tokenCommand) Generate(r *rand.Rand, size int) reflect.Value {
	n := 1 + r.Intn(2+size)
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(commandTokens[r.Intn(len(commandTokens))])
	}
	return reflect.ValueOf(tokenCommand(b.String()))
}

func TestCommandUsesTorMatchesReferenceQuick(t *testing.T) {
	same := func(c tokenCommand) bool {
		got, gotKind := CommandUsesTor(string(c))
		want, wantKind := commandUsesTorReference(string(c))
		return got == want && gotKind == wantKind
	}
	if err := quick.Check(same, &quick.Config{MaxCount: 20000, Rand: rand.New(rand.NewSource(1))}); err != nil {
		t.Fatal(err)
	}
}

// FuzzCommandUsesTorMatchesReference は、任意のバイト列で前段の確かめを入れる前と
// 判定が一致することを確かめる。種は referenceCorpus と testdata/fuzz にある。
func FuzzCommandUsesTorMatchesReference(f *testing.F) {
	for _, cmd := range referenceCorpus {
		f.Add(cmd)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		checkAgainstReference(t, cmd)
		// 同じ入力を大文字・小文字にそろえたものと、有効な UTF-8 に直したものも比べる。
		checkAgainstReference(t, strings.ToUpper(cmd))
		checkAgainstReference(t, strings.ToLower(cmd))
		if !utf8.ValidString(cmd) {
			checkAgainstReference(t, strings.ToValidUTF8(cmd, "\uFFFD"))
		}
	})
}
