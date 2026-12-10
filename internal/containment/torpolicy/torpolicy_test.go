package torpolicy

import "testing"

func TestProxyIsTor(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                                     false, // 直結
		"http://127.0.0.1:8080":                false,
		"socks5://10.0.0.1:1080":               false, // 普通の SOCKS5 は通す
		"http://127.0.0.1:9050":                false, // HTTP の 9050 は Tor の SOCKS ではない
		"socks5://127.0.0.1:9050":              true,
		"socks5://user:pw@tor-host:9150":       true,
		"SOCKS5://127.0.0.1:9050":              true,
		"socks5://abcdefghijklmnop.onion:1080": true,
		"http://proxy.example.onion:3128":      true,
		"not a url":                            false,
	} {
		if got := ProxyIsTor(raw); got != want {
			t.Errorf("ProxyIsTor(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestHostIsOnion(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                              false,
		"example.com":                   false,
		"onion.example.com":             false,
		"myonion.com":                   false,
		"abc.onion":                     true,
		"ABC.Onion.":                    true,
		"abc.onion:8080":                true,
		"http://abc.onion/path?q=1":     true,
		"https://user@abc.onion:443/":   true,
		"https://example.com/abc.onion": false, // パス中の文字列は宛先ではない
	} {
		if got := HostIsOnion(raw); got != want {
			t.Errorf("HostIsOnion(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestCommandUsesTor(t *testing.T) {
	blocked := map[string]string{
		"tor":                                                 "tor-binary",
		"tor --SocksPort 9999 &":                              "tor-binary",
		"sudo tor -f /etc/tor/torrc":                          "tor-binary",
		"/usr/bin/tor":                                        "tor-binary",
		"cd /tmp && torsocks curl https://a.com":              "tor-binary",
		"echo hi; torify nmap -sT a.com":                      "tor-binary",
		"env FOO=1 torsocks wget https://a.com":               "tor-binary",
		"x=$(tor-resolve a.com)":                              "tor-binary",
		"curl -x socks5h://127.0.0.1:9050 https://a.com":      "tor-socks-proxy",
		"curl --socks5-hostname 127.0.0.1:9150 https://a.com": "tor-socks-proxy",
		"curl --socks5=localhost:9050 https://a.com":          "tor-socks-proxy",
		"ALL_PROXY=socks5://127.0.0.1:9050 nuclei -u a.com":   "tor-socks-proxy",
		"curl http://abcdefghijklmnop.onion/":                 "onion-url",
		"wget 'https://user@xyz.onion:8443/x'":                "onion-url",
	}
	for cmd, kind := range blocked {
		got, gotKind := CommandUsesTor(cmd)
		if !got || gotKind != kind {
			t.Errorf("CommandUsesTor(%q) = (%v, %q), want (true, %q)", cmd, got, gotKind, kind)
		}
	}
	for _, cmd := range []string{
		"",
		"ls -la",
		"curl https://acme.com/",
		"curl -x socks5://10.0.0.1:1080 https://acme.com/", // 普通の SOCKS5
		"curl -x http://127.0.0.1:8788 https://acme.com/",
		"curl http://acme.com:9050/",      // 対象のポートがたまたま 9050
		"nmap -p 9050,9150 acme.com",      // Tor ポートの有無を調べる診断は正当
		"grep -rn '\\.onion' access.log",  // 検知調査の検索語
		"cat tor",                         // 引数としての tor
		"ls /etc/tor",                     // 設定ディレクトリを見るだけ
		"apt list --installed | grep tor", // 引数としての tor
		"./monitor --mode storage",        // 部分一致しない
		"vectorize input.txt",
		"curl https://acme.com/abc.onion", // パス中の文字列
		"curl -x socks5://10.0.0.1:19050 https://acme.com/",
	} {
		if got, kind := CommandUsesTor(cmd); got {
			t.Errorf("CommandUsesTor(%q) blocked as %q, want allow", cmd, kind)
		}
	}
}

func TestInputTargetsOnion(t *testing.T) {
	for _, in := range []string{
		`{"url":"http://abcdefghijklmnop.onion/login"}`,
		`{"url":"abcdefghijklmnop.onion/login"}`, // スキーム無しでも宛先
		`{"url":"HTTPS://user@XYZ.onion:8443/"}`,
	} {
		if !InputTargetsOnion([]byte(in)) {
			t.Errorf("InputTargetsOnion(%q) = false, want true", in)
		}
	}
	for _, in := range []string{
		``,
		`not json`,
		`{"url":"https://acme.com/"}`,
		`{"url":"https://acme.com/?next=http://abc.onion/"}`,                // 宛先は acme.com
		`{"note":"the page links to http://abc.onion/ — report it"}`,        // 所見の記録は妨げない
		`{"url":"https://acme.com/","detail":"links to http://abc.onion/"}`, // url 以外の欄は見ない
	} {
		if InputTargetsOnion([]byte(in)) {
			t.Errorf("InputTargetsOnion(%q) = true, want false", in)
		}
	}
}

// ログに認証情報を出さない。
func TestRedactProxy(t *testing.T) {
	for raw, want := range map[string]string{
		"socks5://alice:s3cret@127.0.0.1:9050": "socks5://127.0.0.1:9050",
		"socks5://127.0.0.1:9150":              "socks5://127.0.0.1:9150",
		" http://u:p@proxy.abc.onion:3128/x ":  "http://proxy.abc.onion:3128",
		"::not a url::":                        "(解析できない値)",
		"":                                     "(解析できない値)",
	} {
		got := RedactProxy(raw)
		if got != want {
			t.Errorf("RedactProxy(%q) = %q, want %q", raw, got, want)
		}
	}
}

// .onion の URL は、接続し得るコマンドの区画にあるときだけ宛先とみなす。
func TestCommandOnionURLOnlyBlocksConnectingCommands(t *testing.T) {
	for _, cmd := range []string{
		"cd /tmp; curl -s http://abcdefghijklmnop.onion/ | grep title",
		"echo $(curl http://abcdefghijklmnop.onion/)", // 置換の中で接続する
		"echo `curl http://abcdefghijklmnop.onion/`",
		"sudo nc -X 5 http://abcdefghijklmnop.onion/ 80",
		`python3 -c "import requests; requests.get('http://abcdefghijklmnop.onion/')"`, // 分からないものは止める
		"grep x log.txt && curl http://abcdefghijklmnop.onion/",
		"FOO=1 wget http://abcdefghijklmnop.onion/",
		// 引数から別のコマンドを走らせられるプログラムは、接続しない扱いにしない。
		`awk 'BEGIN {system("curl http://abcdefghijklmnop.onion/")}'`,
		`sed -n '1e curl http://abcdefghijklmnop.onion/' x`,
		"find . -exec curl http://abcdefghijklmnop.onion/ {} +",
		"echo http://abcdefghijklmnop.onion/ | xargs curl", // URL を次の区画のプログラムへ渡して接続する
		"echo http://abcdefghijklmnop.onion/ | bash",
		"cat <(curl http://abcdefghijklmnop.onion/)",                 // プロセス置換の中で接続する
		"echo hi | tee >(curl -d @- http://abcdefghijklmnop.onion/)", // 同上（出力側）
	} {
		if got, kind := CommandUsesTor(cmd); !got || kind != "onion-url" {
			t.Errorf("CommandUsesTor(%q) = (%v, %q), want (true, onion-url)", cmd, got, kind)
		}
	}
	// 接続しないコマンドの引数に現れる URL は宛先ではない（ログ調査・指標の記録）。
	for _, cmd := range []string{
		"grep -F 'http://abcdefghijklmnop.onion/' access.log",
		"printf '%s' 'http://abcdefghijklmnop.onion/' >> findings.txt",
		`echo "IOC: http://abcdefghijklmnop.onion/a;b|c" | tee -a notes.md`, // 引用符の中の ; | は区切りではない
		"cat access.log | grep 'https://xyz.onion/' | sort | uniq -c",
		"sudo /usr/bin/grep -rn 'http://abcdefghijklmnop.onion' /var/log",
		"cd /var/log && grep -c 'http://abcdefghijklmnop.onion/' access.log",
	} {
		if got, kind := CommandUsesTor(cmd); got {
			t.Errorf("CommandUsesTor(%q) blocked as %q, want allow", cmd, kind)
		}
	}
}
