package torpolicy

import (
	"strings"
	"testing"
)

// CommandUsesTor のベンチの固定したシナリオ。guard の PreToolUse は Bash の呼び出しごとに
// これを通すので、小さなコマンドと、64KB の heredoc（大きなファイルを書く形）を測る。
var (
	benchSmallCommand = "nmap -sV -p 1-1000 --open -T4 10.0.0.5 && curl -s -k https://10.0.0.5:8443/api/v1/users?page=2 | jq '.data[] | {id, email}'"
	benchHeredoc64K   = "cat > /work/x.py <<'PY'\n" + strings.Repeat("def handler(request):\n    payload = request.json()\n    return {\"status\": \"ok\"}\n", 64*1024/72) + "PY\npython3 /work/x.py"
	// 部分文字列に tor を含む語（directory、storage、history、editor、torch）と URL を含む 64KB。
	benchHeredoc64KWords = "cat > /work/y.md <<'MD'\n" + strings.Repeat("See the directory storage history in the editor; torch.load('https://acme.example/model.pt').\n", 64*1024/96) + "MD\nwc -l /work/y.md"
	benchSmallTorSocks   = "curl -s -x socks5h://127.0.0.1:9050 https://acme.example/"
)

// 前段の確かめを入れる前の写し（commandUsesTorReference）も同じシナリオで測り、
// 同じ実行の中で前後を比べられるようにする。
func benchmarkCommandUsesTor(b *testing.B, cmd string, want bool) {
	for _, impl := range []struct {
		name string
		fn   func(string) (bool, string)
	}{{"current", CommandUsesTor}, {"reference", commandUsesTorReference}} {
		b.Run(impl.name, func(b *testing.B) {
			b.SetBytes(int64(len(cmd)))
			b.ReportAllocs()
			for b.Loop() {
				if got, _ := impl.fn(cmd); got != want {
					b.Fatalf("got %v, want %v", got, want)
				}
			}
		})
	}
}

func BenchmarkCommandUsesTorSmall(b *testing.B) { benchmarkCommandUsesTor(b, benchSmallCommand, false) }
func BenchmarkCommandUsesTorHeredoc64K(b *testing.B) {
	benchmarkCommandUsesTor(b, benchHeredoc64K, false)
}
func BenchmarkCommandUsesTorHeredoc64KWords(b *testing.B) {
	benchmarkCommandUsesTor(b, benchHeredoc64KWords, false)
}
func BenchmarkCommandUsesTorSmallTorSocks(b *testing.B) {
	benchmarkCommandUsesTor(b, benchSmallTorSocks, true)
}
