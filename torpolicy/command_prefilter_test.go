package torpolicy

import (
	"math/rand"
	"regexp"
	"testing"
	"testing/quick"
	"unicode/utf8"
)

// 前段の確かめは、(?i) の t・o・r・n・i が ASCII の大文字小文字とだけ同じに扱われることに
// 頼っている。Go の Unicode の表が変わってこれが崩れたら落ちる。s と k は ſ・K とも
// 同じに扱われるので、"socks" を前段の確かめに使っていないことも、ここで確かめる。
func TestPrefilterLettersFoldOnlyToASCII(t *testing.T) {
	for _, letter := range []string{"t", "o", "r", "n", "i"} {
		re := regexp.MustCompile(`(?i)` + letter)
		for r := rune(utf8.RuneSelf); r <= utf8.MaxRune; r++ {
			if utf8.ValidRune(r) && re.MatchString(string(r)) {
				t.Errorf("(?i)%s が %U と一致する。前段の確かめのバイト比較を見直す", letter, r)
			}
		}
	}
	for letter, other := range map[string]rune{"s": 'ſ', "k": 'K'} {
		if !regexp.MustCompile(`(?i)` + letter).MatchString(string(other)) {
			t.Errorf("(?i)%s が %U と一致しない（前提が変わった）", letter, other)
		}
	}
}

// prefiltersAreNecessary は、正規表現が一致するときに、対応する前段の確かめが真であるかを返す。
func prefiltersAreNecessary(cmd string) bool {
	if reTorBinary.MatchString(cmd) && !mayRunTorBinary(cmd) {
		return false
	}
	if (reTorSocksURL.MatchString(cmd) || reTorSocksFlag.MatchString(cmd)) && !mayUseTorSocksPort(cmd) {
		return false
	}
	return !reOnionURL.MatchString(cmd) || mayContainOnionURL(cmd)
}

func TestPrefiltersAreNecessaryConditions(t *testing.T) {
	for _, cmd := range referenceCorpus {
		if !prefiltersAreNecessary(cmd) {
			t.Errorf("前段の確かめが、正規表現の一致する %q を落とす", cmd)
		}
	}
	necessary := func(c tokenCommand) bool { return prefiltersAreNecessary(string(c)) }
	if err := quick.Check(necessary, &quick.Config{MaxCount: 20000, Rand: rand.New(rand.NewSource(2))}); err != nil {
		t.Fatal(err)
	}
}

func FuzzPrefiltersAreNecessary(f *testing.F) {
	for _, cmd := range referenceCorpus {
		f.Add(cmd)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		if !prefiltersAreNecessary(cmd) {
			t.Fatalf("前段の確かめが、正規表現の一致する %q を落とす", cmd)
		}
	})
}

// 性能の回帰の試験: 部分文字列に tor・URL を含んでも Tor と無関係なコマンドでは、
// 正規表現を一本も走らせず、割り当てもしない。ベンチの時間ではなく、前段の確かめの
// 結果と割り当ての回数という、機械で安定に確かめられる値で見る。
func TestCommandUsesTorSkipsRegexesForUnrelatedCommands(t *testing.T) {
	for name, cmd := range map[string]string{
		"small":           benchSmallCommand,
		"heredoc64K":      benchHeredoc64K,
		"heredoc64KWords": benchHeredoc64KWords,
		"storage":         "./monitor --mode storage --dir /var/lib/history",
		"url":             "curl -s https://acme.example:8443/api?x=1",
	} {
		if mayRunTorBinary(cmd) || mayUseTorSocksPort(cmd) || mayContainOnionURL(cmd) {
			t.Errorf("%s: 前段の確かめを通り、正規表現が走る", name)
		}
		if allocs := testing.AllocsPerRun(10, func() { CommandUsesTor(cmd) }); allocs != 0 {
			t.Errorf("%s: 呼び出しごとに %v 回割り当てる。want 0", name, allocs)
		}
	}
}
