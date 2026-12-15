package server

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func pbtp19FindBash(t *testing.T) (bashPath string, toPosix func(string) string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		p, err := exec.LookPath("bash")
		if err != nil {
			t.Skip("bash is required to run reset-password.sh")
		}
		return p, func(s string) string { return s }
	}
	candidates := []string{
		`C:\Program Files\Git\usr\bin\bash.exe`,
		`C:\Program Files (x86)\Git\usr\bin\bash.exe`,
	}
	if gitPath, err := exec.LookPath("git"); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(filepath.Dir(gitPath)), "usr", "bin", "bash.exe"))
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, func(winPath string) string {
				p := filepath.ToSlash(winPath)
				if len(p) >= 2 && p[1] == ':' {
					return "/" + strings.ToLower(p[:1]) + p[2:]
				}
				return p
			}
		}
	}
	t.Skip("Git Bash (usr/bin/bash.exe) not found on Windows")
	return "", nil
}

func pbtp19GenPasswords(rng *rand.Rand) []string {
	pools := [][]rune{
		[]rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+"),
		[]rune("éüñçßøå"),         // 2-byte UTF-8
		[]rune("あいうえおパスワード認定鍵漢字"), // 3-byte UTF-8
		[]rune("🔑🚀🛡🔒"),            // 4-byte UTF-8
	}
	out := []string{
		"1234567",
		"12345678",
		strings.Repeat("a", 72),
		strings.Repeat("a", 73),
		strings.Repeat("認", 7),
		strings.Repeat("認", 8),
		strings.Repeat("認", 24), // 72 bytes
		strings.Repeat("認", 25), // 75 bytes
		strings.Repeat("🔑", 7),
		strings.Repeat("🔑", 8),
		strings.Repeat("🔑", 18), // 72 bytes
		strings.Repeat("🔑", 19), // 76 bytes
		"-leading-dash-ok",
		" leading space ",
	}
	for range 36 {
		var targetRunes int
		switch rng.IntN(4) {
		case 0:
			targetRunes = 1 + rng.IntN(7) // < 8 runes
		case 1:
			targetRunes = 8 + rng.IntN(12) // 8..19 runes (mix of <=72 and >72 bytes depending on UTF-8 width)
		case 2:
			targetRunes = 20 + rng.IntN(20) // 20..39 runes
		case 3:
			targetRunes = 68 + rng.IntN(14) // 68..81 runes (ASCII 72-byte boundary)
		}
		mode := rng.IntN(5) // 0..3 single pool, 4 mixed
		var b strings.Builder
		for range targetRunes {
			pool := pools[mode%len(pools)]
			if mode == 4 {
				pool = pools[rng.IntN(len(pools))]
			}
			b.WriteRune(pool[rng.IntN(len(pool))])
		}
		out = append(out, b.String())
	}
	return out
}

// PR #19 (e0b0d31): For any non-empty password, reset-password.sh must refuse
// before invoking psql if and only if server passwordPolicyError(pw) != "".
func TestPBTP19ResetPasswordScriptMatchesServerPolicy(t *testing.T) {
	bash, toPosix := pbtp19FindBash(t)
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "ops", "reset-password.sh"))
	if err != nil {
		t.Fatal(err)
	}

	stubDir := t.TempDir()
	stubLog := filepath.Join(stubDir, "psql-calls")
	stub := "#!/bin/sh\necho called >> \"$STUB_LOG\"\ncat > /dev/null\n"
	if err := os.WriteFile(filepath.Join(stubDir, "psql"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewPCG(19001, 19002))
	passwords := pbtp19GenPasswords(rng)
	workDir := t.TempDir()

	pathEnv := toPosix(stubDir) + ":/usr/bin:/bin"
	lcAll := "C"
	if runtime.GOOS == "windows" {
		// On Git Bash / MSYS2, LC_ALL=C breaks UTF-8 command-line argv decoding;
		// reset-password.sh itself forces LC_ALL=C around `tr` when counting bytes/runes.
		lcAll = "C.UTF-8"
	}

	for i, pw := range passwords {
		wantErr := passwordPolicyError(pw)
		_ = os.Remove(stubLog)

		cmd := exec.Command(bash, toPosix(script), "-m", "local", "--dsn", "postgres://stub/liminwall", "-y", "-p", pw)
		cmd.Dir = workDir
		cmd.Env = []string{
			"PATH=" + pathEnv,
			"STUB_LOG=" + toPosix(stubLog),
			"LC_ALL=" + lcAll,
		}
		out, runErr := cmd.CombinedOutput()
		_, statErr := os.Stat(stubLog)
		reachedDB := statErr == nil

		if wantErr == "" {
			if runErr != nil || !reachedDB {
				t.Fatalf("case %d (bytes=%d): server accepts password, but script failed (err=%v reachedDB=%v): %s",
					i, len(pw), runErr, reachedDB, out)
			}
		} else {
			if runErr == nil || reachedDB {
				t.Fatalf("case %d (bytes=%d, wantErr=%q): server rejects password, but script ran psql (err=%v reachedDB=%v): %s",
					i, len(pw), wantErr, runErr, reachedDB, out)
			}
			if !strings.Contains(string(out), wantErr) {
				t.Fatalf("case %d: expected policy message %q in script output, got: %s", i, wantErr, fmt.Sprint(string(out)))
			}
		}
	}
}
