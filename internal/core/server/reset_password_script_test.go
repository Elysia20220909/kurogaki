package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestResetPasswordScriptAppliesServerPolicy runs reset-password.sh against a stub
// psql and checks that it enforces the same rule as passwordPolicyError before it
// touches the database.
func TestResetPasswordScriptAppliesServerPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("reset-password.sh is a bash script for Linux and macOS hosts")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is required to run reset-password.sh")
	}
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

	for _, tc := range []struct {
		name, password, wantErr string
	}{
		{"seven characters", "1234567", authErrPasswordTooShort},
		{"seven multibyte characters", "パスワードです", authErrPasswordTooShort},
		{"eight characters", "12345678", ""},
		{"eight multibyte characters", "パスワードですね", ""},
		{"72 bytes", strings.Repeat("a", passwordMaxBytes), ""},
		{"73 bytes", strings.Repeat("a", passwordMaxBytes+1), authErrPasswordTooLong},
		{"75 bytes in 25 characters", strings.Repeat("認", 25), authErrPasswordTooLong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if want := passwordPolicyError(tc.password); want != tc.wantErr {
				t.Fatalf("case disagrees with the server policy: server says %q", want)
			}
			_ = os.Remove(stubLog)
			cmd := exec.Command(bash, script, "-m", "local", "--dsn", "postgres://stub/liminwall", "-y", "-p", tc.password)
			cmd.Dir = t.TempDir()
			// LC_ALL=C makes sure the script does not depend on a UTF-8 locale.
			cmd.Env = []string{"PATH=" + stubDir + ":/usr/bin:/bin", "STUB_LOG=" + stubLog, "LC_ALL=C"}
			out, runErr := cmd.CombinedOutput()
			_, statErr := os.Stat(stubLog)
			reachedDB := statErr == nil

			if tc.wantErr == "" {
				if runErr != nil || !reachedDB {
					t.Fatalf("valid password was not written: err=%v reachedDB=%v output=%s", runErr, reachedDB, out)
				}
				return
			}
			if runErr == nil || reachedDB {
				t.Fatalf("invalid password reached the database: err=%v reachedDB=%v", runErr, reachedDB)
			}
			if !strings.Contains(string(out), tc.wantErr) {
				t.Fatalf("missing policy message %q in output: %s", tc.wantErr, out)
			}
		})
	}
}
