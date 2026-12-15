package selfupdate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Invariant I-S1: parseSums yields only 64-char lowercase hex digests under whitespace-free names,
// and well-formed lines round-trip cleanly.
func FuzzInvParseSums(f *testing.F) {
	f.Add("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  liminwall-1.0.0-linux-amd64.zip\n", "x.zip")
	f.Add("note: two words\n", "*a")
	f.Fuzz(func(t *testing.T, raw, name string) {
		for k, v := range parseSums(raw) {
			if k == "" || strings.ContainsAny(k, " \t\r\n\v\f") || !lowerHex64.MatchString(v) {
				t.Fatalf("bad entry %q -> %q", k, v)
			}
		}
		if name == "" || strings.HasPrefix(name, "*") || len(strings.Fields(name)) != 1 || strings.TrimSpace(name) != name {
			return
		}
		h := strings.Repeat("Ab", 32)
		got := parseSums(h + "  " + name + "\n")
		if got[name] != strings.ToLower(h) || len(got) != 1 {
			t.Fatalf("round trip %q: %v", name, got)
		}
	})
}

func invPaths(dir string) Paths {
	return Paths{
		Dir:     dir,
		Current: filepath.Join(dir, "liminwall.exe"),
		New:     filepath.Join(dir, "liminwall.new.exe"),
		Sum:     filepath.Join(dir, "liminwall.new.exe.sha256"),
		Old:     filepath.Join(dir, "liminwall.old.exe"),
		Marker:  filepath.Join(dir, "liminwall.upgrade.json"),
	}
}

func invReadOrNil(p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return b
}

func invPut(t *testing.T, p string, b []byte) {
	t.Helper()
	if b == nil {
		return
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Invariant I-U2: post-swap boots roll back on the (maxAttempts+1)-th boot unless settled;
// after settle, rollback never triggers; Current always exists.
func FuzzInvBootCounting(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, events []byte) {
		if len(events) > 32 {
			events = events[:32]
		}
		dir := t.TempDir()
		p := invPaths(dir)
		invPut(t, p.Current, []byte("NEW"))
		invPut(t, p.Old, []byte("OLD"))
		if err := writeMarker(p.Marker, marker{From: "1.0.0", To: "1.1.0"}); err != nil {
			t.Fatal(err)
		}
		boots, settled, rolled := 0, false, false
		for _, ev := range events {
			if ev%2 == 1 {
				settle(p)
				if !rolled {
					settled = true
				}
				continue
			}
			m, ok := readMarker(p.Marker)
			if !ok {
				continue
			}
			boots++
			act, st := confirmOrRollback(p, m)
			wantRoll := !settled && boots == maxAttempts+1
			if st.RolledBack != wantRoll || (act == Restart) != wantRoll {
				t.Fatalf("boot %d: rolled=%v act=%v want %v", boots, st.RolledBack, act, wantRoll)
			}
			if st.RolledBack {
				rolled = true
				if string(invReadOrNil(p.Current)) != "OLD" || string(invReadOrNil(p.Current+".failed")) != "NEW" {
					t.Fatalf("rollback content wrong")
				}
			}
			if invReadOrNil(p.Current) == nil {
				t.Fatalf("Current missing after boot %d", boots)
			}
		}
	})
}

// Invariant I-U3: a staged file with a non-matching checksum is never installed;
// Current stays unchanged and New/Sum/Marker are cleaned up.
func FuzzInvApplyStagedRejectsBadSum(f *testing.F) {
	f.Add([]byte("payload"), "0000")
	f.Fuzz(func(t *testing.T, payload []byte, sum string) {
		real, _ := func() (string, error) {
			dir := t.TempDir()
			fp := filepath.Join(dir, "x")
			_ = os.WriteFile(fp, payload, 0o644)
			return fileSHA256(fp)
		}()
		if strings.EqualFold(strings.TrimSpace(sum), real) {
			return
		}
		dir := t.TempDir()
		p := invPaths(dir)
		invPut(t, p.Current, []byte("CUR"))
		_ = os.WriteFile(p.New, payload, 0o644)
		_ = os.WriteFile(p.Sum, []byte(sum), 0o644)
		_ = writeMarker(p.Marker, marker{To: "9.9.9"})
		act, st := applyStaged(p)
		if act != Continue || !st.FailedStage {
			t.Fatalf("bad sum accepted: %v %+v", act, st)
		}
		if string(invReadOrNil(p.Current)) != "CUR" {
			t.Fatal("Current changed")
		}
		for _, q := range []string{p.New, p.Sum, p.Marker} {
			if _, err := os.Stat(q); err == nil {
				t.Fatalf("%s left behind", q)
			}
		}
	})
}
