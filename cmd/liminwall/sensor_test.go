package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	sensorSelfCheck = `C:\ProgramData\liminwall-canary\self-check.txt`
	sensorDecoy     = `C:\Users\alice\Documents\passwords.txt`
)

// sensorEvent is a synthetic 4663 event with only the elements the converter reads.
func sensorEvent(record int, at, object string) string {
	return fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>`+
		`<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4663</EventID><TimeCreated SystemTime='%s'/>`+
		`<EventRecordID>%d</EventRecordID></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data>`+
		`<Data Name='ObjectType'>File</Data><Data Name='ObjectName'>%s</Data><Data Name='AccessMask'>0x1</Data>`+
		`<Data Name='ProcessId'>0x10</Data><Data Name='ProcessName'>C:\Windows\System32\notepad.exe</Data></EventData></Event>`, at, record, object)
}

type sensorFiles struct{ dir, in, canaries, out, report, state string }

func newSensorFiles(t *testing.T, events ...string) sensorFiles {
	t.Helper()
	dir := t.TempDir()
	f := sensorFiles{dir: dir, in: filepath.Join(dir, "events.xml"), canaries: filepath.Join(dir, "canaries.json"),
		out: filepath.Join(dir, "events.jsonl"), report: filepath.Join(dir, "report.json"), state: filepath.Join(dir, "state.json")}
	manifest, err := json.Marshal(map[string]any{"canaries": []map[string]any{
		{"name": "docs-passwords", "path": sensorDecoy},
		{"name": "self-check", "path": sensorSelfCheck, "self_check": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, f.canaries, manifest)
	mustWrite(t, f.in, []byte(strings.Join(events, "")))
	return f
}

func mustWrite(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f sensorFiles) run(extra ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	args := append([]string{"convert", "-in", f.in, "-canaries", f.canaries, "-target", "workstation.example", "-out", f.out}, extra...)
	code = sensorMain(args, &o, &e)
	return code, o.String(), e.String()
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestSensorConvertTracksSelfCheckAcrossExports(t *testing.T) {
	first := newSensorFiles(t,
		sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck),
		sensorEvent(101, "2026-12-18T03:05:00.0000000Z", sensorDecoy))
	code, stdout, stderr := first.run("-state", first.state, "-report", first.report)
	if code != sensorExitIncomplete || !strings.Contains(stdout, "reasons=no_previous_state") || !strings.Contains(stderr, "incomplete") {
		t.Fatalf("first export: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	rows, err := os.ReadFile(first.out)
	if err != nil || bytes.Count(rows, []byte("\n")) != 2 || !bytes.Contains(rows, []byte(`"canary":"docs-passwords"`)) {
		t.Fatalf("first export rows: err=%v\n%s", err, rows)
	}
	if bytes.Contains(rows, []byte("alice")) || bytes.Contains(rows, []byte("S-1-5-21")) {
		t.Fatalf("identity reached the output file:\n%s", rows)
	}
	saved, err := os.ReadFile(first.state)
	if err != nil || !bytes.Contains(saved, []byte(`"record_id": 100`)) {
		t.Fatalf("state after first export: err=%v %s", err, saved)
	}

	// The next export still holds the previous self-check and adds a new one.
	second := newSensorFiles(t,
		sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck),
		sensorEvent(140, "2026-12-18T04:00:00.0000000Z", sensorSelfCheck))
	mustWrite(t, second.state, saved)
	code, stdout, stderr = second.run("-state", second.state, "-report", second.report)
	if code != 0 || !strings.Contains(stdout, "complete=true") || !strings.Contains(stdout, "coverage_start=2026-12-18T03:00:00Z coverage_end=2026-12-18T04:00:00Z") {
		t.Fatalf("second export: exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	var report struct {
		Complete bool     `json:"complete"`
		Reasons  []string `json:"reasons"`
	}
	raw, err := os.ReadFile(second.report)
	if err != nil || json.Unmarshal(raw, &report) != nil || !report.Complete || len(report.Reasons) != 0 {
		t.Fatalf("report: err=%v %s", err, raw)
	}
	if saved, _ = os.ReadFile(second.state); !bytes.Contains(saved, []byte(`"record_id": 140`)) {
		t.Fatalf("state was not advanced: %s", saved)
	}
}

func TestSensorConvertRefusesToOverwrite(t *testing.T) {
	for _, flagName := range []string{"-out", "-report"} {
		t.Run(flagName, func(t *testing.T) {
			f := newSensorFiles(t, sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck))
			victim := f.out
			if flagName == "-report" {
				victim = f.report
			}
			mustWrite(t, victim, []byte("earlier export\n"))
			code, _, stderr := f.run("-report", f.report, "-state", f.state)
			if code != 1 || !strings.Contains(stderr, "already exists") {
				t.Fatalf("exit=%d stderr=%q", code, stderr)
			}
			if got, _ := os.ReadFile(victim); string(got) != "earlier export\n" {
				t.Fatalf("the earlier file was replaced: %q", got)
			}
			if exists(f.state) || (flagName == "-report" && exists(f.out)) {
				t.Fatal("a refused run still wrote a file")
			}
		})
	}
}

func TestSensorConvertWritesNothingOnBadInput(t *testing.T) {
	good := sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck)
	f := newSensorFiles(t, good, good[:len(good)-30])
	earlier := []byte(`{"last_self_check":{"record_id":7,"time":"2026-12-17T00:00:00Z"}}`)
	mustWrite(t, f.state, earlier)
	code, stdout, stderr := f.run("-report", f.report, "-state", f.state)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "XML") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if exists(f.out) || exists(f.report) {
		t.Fatal("a failed conversion left an output file behind")
	}
	if got, _ := os.ReadFile(f.state); !bytes.Equal(got, earlier) {
		t.Fatalf("a failed conversion changed the state: %s", got)
	}
}

func TestSensorConvertRejectsUnreadableState(t *testing.T) {
	cases := map[string]string{
		"not json":      "last self check: 7",
		"unknown field": `{"last_self_check":null,"note":"x"}`,
		"no time":       `{"last_self_check":{"record_id":7}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSensorFiles(t, sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck))
			mustWrite(t, f.state, []byte(body))
			code, _, stderr := f.run("-state", f.state)
			if code != 1 || !strings.Contains(stderr, "state file") {
				t.Fatalf("a damaged state file must not be read as a first run: exit=%d stderr=%q", code, stderr)
			}
			if exists(f.out) {
				t.Fatal("output was written despite the unreadable state")
			}
		})
	}
}

func TestSensorConvertKeepsStateWithoutSelfCheck(t *testing.T) {
	f := newSensorFiles(t, sensorEvent(101, "2026-12-18T03:05:00.0000000Z", sensorDecoy))
	earlier := []byte(`{"last_self_check":{"record_id":7,"time":"2026-12-17T00:00:00Z"}}`)
	mustWrite(t, f.state, earlier)
	code, stdout, _ := f.run("-state", f.state)
	if code != sensorExitIncomplete || !strings.Contains(stdout, "reasons=no_self_check") {
		t.Fatalf("exit=%d stdout=%q", code, stdout)
	}
	if got, _ := os.ReadFile(f.state); !bytes.Equal(got, earlier) {
		t.Fatalf("state changed without a new self-check: %s", got)
	}
	if !exists(f.out) {
		t.Fatal("the observed canary event must still be written")
	}
}

func TestSensorUsageErrors(t *testing.T) {
	var o, e bytes.Buffer
	for _, args := range [][]string{nil, {"status"}, {"convert"}, {"convert", "-in", "x"}, {"convert", "-no-such-flag"}} {
		if code := sensorMain(args, &o, &e); code != 2 {
			t.Errorf("args %v: exit=%d, want 2", args, code)
		}
	}
	f := newSensorFiles(t, sensorEvent(100, "2026-12-18T03:00:00.0000000Z", sensorSelfCheck))
	if code, _, _ := f.run("stray-argument"); code != 2 || exists(f.out) {
		t.Errorf("a stray argument was accepted: exit=%d", code)
	}
}
