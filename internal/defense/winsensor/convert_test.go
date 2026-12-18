package winsensor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

const (
	testTarget    = "workstation.example"
	selfCheckPath = `C:\ProgramData\liminwall-canary\self-check.txt`
	docsCanary    = `C:\Users\alice\Documents\passwords.txt`
	sshCanary     = `C:\Users\alice\.ssh\id_backup`
	userSID       = "S-1-5-21-3457937927-2839227994-823803824-1104"
)

func testManifest(t *testing.T) Manifest {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"canaries": []map[string]any{
		{"name": "docs-passwords", "path": docsCanary},
		{"name": "ssh-key", "path": sshCanary},
		{"name": "self-check", "path": selfCheckPath, "self_check": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	return m
}

// fixtureEvent is one synthetic Security-log event. The field names and the
// layout follow Microsoft's published 4663 sample; no real log is used.
type fixtureEvent struct {
	record     uint64
	at         time.Time
	object     string
	mask       string
	pid        string
	image      string
	sid        string
	account    string
	domain     string
	computer   string
	provider   string
	eventID    string
	objectType string
	extra      [][2]string
}

func esc(s string) string {
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		panic(err)
	}
	return b.String()
}

func (e fixtureEvent) xml() string {
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>")
	fmt.Fprintf(&b, "<Provider Name='%s' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>", esc(def(e.provider, "Microsoft-Windows-Security-Auditing")))
	fmt.Fprintf(&b, "<EventID>%s</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode>", esc(def(e.eventID, "4663")))
	fmt.Fprintf(&b, "<Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='%s'/>", e.at.UTC().Format("2006-01-02T15:04:05.000000000Z"))
	fmt.Fprintf(&b, "<EventRecordID>%d</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='524'/>", e.record)
	fmt.Fprintf(&b, "<Channel>Security</Channel><Computer>%s</Computer><Security/></System><EventData>", esc(def(e.computer, "ALICE-PC")))
	data := [][2]string{
		{"SubjectUserSid", def(e.sid, userSID)},
		{"SubjectUserName", def(e.account, "alice-account")},
		{"SubjectDomainName", def(e.domain, "ALICE-PC")},
		{"SubjectLogonId", "0x4367b"},
		{"ObjectServer", "Security"},
		{"ObjectType", def(e.objectType, "File")},
		{"ObjectName", e.object},
		{"HandleId", "0x1bc"},
		{"AccessList", "%%4416"},
		{"AccessMask", def(e.mask, "0x1")},
		{"ProcessId", def(e.pid, "0x458")},
		{"ProcessName", def(e.image, `C:\Windows\System32\notepad.exe`)},
		{"ResourceAttributes", "S:AI"},
	}
	data = append(data, e.extra...)
	for _, d := range data {
		fmt.Fprintf(&b, "<Data Name='%s'>%s</Data>", esc(d[0]), esc(d[1]))
	}
	b.WriteString("</EventData></Event>")
	return b.String()
}

var base = time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)

func at(minutes int) time.Time { return base.Add(time.Duration(minutes) * time.Minute) }

func selfCheck(record uint64, minutes int) fixtureEvent {
	return fixtureEvent{record: record, at: at(minutes), object: selfCheckPath, image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`}
}

func mark(e fixtureEvent) *SelfCheckMark {
	return &SelfCheckMark{RecordID: e.record, Time: e.at.UTC()}
}

func export(events ...fixtureEvent) []byte {
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e.xml())
	}
	return []byte(b.String())
}

type line map[string]any

func lines(t *testing.T, raw []byte) []line {
	t.Helper()
	var out []line
	for _, row := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if row == "" {
			continue
		}
		var l line
		if err := json.Unmarshal([]byte(row), &l); err != nil {
			t.Fatalf("output row is not one JSON object: %v\n%s", err, row)
		}
		out = append(out, l)
	}
	return out
}

func convert(t *testing.T, input []byte, previous *SelfCheckMark) Result {
	t.Helper()
	res, err := Convert(input, Options{Target: testTarget, Manifest: testManifest(t), Previous: previous})
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	return res
}

func hasReason(r Report, reason string) bool {
	for _, got := range r.Reasons {
		if got == reason {
			return true
		}
	}
	return false
}

// A complete export: the previous self-check is still in the log and a new one
// was read just before the export.
func TestConvertCompleteExport(t *testing.T) {
	prev, now := selfCheck(100, 0), selfCheck(140, 60)
	hit := fixtureEvent{record: 120, at: at(30), object: `\Device\HarddiskVolume3\Users\alice\Documents\passwords.txt`, image: `C:\Users\alice\AppData\Local\Temp\stealer.exe`, pid: "0x1a2c"}
	res := convert(t, export(prev, hit, now), mark(prev))

	if !res.Report.Complete || len(res.Report.Reasons) != 0 {
		t.Fatalf("expected a complete export, got complete=%v reasons=%v", res.Report.Complete, res.Report.Reasons)
	}
	if res.Report.CoverageStart != "2026-12-18T03:00:00Z" || res.Report.CoverageEnd != "2026-12-18T04:00:00Z" {
		t.Fatalf("coverage = %q..%q", res.Report.CoverageStart, res.Report.CoverageEnd)
	}
	if res.Report.SelfCheck == nil || res.Report.SelfCheck.RecordID != 140 {
		t.Fatalf("latest self-check mark = %+v", res.Report.SelfCheck)
	}
	got := lines(t, res.JSONL)
	if len(got) != 3 {
		t.Fatalf("emitted %d rows, want 3", len(got))
	}
	want := line{
		"id": "win-security-120", "timestamp": "2026-12-18T03:30:00Z", "target": testTarget,
		"event_kind": "audit", "action": "read", "object": `%USERPROFILE%\Documents\passwords.txt`,
		"process_image": `%USERPROFILE%\AppData\Local\Temp\stealer.exe`, "process_id": float64(6700),
		"account_class": "user", "canary": "docs-passwords",
	}
	for k, v := range want {
		if got[1][k] != v {
			t.Errorf("row[%q] = %#v, want %#v", k, got[1][k], v)
		}
	}
	if res.Report.Counts.Emitted != 3 || res.Report.Counts.InputEvents != 3 {
		t.Errorf("counts = %+v", res.Report.Counts)
	}
}

func TestConvertKeepsOnlyListedCanaries(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	listed := fixtureEvent{record: 4, at: at(10), object: `c:\USERS\Alice\.SSH\id_backup`}
	unlisted := fixtureEvent{record: 5, at: at(11), object: `C:\Users\alice\Documents\real-diary.txt`}
	otherVolumeForm := fixtureEvent{record: 6, at: at(12), object: `\\server\share\Users\alice\Documents\passwords.txt`}
	res := convert(t, export(prev, listed, unlisted, otherVolumeForm, now), mark(prev))

	var names []string
	for _, l := range lines(t, res.JSONL) {
		names = append(names, fmt.Sprint(l["canary"]))
	}
	if strings.Join(names, ",") != "self-check,ssh-key,self-check" {
		t.Fatalf("canaries in output = %v", names)
	}
	if bytes.Contains(res.JSONL, []byte("real-diary")) || bytes.Contains(res.JSONL, []byte("server")) {
		t.Fatalf("an unlisted path reached the output:\n%s", res.JSONL)
	}
	if res.Report.Counts.NotCanary != 2 {
		t.Fatalf("not_canary = %d, want 2", res.Report.Counts.NotCanary)
	}
}

func TestConvertEmitsOnlyAllowlistedFields(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary, account: "alice-account", domain: "ALICE-DOMAIN", computer: "ALICE-PC.corp.example",
		extra: [][2]string{{"CommandLine", "powershell -enc SECRETMARKER"}, {"TargetServerName", "exfil.example"}}}
	res := convert(t, export(prev, hit, now), mark(prev))

	allowed := map[string]bool{"id": true, "timestamp": true, "target": true, "event_kind": true, "action": true,
		"object": true, "process_image": true, "process_id": true, "account_class": true, "canary": true}
	for _, l := range lines(t, res.JSONL) {
		if len(l) != len(allowed) {
			t.Errorf("row has %d fields, want exactly %d: %v", len(l), len(allowed), l)
		}
		for k := range l {
			if !allowed[k] {
				t.Errorf("field %q is not on the allowlist", k)
			}
		}
	}
	for _, leak := range []string{"SECRETMARKER", "alice-account", "ALICE-DOMAIN", "ALICE-PC", "exfil.example", "0x4367b", "0x1bc", "HandleId"} {
		if bytes.Contains(res.JSONL, []byte(leak)) {
			t.Errorf("%q leaked into the output", leak)
		}
	}
}

func TestConvertMasksUserProfile(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	cases := []struct{ object, image, wantObject, wantImage string }{
		{`C:\Users\alice\Documents\passwords.txt`, `C:\Users\alice\AppData\Local\Temp\a.exe`, `%USERPROFILE%\Documents\passwords.txt`, `%USERPROFILE%\AppData\Local\Temp\a.exe`},
		{`\Device\HarddiskVolume3\Users\alice\Documents\passwords.txt`, `D:\USERS\Alice\tool.exe`, `%USERPROFILE%\Documents\passwords.txt`, `%USERPROFILE%\tool.exe`},
		{`\\?\C:\Users\alice\.ssh\id_backup`, `C:\Users\Public\shared.exe`, `%USERPROFILE%\.ssh\id_backup`, `C:\Users\Public\shared.exe`},
		{`C:\Users\alice\.ssh\id_backup`, `C:\Windows\System32\notepad.exe`, `%USERPROFILE%\.ssh\id_backup`, `C:\Windows\System32\notepad.exe`},
	}
	events := []fixtureEvent{prev}
	for i, c := range cases {
		events = append(events, fixtureEvent{record: uint64(2 + i), at: at(10 + i), object: c.object, image: c.image})
	}
	res := convert(t, export(append(events, now)...), mark(prev))
	got := lines(t, res.JSONL)
	if len(got) != len(cases)+2 {
		t.Fatalf("emitted %d rows, want %d", len(got), len(cases)+2)
	}
	for i, c := range cases {
		if got[i+1]["object"] != c.wantObject || got[i+1]["process_image"] != c.wantImage {
			t.Errorf("case %d: object=%q image=%q, want %q %q", i, got[i+1]["object"], got[i+1]["process_image"], c.wantObject, c.wantImage)
		}
	}
	if bytes.Contains(bytes.ToLower(res.JSONL), []byte("alice")) {
		t.Fatalf("the profile owner's name reached the output:\n%s", res.JSONL)
	}
}

func TestConvertOmitsAccountIdentity(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(20, 60)
	cases := []struct{ sid, want string }{
		{"S-1-5-18", "system"},
		{"S-1-5-19", "service"},
		{"S-1-5-20", "service"},
		{"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "service"},
		{userSID, "user"},
		{"S-1-5-32-544", "other"},
		{"not-a-sid", "other"},
	}
	events := []fixtureEvent{prev}
	for i, c := range cases {
		events = append(events, fixtureEvent{record: uint64(2 + i), at: at(10 + i), object: docsCanary, sid: c.sid})
	}
	res := convert(t, export(append(events, now)...), mark(prev))
	got := lines(t, res.JSONL)
	if len(got) != len(cases)+2 {
		t.Fatalf("emitted %d rows, want %d", len(got), len(cases)+2)
	}
	for i, c := range cases {
		if got[i+1]["account_class"] != c.want {
			t.Errorf("%s: account_class = %q, want %q", c.sid, got[i+1]["account_class"], c.want)
		}
	}
	for _, leak := range []string{"S-1-5-", "not-a-sid", "alice-account"} {
		if bytes.Contains(res.JSONL, []byte(leak)) {
			t.Errorf("%q leaked into the output", leak)
		}
	}
}

func TestConvertMapsAccessMaskToAction(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(20, 60)
	cases := []struct{ mask, want string }{
		{"0x1", "read"}, {"0x2", "write"}, {"0x4", "write"}, {"0x6", "write"},
		{"0x10000", "delete"}, {"0x10003", "delete"}, {"0x3", "write"},
	}
	events := []fixtureEvent{prev}
	for i, c := range cases {
		events = append(events, fixtureEvent{record: uint64(2 + i), at: at(10 + i), object: docsCanary, mask: c.mask})
	}
	// Rights the canary SACL does not ask for are counted, never guessed at.
	events = append(events, fixtureEvent{record: 15, at: at(30), object: docsCanary, mask: "0x80"}, fixtureEvent{record: 16, at: at(31), object: docsCanary, mask: "0x20000"})
	res := convert(t, export(append(events, now)...), mark(prev))
	got := lines(t, res.JSONL)
	if len(got) != len(cases)+2 {
		t.Fatalf("emitted %d rows, want %d", len(got), len(cases)+2)
	}
	for i, c := range cases {
		if got[i+1]["action"] != c.want {
			t.Errorf("mask %s: action = %q, want %q", c.mask, got[i+1]["action"], c.want)
		}
	}
	if res.Report.Counts.OtherAccess != 2 {
		t.Errorf("other_access = %d, want 2", res.Report.Counts.OtherAccess)
	}
}

func TestConvertIncompleteWithoutSelfCheck(t *testing.T) {
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary}
	res := convert(t, export(hit), &SelfCheckMark{RecordID: 1, Time: at(0)})
	if res.Report.Complete || !hasReason(res.Report, ReasonNoSelfCheck) {
		t.Fatalf("an export without a self-check event must be incomplete: %+v", res.Report)
	}
	if res.Report.CoverageStart != "" || res.Report.CoverageEnd != "" || res.Report.SelfCheck != nil {
		t.Fatalf("no coverage can be claimed without a self-check: %+v", res.Report)
	}
	if got := lines(t, res.JSONL); len(got) != 1 || got[0]["canary"] != "docs-passwords" {
		t.Fatalf("the observed canary event must still be emitted: %v", got)
	}

	// Zero matching events is the same question: nobody touched it, or nothing was recording.
	empty := convert(t, nil, nil)
	if empty.Report.Complete || !hasReason(empty.Report, ReasonNoSelfCheck) || len(empty.JSONL) != 0 {
		t.Fatalf("an empty export must be incomplete, not a clean result: %+v", empty.Report)
	}
}

func TestConvertIncompleteWhenPreviousSelfCheckMissing(t *testing.T) {
	prev, now := selfCheck(100, 0), selfCheck(140, 60)

	t.Run("previous mark not in the export", func(t *testing.T) {
		res := convert(t, export(now), mark(prev))
		if res.Report.Complete || !hasReason(res.Report, ReasonPreviousSelfCheckMissing) {
			t.Fatalf("a wrapped or cleared log must be incomplete: %+v", res.Report)
		}
		if res.Report.CoverageStart != "" {
			t.Fatalf("coverage start must not be claimed: %q", res.Report.CoverageStart)
		}
	})
	t.Run("record id reused after the log was cleared", func(t *testing.T) {
		reused := selfCheck(100, 45)
		res := convert(t, export(reused, now), mark(prev))
		if res.Report.Complete || !hasReason(res.Report, ReasonPreviousSelfCheckMissing) {
			t.Fatalf("same record id at another time is not the previous mark: %+v", res.Report)
		}
	})
	t.Run("no state from an earlier export", func(t *testing.T) {
		res := convert(t, export(prev, now), nil)
		if res.Report.Complete || !hasReason(res.Report, ReasonNoPreviousState) {
			t.Fatalf("continuity cannot be shown without earlier state: %+v", res.Report)
		}
		if res.Report.SelfCheck == nil || res.Report.SelfCheck.RecordID != 140 {
			t.Fatalf("the latest mark must still be reported for next time: %+v", res.Report.SelfCheck)
		}
	})
	t.Run("no new self-check since the previous export", func(t *testing.T) {
		res := convert(t, export(prev), mark(prev))
		if res.Report.Complete || !hasReason(res.Report, ReasonNoNewSelfCheck) {
			t.Fatalf("this export proved nothing new: %+v", res.Report)
		}
	})
}

func TestConvertReportsTruncation(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9000, 600)
	events := []fixtureEvent{prev}
	for i := 0; i < MaxEvents+5; i++ {
		events = append(events, fixtureEvent{record: uint64(10 + i), at: base.Add(time.Duration(60+i) * time.Second), object: docsCanary})
	}
	res := convert(t, export(append(events, now)...), mark(prev))
	if got := len(lines(t, res.JSONL)); got != MaxEvents {
		t.Fatalf("emitted %d rows, want the limit %d", got, MaxEvents)
	}
	if res.Report.Counts.Truncated != 7 || res.Report.Counts.Emitted != MaxEvents {
		t.Fatalf("counts = %+v, want truncated=7", res.Report.Counts)
	}
	if res.Report.Complete || !hasReason(res.Report, ReasonTruncated) {
		t.Fatalf("a truncated export must be incomplete: %+v", res.Report)
	}
}

func TestConvertTruncatesAtByteLimit(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9000, 600)
	long := `C:\Tools\` + strings.Repeat("a", 4000) + `.exe`
	events := []fixtureEvent{prev}
	for i := 0; i < MaxEvents-10; i++ {
		events = append(events, fixtureEvent{record: uint64(10 + i), at: base.Add(time.Duration(60+i) * time.Second), object: docsCanary, image: long})
	}
	res := convert(t, export(append(events, now)...), mark(prev))
	if len(res.JSONL) > MaxOutputBytes {
		t.Fatalf("output is %d bytes, over the %d byte limit", len(res.JSONL), MaxOutputBytes)
	}
	if res.Report.Counts.Truncated == 0 || res.Report.Complete || !hasReason(res.Report, ReasonTruncated) {
		t.Fatalf("the byte limit must be reported as truncation: %+v", res.Report)
	}
	if res.Report.Counts.Emitted+res.Report.Counts.Truncated != MaxEvents-10+2 {
		t.Fatalf("emitted+truncated = %d, want %d", res.Report.Counts.Emitted+res.Report.Counts.Truncated, MaxEvents-10+2)
	}
}

func TestConvertRejectsMalformedOrOversizeInput(t *testing.T) {
	good := export(selfCheck(1, 0), selfCheck(2, 60))
	cases := map[string][]byte{
		"cut off inside an event":   good[:len(good)-20],
		"second event cut off":      append(append([]byte{}, good...), []byte("<Event><System><EventID>4663")...),
		"text between events":       append(append([]byte{}, good...), []byte("Access is denied.")...),
		"element that is no event":  []byte("<Events><Other/></Events>"),
		"doctype":                   append([]byte(`<!DOCTYPE x [<!ENTITY a "aaaa">]>`), good...),
		"legacy code page bytes":    append(append([]byte{}, good...), 0x83, 0x70, 0x83, 0x58),
		"nul byte":                  append(append([]byte{}, good...), 0),
		"odd-length utf-16":         {0xFF, 0xFE, 0x3C},
		"unknown encoding declared": append([]byte(`<?xml version="1.0" encoding="shift_jis"?>`), good...),
		"oversize":                  bytes.Repeat([]byte(" "), MaxInputBytes+1),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := Convert(input, Options{Target: testTarget, Manifest: testManifest(t)})
			if err == nil {
				t.Fatalf("expected an error, got report %+v", res.Report)
			}
			if res.JSONL != nil || res.Report.Counts.Emitted != 0 {
				t.Fatalf("a failed conversion must not produce partial output: %d bytes", len(res.JSONL))
			}
		})
	}
}

func TestConvertRejectsBadOptions(t *testing.T) {
	good := export(selfCheck(1, 0))
	m := testManifest(t)
	for _, target := range []string{"", "Host With Space", "host/path", "host:443", "-leading.example", strings.Repeat("a", 254), "a..b"} {
		if _, err := Convert(good, Options{Target: target, Manifest: m}); err == nil {
			t.Errorf("target %q was accepted", target)
		}
	}
	if _, err := Convert(good, Options{Target: testTarget, Manifest: Manifest{}}); err == nil {
		t.Error("an empty manifest was accepted")
	}
	noSelf := Manifest{Canaries: []Canary{{Name: "a", Path: docsCanary}}}
	if _, err := Convert(good, Options{Target: testTarget, Manifest: noSelf}); err == nil {
		t.Error("a manifest without a self-check canary was accepted")
	}
}

func TestConvertMarksInvalidCanaryEventsIncomplete(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	badMask := fixtureEvent{record: 4, at: at(10), object: docsCanary, mask: "read"}
	badPID := fixtureEvent{record: 5, at: at(11), object: docsCanary, pid: "four"}
	tooLong := fixtureEvent{record: 6, at: at(12), object: docsCanary, image: `C:\` + strings.Repeat("b", 5000)}
	res := convert(t, export(prev, badMask, badPID, tooLong, now), mark(prev))
	if res.Report.Counts.Invalid != 3 || res.Report.Complete || !hasReason(res.Report, ReasonInvalidEvents) {
		t.Fatalf("unreadable canary events must not vanish silently: %+v", res.Report)
	}
	if got := len(lines(t, res.JSONL)); got != 2 {
		t.Fatalf("emitted %d rows, want only the 2 self-checks", got)
	}
}

func TestConvertSkipsOtherEventsAndDuplicates(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary}
	otherID := fixtureEvent{record: 5, at: at(11), object: docsCanary, eventID: "4656"}
	otherProvider := fixtureEvent{record: 6, at: at(12), object: docsCanary, provider: "Some-Other-Provider"}
	registry := fixtureEvent{record: 7, at: at(13), object: docsCanary, objectType: "Key"}
	res := convert(t, export(prev, hit, hit, otherID, otherProvider, registry, now), mark(prev))
	c := res.Report.Counts
	if c.InputEvents != 7 || c.OtherEvents != 3 || c.Duplicates != 1 || c.Emitted != 3 {
		t.Fatalf("counts = %+v", c)
	}
	if !res.Report.Complete {
		t.Fatalf("skipping unrelated events is not a gap: %+v", res.Report)
	}
}

func TestConvertSortsByTimeAndIsDeterministic(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	a := fixtureEvent{record: 4, at: at(10), object: docsCanary}
	b := fixtureEvent{record: 5, at: at(20), object: sshCanary}
	first := convert(t, export(now, b, prev, a), mark(prev))
	second := convert(t, export(prev, a, b, now), mark(prev))
	if !bytes.Equal(first.JSONL, second.JSONL) {
		t.Fatalf("output depends on input order:\n%s\n---\n%s", first.JSONL, second.JSONL)
	}
	var ids []string
	for _, l := range lines(t, first.JSONL) {
		ids = append(ids, fmt.Sprint(l["id"]))
	}
	if strings.Join(ids, ",") != "win-security-1,win-security-4,win-security-5,win-security-9" {
		t.Fatalf("order = %v", ids)
	}
}

// File and program names are chosen by whoever is on the machine. They must stay
// data: one JSON object per line, whatever the name contains.
func TestConvertKeepsOneRowPerEventForHostileNames(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	hostile := "C:\\Tools\\x\"}\n{\"id\":\"forged\",\"canary\":\"docs-passwords\"}\r\n<script>.exe"
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary, image: hostile}
	res := convert(t, export(prev, hit, now), mark(prev))
	got := lines(t, res.JSONL)
	if len(got) != 3 || bytes.Count(res.JSONL, []byte("\n")) != 3 {
		t.Fatalf("a hostile name changed the row count: %d rows\n%s", len(got), res.JSONL)
	}
	if got[1]["process_image"] != hostile || got[1]["id"] != "win-security-4" {
		t.Fatalf("the name was not carried as plain data: %#v", got[1])
	}
}

func TestConvertAcceptsExportEncodings(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary, image: `C:\ツール\検査.exe`}
	plain := export(prev, hit, now)
	want := convert(t, plain, mark(prev))
	if len(lines(t, want.JSONL)) != 3 || !want.Report.Complete {
		t.Fatalf("baseline failed: %+v", want.Report)
	}

	units := utf16.Encode([]rune(string(plain)))
	le := []byte{0xFF, 0xFE}
	be := []byte{0xFE, 0xFF}
	for _, u := range units {
		le = binary.LittleEndian.AppendUint16(le, u)
		be = binary.BigEndian.AppendUint16(be, u)
	}
	rows := prev.xml() + "\r\n" + hit.xml() + "\r\n" + now.xml() + "\r\n"
	variants := map[string][]byte{
		"utf-16le with bom (wevtutil /uni:true)": le,
		"utf-16be with bom":                      be,
		"utf-8 with bom":                         append([]byte{0xEF, 0xBB, 0xBF}, plain...),
		"root element (wevtutil /e:Events)":      []byte("<Events>\r\n" + string(plain) + "</Events>\r\n"),
		"one event per line (Get-WinEvent)":      []byte(rows),
		"xml declaration":                        append([]byte(`<?xml version="1.0" encoding="utf-8"?>`), plain...),
	}
	for name, input := range variants {
		t.Run(name, func(t *testing.T) {
			got := convert(t, input, mark(prev))
			if !bytes.Equal(got.JSONL, want.JSONL) {
				t.Fatalf("output differs from the plain UTF-8 export:\n%s", got.JSONL)
			}
		})
	}
}

// The upload refuses a row over MaxRecordBytes. The field cap keeps the longest
// possible row under it even when every character needs a six-byte JSON escape.
func TestLongestRowFitsUploadRecordLimit(t *testing.T) {
	prev, now := selfCheck(1, 0), selfCheck(9, 60)
	worst := `C:\` + strings.Repeat("<", maxFieldBytes-3)
	hit := fixtureEvent{record: 4, at: at(10), object: docsCanary, image: worst}
	res := convert(t, export(prev, hit, now), mark(prev))
	if res.Report.Counts.Emitted != 3 {
		t.Fatalf("the longest allowed name was not emitted: %+v", res.Report.Counts)
	}
	for _, row := range bytes.Split(bytes.TrimSuffix(res.JSONL, []byte("\n")), []byte("\n")) {
		if len(row) > MaxRecordBytes {
			t.Fatalf("a row is %d bytes, over the upload's %d byte record limit", len(row), MaxRecordBytes)
		}
	}
	if longest := 6 * 2 * maxFieldBytes; longest+1024 > MaxRecordBytes {
		t.Fatalf("two fully escaped fields (%d bytes) no longer fit in a %d byte record", longest, MaxRecordBytes)
	}
}
