// Package winsensor turns an operator's export of the Windows Security log into
// the minimized JSONL that the independent-case file upload accepts (RFC 0012).
//
// It keeps only event 4663 (file access) on the canary files named in a local
// manifest, and writes a fixed allowlist of fields. It is a bytes-to-bytes
// transformation: it never opens a file, reads an event log, starts a process,
// or talks to the network. Reading the Security log needs administrator rights,
// so that step stays with the operator and the OS tools; this code runs unprivileged.
//
// Observation only. Nothing here blocks, quarantines, or changes an ICE level.
package winsensor

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Output limits mirror the independent-case upload (investigation.MaxUploadBytes,
// MaxEvents, MaxRecordBytes). They are copied, not imported, to keep net/url out
// of this package; TestLimitsMatchInvestigationLimits fails if they drift.
const (
	MaxInputBytes  = 16 << 20
	MaxOutputBytes = 8 << 20
	MaxEvents      = 2000
	MaxRecordBytes = 128 << 10
	maxFieldBytes  = 4096
)

// Reasons an export is reported as incomplete. An incomplete export still carries
// the events that were observed; it only withholds the claim that nothing else happened.
const (
	ReasonNoSelfCheck        = "no_self_check"
	ReasonNoNewSelfCheck     = "no_new_self_check"
	ReasonNoPreviousState    = "no_previous_state"
	ReasonPreviousRowMissing = "previous_row_missing"
	ReasonClockMovedBack     = "clock_moved_back"
	ReasonTruncated          = "truncated"
	ReasonInvalidEvents      = "invalid_events"
)

const securityProvider = "Microsoft-Windows-Security-Auditing"

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// File-system access rights from Microsoft's event 4663 reference.
const (
	accessReadData   = 0x1
	accessWriteData  = 0x2
	accessAppendData = 0x4
	accessDelete     = 0x10000
)

// ErrInvalid marks input or options that cannot be converted at all. No partial
// output is produced alongside it.
var ErrInvalid = errors.New("winsensor: invalid input")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Mark identifies one event in the log by record number and time.
type Mark struct {
	RecordID uint64    `json:"record_id"`
	Time     time.Time `json:"time"`
}

type Options struct {
	// Target is the label the events are filed under in the upload. It is an
	// operator-chosen name, not the machine's real host name.
	Target   string
	Manifest Manifest
	// Previous is the last row the preceding export wrote (its Report.LastRow),
	// or nil when there is none on record. Finding that event in this export
	// shows the log was not cleared or overwritten in between.
	Previous *Mark
}

type Counts struct {
	InputEvents int `json:"input_events"`
	Emitted     int `json:"emitted"`
	OtherEvents int `json:"other_events"`
	NotCanary   int `json:"not_canary"`
	OtherAccess int `json:"other_access"`
	Duplicates  int `json:"duplicates"`
	// BeforePrevious counts canary events older than the previous export's last
	// row. That export already wrote or reported them, so they are left out here.
	BeforePrevious int `json:"before_previous"`
	Invalid        int `json:"invalid"`
	Truncated      int `json:"truncated"`
}

type Report struct {
	Complete bool     `json:"complete"`
	Reasons  []string `json:"reasons"`
	// Coverage is the span this export vouches for: from the previous export's
	// last row to this export's last row. Either end is empty when unproven.
	// When both are set, the rows are exactly the canary events in that span.
	CoverageStart string `json:"coverage_start,omitempty"`
	CoverageEnd   string `json:"coverage_end,omitempty"`
	// SelfCheck is the latest self-check event in the export. A self-check newer
	// than the previous row is what tells "nobody touched a canary" apart from
	// "nothing was recording".
	SelfCheck *Mark `json:"self_check,omitempty"`
	// LastRow is the last row written. The caller keeps it for the next export,
	// which starts there: rows are neither repeated nor skipped, also after a
	// cut at the upload limit.
	LastRow *Mark  `json:"last_row,omitempty"`
	Counts  Counts `json:"counts"`
}

type Result struct {
	JSONL  []byte
	Report Report
}

// record is the whole output schema. A field that is not declared here cannot
// reach the output, whatever the input event carries.
type record struct {
	ID           string `json:"id"`
	Timestamp    string `json:"timestamp"`
	Target       string `json:"target"`
	EventKind    string `json:"event_kind"`
	Action       string `json:"action"`
	Object       string `json:"object"`
	ProcessImage string `json:"process_image"`
	ProcessID    uint64 `json:"process_id"`
	AccountClass string `json:"account_class"`
	Canary       string `json:"canary"`
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID string `xml:"EventRecordID"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:",attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

type candidate struct {
	recordID  uint64
	at        time.Time
	selfCheck bool
	row       record
}

// eventKey identifies one log record. The record number alone does not: it can
// repeat after the log is cleared, so the time is part of the identity.
type eventKey struct {
	recordID uint64
	sec      int64
	nsec     int
}

func keyOf(recordID uint64, at time.Time) eventKey {
	return eventKey{recordID: recordID, sec: at.Unix(), nsec: at.Nanosecond()}
}

func (c candidate) key() eventKey { return keyOf(c.recordID, c.at) }
func (m Mark) key() eventKey      { return keyOf(m.RecordID, m.Time) }

var targetLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Convert filters and minimizes one export. An error means nothing was produced.
// A nil error with Report.Complete false means the rows are real but the export
// does not show that it saw everything.
func Convert(input []byte, opt Options) (Result, error) {
	if len(opt.Target) > 253 || !targetLabel.MatchString(opt.Target) {
		return Result{}, invalid("target must be a lower-case host-style label such as workstation.example")
	}
	index, err := opt.Manifest.index()
	if err != nil {
		return Result{}, err
	}
	text, err := decodeText(input)
	if err != nil {
		return Result{}, err
	}
	events, err := parseEvents(text)
	if err != nil {
		return Result{}, err
	}

	kept, unreadable, counts := selectCanaryEvents(events, index, opt.Target)
	previousSeen := opt.Previous != nil && holds(kept, opt.Previous.key())
	if previousSeen {
		kept, unreadable, counts.BeforePrevious = dropOlderRecords(kept, unreadable, opt.Previous.RecordID)
	}
	counts.Invalid = len(unreadable)
	jsonl, emitted, err := encodeRows(kept)
	if err != nil {
		return Result{}, err
	}
	counts.Emitted, counts.Truncated = emitted, len(kept)-emitted

	report := Report{Reasons: []string{}, Counts: counts}
	assessCoverage(&report, kept, emitted, opt.Previous, previousSeen)
	if counts.Truncated > 0 {
		report.Reasons = append(report.Reasons, ReasonTruncated)
	}
	if counts.Invalid > 0 {
		report.Reasons = append(report.Reasons, ReasonInvalidEvents)
	}
	report.Complete = len(report.Reasons) == 0
	return Result{JSONL: jsonl, Report: report}, nil
}

// unreadableEvent is a canary event whose fields could not be read. recordID is
// set when at least the record number could.
type unreadableEvent struct {
	recordID    uint64
	hasRecordID bool
}

// selectCanaryEvents keeps the readable 4663 events on listed canaries, once
// each, in log order. Everything it leaves out is counted, except unreadable
// canary events, which are returned so the caller can place them in the log.
func selectCanaryEvents(events []xmlEvent, index map[string]Canary, target string) ([]candidate, []unreadableEvent, Counts) {
	counts := Counts{InputEvents: len(events)}
	seen := map[eventKey]bool{}
	var kept []candidate
	var unreadable []unreadableEvent
	for _, e := range events {
		data := map[string]string{}
		for _, d := range e.EventData.Data {
			if _, dup := data[d.Name]; !dup {
				data[d.Name] = d.Value
			}
		}
		if e.System.Provider.Name != securityProvider || strings.TrimSpace(e.System.EventID) != "4663" || data["ObjectType"] != "File" {
			counts.OtherEvents++
			continue
		}
		key, ok := volumeRelative(data["ObjectName"])
		canary, listed := index[key]
		if !ok || !listed {
			counts.NotCanary++
			continue
		}
		c, ok := buildCandidate(e, data, canary, target)
		if !ok {
			recordID, err := recordIDOf(e)
			unreadable = append(unreadable, unreadableEvent{recordID: recordID, hasRecordID: err == nil})
			continue
		}
		if c.row.Action == "" {
			counts.OtherAccess++
			continue
		}
		if seen[c.key()] {
			counts.Duplicates++
			continue
		}
		seen[c.key()] = true
		kept = append(kept, c)
	}
	// Record numbers are the order the log was written in. Timestamps are not:
	// the clock can be set back. Everything downstream (what is new, where a cut
	// falls, where the next export resumes) follows this order.
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].recordID != kept[j].recordID {
			return kept[i].recordID < kept[j].recordID
		}
		return kept[i].at.Before(kept[j].at)
	})
	return kept, unreadable, counts
}

func holds(kept []candidate, key eventKey) bool {
	for _, c := range kept {
		if c.key() == key {
			return true
		}
	}
	return false
}

// dropOlderRecords removes what was written to the log before the previous
// export's last row, and returns how many events that was. An export usually
// holds the whole log; without this every export would repeat the earlier ones,
// and the oldest-first limit would be spent on rows that were already written.
//
// It is only called when that row is itself in the export, which shows the log
// was not cleared since. Record numbers then follow write order, so they are
// compared instead of timestamps: a clock set back cannot hide a new row. The
// previous row stays as the first row of the span. An unreadable event without
// a record number cannot be placed, so it is kept.
func dropOlderRecords(kept []candidate, unreadable []unreadableEvent, previousRecordID uint64) ([]candidate, []unreadableEvent, int) {
	fresh := kept[:0]
	for _, c := range kept {
		if c.recordID >= previousRecordID {
			fresh = append(fresh, c)
		}
	}
	stillUnreadable := unreadable[:0]
	for _, u := range unreadable {
		if !u.hasRecordID || u.recordID >= previousRecordID {
			stillUnreadable = append(stillUnreadable, u)
		}
	}
	dropped := len(kept) - len(fresh) + len(unreadable) - len(stillUnreadable)
	return fresh, stillUnreadable, dropped
}

// encodeRows writes the rows in order until an upload limit is reached, and
// returns how many it wrote.
func encodeRows(kept []candidate) ([]byte, int, error) {
	var out bytes.Buffer
	for i, c := range kept {
		line, err := json.Marshal(c.row)
		if err != nil {
			return nil, 0, fmt.Errorf("winsensor: encode row: %w", err)
		}
		if i >= MaxEvents || out.Len()+len(line)+1 > MaxOutputBytes {
			return out.Bytes(), i, nil
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes(), len(kept), nil
}

// assessCoverage decides what the export proves. Zero canary events means
// either nobody touched a canary or nothing was recording; only a self-check
// event tells the two apart. kept[:emitted] are the rows that were written.
func assessCoverage(report *Report, kept []candidate, emitted int, previous *Mark, previousSeen bool) {
	if emitted > 0 {
		last := kept[emitted-1]
		report.LastRow = &Mark{RecordID: last.recordID, Time: last.at}
	}
	var latest *candidate
	for i := range kept {
		if kept[i].selfCheck {
			latest = &kept[i]
		}
	}
	if latest != nil {
		report.SelfCheck = &Mark{RecordID: latest.recordID, Time: latest.at}
	}
	if latest == nil && !previousSeen {
		// Nothing ties this export to a working audit: no coverage is claimed.
		report.Reasons = append(report.Reasons, ReasonNoSelfCheck)
		return
	}
	// A self-check or the previous row is among the kept rows, so one was written.
	report.CoverageEnd = kept[emitted-1].row.Timestamp
	switch {
	case previous == nil:
		report.Reasons = append(report.Reasons, ReasonNoPreviousState)
	case !previousSeen:
		report.Reasons = append(report.Reasons, ReasonPreviousRowMissing)
	case latest == nil || latest.recordID <= previous.RecordID:
		report.CoverageStart = previous.Time.UTC().Format(time.RFC3339Nano)
		report.Reasons = append(report.Reasons, ReasonNoNewSelfCheck)
	default:
		report.CoverageStart = previous.Time.UTC().Format(time.RFC3339Nano)
	}
	// The span follows record numbers. If the clock was set back it can end
	// before it starts, and then it cannot be confirmed against a time window.
	if report.CoverageStart != "" && kept[emitted-1].at.Before(previous.Time) {
		report.Reasons = append(report.Reasons, ReasonClockMovedBack)
	}
}

func recordIDOf(e xmlEvent) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(e.System.EventRecordID), 10, 64)
}

// buildCandidate reads the few fields the output needs. ok is false when a canary
// event cannot be read, so the caller counts it instead of dropping it silently.
func buildCandidate(e xmlEvent, data map[string]string, canary Canary, target string) (candidate, bool) {
	recordID, err := recordIDOf(e)
	if err != nil {
		return candidate{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(e.System.TimeCreated.SystemTime))
	if err != nil {
		return candidate{}, false
	}
	at = at.UTC()
	mask, err := strconv.ParseUint(strings.TrimSpace(data["AccessMask"]), 0, 32)
	if err != nil {
		return candidate{}, false
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(data["ProcessId"]), 0, 64)
	if err != nil {
		return candidate{}, false
	}
	object, image := maskProfile(data["ObjectName"]), maskProfile(data["ProcessName"])
	if len(object) > maxFieldBytes || len(image) > maxFieldBytes {
		return candidate{}, false
	}
	return candidate{recordID: recordID, at: at, selfCheck: canary.SelfCheck, row: record{
		ID:           "win-security-" + strconv.FormatUint(recordID, 10),
		Timestamp:    at.Format(time.RFC3339Nano),
		Target:       target,
		EventKind:    "audit",
		Action:       action(mask),
		Object:       object,
		ProcessImage: image,
		ProcessID:    pid,
		AccountClass: accountClass(strings.TrimSpace(data["SubjectUserSid"])),
		Canary:       canary.Name,
	}}, true
}

// action folds the access mask into the three things a canary is watched for.
// A mask with none of them returns "": the canary SACL does not ask for other
// rights, so the caller counts such an event rather than guessing.
func action(mask uint64) string {
	switch {
	case mask&accessDelete != 0:
		return "delete"
	case mask&(accessWriteData|accessAppendData) != 0:
		return "write"
	case mask&accessReadData != 0:
		return "read"
	}
	return ""
}

// accountClass reduces the subject to a coarse class. The account name and the
// SID itself are never written out.
func accountClass(sid string) string {
	switch {
	case sid == "S-1-5-18":
		return "system"
	case sid == "S-1-5-19", sid == "S-1-5-20", strings.HasPrefix(sid, "S-1-5-80-"):
		return "service"
	case strings.HasPrefix(sid, "S-1-5-21-"):
		return "user"
	}
	return "other"
}

// decodeText accepts what the OS tools write: UTF-8 with or without a BOM, or
// UTF-16 with a BOM (wevtutil /uni:true). Anything else, such as a legacy code
// page from a plain console redirect, is refused instead of being guessed at.
func decodeText(input []byte) ([]byte, error) {
	if len(input) > MaxInputBytes {
		return nil, invalid("input is larger than %d bytes; export a shorter time range that still includes the last row of the previous export", MaxInputBytes)
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(input, utf8BOM):
		input = input[len(utf8BOM):]
	case bytes.HasPrefix(input, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(input, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	}
	if order != nil {
		body := input[2:]
		if len(body)%2 != 0 {
			return nil, invalid("UTF-16 input has an odd number of bytes")
		}
		units := make([]uint16, len(body)/2)
		for i := range units {
			units[i] = order.Uint16(body[2*i:])
		}
		input = []byte(string(utf16.Decode(units)))
	}
	if !utf8.Valid(input) {
		return nil, invalid("input is not UTF-8 or UTF-16; export with wevtutil /uni:true or write the file as UTF-8")
	}
	if bytes.IndexByte(input, 0) >= 0 {
		return nil, invalid("input contains a NUL character")
	}
	return input, nil
}

// parseEvents reads a sequence of Event elements, either bare or inside one
// root element. It is strict: a cut-off file, stray text, a DTD, any other
// element, or a second root is an error for the whole input, so a damaged or
// stitched-together export cannot pass as one clean export.
func parseEvents(text []byte) ([]xmlEvent, error) {
	d := xml.NewDecoder(bytes.NewReader(text))
	d.Strict = true
	d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
		// The bytes are already UTF-8 here; only labels decodeText can have produced are accepted.
		switch strings.ToLower(label) {
		case "utf-8", "utf-16":
			return r, nil
		}
		return nil, fmt.Errorf("unsupported encoding %q", label)
	}
	var events []xmlEvent
	inRoot, rootSeen, bareSeen := false, false, false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, invalid("XML: %v", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "Event" {
				if rootSeen && !inRoot || bareSeen && inRoot {
					return nil, invalid("XML: events both inside and outside the root element")
				}
				bareSeen = bareSeen || !inRoot
				var e xmlEvent
				if err := d.DecodeElement(&e, &t); err != nil {
					return nil, invalid("XML: %v", err)
				}
				events = append(events, e)
				continue
			}
			if inRoot {
				return nil, invalid("XML: unexpected element <%s>", t.Name.Local)
			}
			if rootSeen || bareSeen {
				return nil, invalid("XML: more than one root element")
			}
			inRoot, rootSeen = true, true
		case xml.EndElement:
			inRoot = false
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, invalid("XML: unexpected text outside an Event element")
			}
		case xml.Directive:
			return nil, invalid("XML: directives such as DOCTYPE are not accepted")
		}
	}
	return events, nil
}
