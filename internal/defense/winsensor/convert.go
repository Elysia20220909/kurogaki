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
	ReasonNoSelfCheck              = "no_self_check"
	ReasonNoNewSelfCheck           = "no_new_self_check"
	ReasonNoPreviousState          = "no_previous_state"
	ReasonPreviousSelfCheckMissing = "previous_self_check_missing"
	ReasonTruncated                = "truncated"
	ReasonInvalidEvents            = "invalid_events"
)

const securityProvider = "Microsoft-Windows-Security-Auditing"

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

// SelfCheckMark identifies one self-check event. The operator's export step reads
// the self-check canary each time; the mark of the latest read is kept between
// exports so the next one can show the log was not cleared or overwritten since.
type SelfCheckMark struct {
	RecordID uint64    `json:"record_id"`
	Time     time.Time `json:"time"`
}

type Options struct {
	// Target is the label the events are filed under in the upload. It is an
	// operator-chosen name, not the machine's real host name.
	Target   string
	Manifest Manifest
	// Previous is the latest self-check of the preceding export, or nil when
	// there is none on record.
	Previous *SelfCheckMark
}

type Counts struct {
	InputEvents int `json:"input_events"`
	Emitted     int `json:"emitted"`
	OtherEvents int `json:"other_events"`
	NotCanary   int `json:"not_canary"`
	OtherAccess int `json:"other_access"`
	Duplicates  int `json:"duplicates"`
	Invalid     int `json:"invalid"`
	Truncated   int `json:"truncated"`
}

type Report struct {
	Complete bool     `json:"complete"`
	Reasons  []string `json:"reasons"`
	// Coverage is the span the self-checks vouch for: from the previous export's
	// self-check to this export's latest one. Either end is empty when unproven.
	CoverageStart string         `json:"coverage_start,omitempty"`
	CoverageEnd   string         `json:"coverage_end,omitempty"`
	SelfCheck     *SelfCheckMark `json:"self_check,omitempty"`
	Counts        Counts         `json:"counts"`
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

	var counts Counts
	counts.InputEvents = len(events)
	seen := map[SelfCheckMark]bool{}
	var kept []candidate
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
		c, ok := buildCandidate(e, data, canary, opt.Target)
		if !ok {
			counts.Invalid++
			continue
		}
		if c.row.Action == "" {
			counts.OtherAccess++
			continue
		}
		id := SelfCheckMark{RecordID: c.recordID, Time: c.at}
		if seen[id] {
			counts.Duplicates++
			continue
		}
		seen[id] = true
		kept = append(kept, c)
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if !kept[i].at.Equal(kept[j].at) {
			return kept[i].at.Before(kept[j].at)
		}
		return kept[i].recordID < kept[j].recordID
	})

	var out bytes.Buffer
	for i, c := range kept {
		line, err := json.Marshal(c.row)
		if err != nil {
			return Result{}, fmt.Errorf("winsensor: encode row: %w", err)
		}
		if counts.Emitted >= MaxEvents || out.Len()+len(line)+1 > MaxOutputBytes {
			counts.Truncated = len(kept) - i
			break
		}
		out.Write(line)
		out.WriteByte('\n')
		counts.Emitted++
	}

	report := Report{Reasons: []string{}, Counts: counts}
	assessCoverage(&report, kept, opt.Previous)
	if counts.Truncated > 0 {
		report.Reasons = append(report.Reasons, ReasonTruncated)
	}
	if counts.Invalid > 0 {
		report.Reasons = append(report.Reasons, ReasonInvalidEvents)
	}
	report.Complete = len(report.Reasons) == 0
	return Result{JSONL: out.Bytes(), Report: report}, nil
}

// assessCoverage decides what the self-check events prove. Zero canary events
// means either nobody touched a canary or nothing was recording; only a
// self-check event tells the two apart.
func assessCoverage(report *Report, kept []candidate, previous *SelfCheckMark) {
	var latest *candidate
	previousSeen := false
	for i := range kept {
		c := &kept[i]
		if !c.selfCheck {
			continue
		}
		latest = c
		if previous != nil && c.recordID == previous.RecordID && c.at.Equal(previous.Time) {
			previousSeen = true
		}
	}
	if latest == nil {
		report.Reasons = append(report.Reasons, ReasonNoSelfCheck)
		return
	}
	report.SelfCheck = &SelfCheckMark{RecordID: latest.recordID, Time: latest.at}
	report.CoverageEnd = latest.row.Timestamp
	switch {
	case previous == nil:
		report.Reasons = append(report.Reasons, ReasonNoPreviousState)
	case !previousSeen:
		report.Reasons = append(report.Reasons, ReasonPreviousSelfCheckMissing)
	case latest.recordID == previous.RecordID && latest.at.Equal(previous.Time):
		report.CoverageStart = previous.Time.UTC().Format(time.RFC3339Nano)
		report.Reasons = append(report.Reasons, ReasonNoNewSelfCheck)
	default:
		report.CoverageStart = previous.Time.UTC().Format(time.RFC3339Nano)
	}
}

// buildCandidate reads the few fields the output needs. ok is false when a canary
// event cannot be read, so the caller counts it instead of dropping it silently.
func buildCandidate(e xmlEvent, data map[string]string, canary Canary, target string) (candidate, bool) {
	recordID, err := strconv.ParseUint(strings.TrimSpace(e.System.EventRecordID), 10, 64)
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
		return nil, invalid("input is larger than %d bytes; export a shorter time range", MaxInputBytes)
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(input, []byte{0xEF, 0xBB, 0xBF}):
		input = input[3:]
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

// parseEvents reads a sequence of Event elements, bare or inside one root
// element. It is strict: a cut-off file, stray text, a DTD, or any other element
// is an error for the whole input, so a damaged export cannot pass as a short one.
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
	depth := 0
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
				var e xmlEvent
				if err := d.DecodeElement(&e, &t); err != nil {
					return nil, invalid("XML: %v", err)
				}
				events = append(events, e)
				continue
			}
			if depth > 0 {
				return nil, invalid("XML: unexpected element <%s>", t.Name.Local)
			}
			depth++
		case xml.EndElement:
			depth--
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
