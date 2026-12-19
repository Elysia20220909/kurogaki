package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Elysia20220909/liminwall/internal/defense/winsensor"
)

// sensorExitIncomplete is returned when the rows were written but the export does
// not show that it saw everything (RFC 0012 §5). It is distinct from 1, where
// nothing was written.
const sensorExitIncomplete = 3

const maxSensorSideFileBytes = 1 << 20

// runSensor implements the local `liminwall sensor` CLI (RFC 0012):
//   - convert  Minimize an exported Windows Security-log XML file into the JSONL
//     that the independent-case file upload accepts
//
// It only reads the files it is given and writes the files it is told to. It does
// not read an event log, change audit settings, contact the server, or block anything.
func runSensor(args []string) int { return sensorMain(args, os.Stdout, os.Stderr) }

func sensorMain(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "convert" {
		return runSensorConvert(args[1:], stdout, stderr)
	}
	sensorUsage(stderr)
	return 2
}

func sensorUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: liminwall sensor convert -in <events.xml> -canaries <canaries.json> -target <label> -out <events.jsonl> [-report <report.json>] [-state <state.json> [-accept-gap]]")
	fmt.Fprintln(w, "  -in        Security-log export in XML (event 4663), UTF-8 or UTF-16 with BOM")
	fmt.Fprintln(w, "  -canaries  JSON list of canary files; exactly one is marked self_check")
	fmt.Fprintln(w, "  -target    label to file the events under, e.g. workstation.example (not the real host name)")
	fmt.Fprintln(w, "  -out       minimized JSONL to upload; must not exist yet")
	fmt.Fprintln(w, "  -report    optional JSON completeness report; must not exist yet")
	fmt.Fprintln(w, "  -state     optional file remembering the last row written, so the next export continues from it")
	fmt.Fprintln(w, "  -accept-gap  move the state on although the remembered row is not in this export; rows in between are given up")
	fmt.Fprintln(w, "Exit status: 0 complete, 3 written but incomplete, 1 error (nothing written), 2 usage")
}

type sensorState struct {
	LastRow *winsensor.Mark `json:"last_row"`
}

// sensorConvertArgs holds the files of one conversion. report and state are optional.
type sensorConvertArgs struct {
	in, canaries, target, out, report, state string
	acceptGap                                bool
}

// holdsState reports whether the state must stay where it is. When the
// remembered row is not in the export, the rows between it and this export were
// never written. Moving on would make every later export drop them as already
// covered and report complete, so the break stays on record until it is accepted.
func (a sensorConvertArgs) holdsState(r winsensor.Report) bool {
	return a.state != "" && !a.acceptGap && slices.Contains(r.Reasons, winsensor.ReasonPreviousRowMissing)
}

// checkDistinct refuses two flags that name one file. The state is written by
// rename, which replaces whatever is there, so -state equal to -out would
// silently swap the rows for the state.
//
// Only the spelling is compared, after making it absolute and ignoring case as
// Windows does. Links and short names are not resolved.
func (a sensorConvertArgs) checkDistinct() error {
	flags := []struct{ name, path string }{
		{"-in", a.in}, {"-canaries", a.canaries}, {"-out", a.out}, {"-report", a.report}, {"-state", a.state},
	}
	seen := map[string]string{}
	for _, f := range flags {
		if f.path == "" {
			continue
		}
		abs, err := filepath.Abs(f.path)
		if err != nil {
			return err
		}
		key := strings.ToLower(abs)
		if other, dup := seen[key]; dup {
			return fmt.Errorf("%s and %s must name different files", other, f.name)
		}
		seen[key] = f.name
	}
	return nil
}

func runSensorConvert(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sensor convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var a sensorConvertArgs
	fs.StringVar(&a.in, "in", "", "Security-log export in XML")
	fs.StringVar(&a.canaries, "canaries", "", "JSON list of canary files")
	fs.StringVar(&a.target, "target", "", "label to file the events under")
	fs.StringVar(&a.out, "out", "", "minimized JSONL to write")
	fs.StringVar(&a.report, "report", "", "JSON completeness report to write")
	fs.StringVar(&a.state, "state", "", "file remembering the last row written")
	fs.BoolVar(&a.acceptGap, "accept-gap", false, "move the state on although the remembered row is not in this export")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if a.in == "" || a.canaries == "" || a.target == "" || a.out == "" || fs.NArg() != 0 {
		sensorUsage(stderr)
		return 2
	}
	if err := a.checkDistinct(); err != nil {
		fmt.Fprintf(stderr, "sensor convert: %v\n", err)
		return 2
	}
	res, err := convertSensorExport(a)
	if err != nil {
		fmt.Fprintf(stderr, "sensor convert: %v\n", err)
		return 1
	}
	r := res.Report
	reasons := "-"
	if len(r.Reasons) > 0 {
		reasons = strings.Join(r.Reasons, ",")
	}
	fmt.Fprintf(stdout, "complete=%t emitted=%d truncated=%d invalid=%d not_canary=%d before_previous=%d coverage_start=%s coverage_end=%s reasons=%s out=%s\n",
		r.Complete, r.Counts.Emitted, r.Counts.Truncated, r.Counts.Invalid, r.Counts.NotCanary, r.Counts.BeforePrevious, orDash(r.CoverageStart), orDash(r.CoverageEnd), reasons, a.out)
	if a.holdsState(r) {
		fmt.Fprintln(stderr, "sensor convert: the remembered row is not in this export, so the state file was left unchanged; export a range that includes it, or pass -accept-gap to continue from this export and give up the rows in between")
	}
	if !r.Complete {
		fmt.Fprintln(stderr, "sensor convert: the export is incomplete; do not confirm log coverage when uploading it")
		return sensorExitIncomplete
	}
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// convertSensorExport writes either every requested file or none of them: a
// failure part-way removes what this run created and leaves the state untouched.
func convertSensorExport(a sensorConvertArgs) (winsensor.Result, error) {
	for _, p := range []string{a.out, a.report} {
		if p == "" {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			return winsensor.Result{}, fmt.Errorf("%s already exists; refusing to overwrite it", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return winsensor.Result{}, err
		}
	}
	manifestRaw, err := readLimited(a.canaries, maxSensorSideFileBytes)
	if err != nil {
		return winsensor.Result{}, err
	}
	manifest, err := winsensor.ParseManifest(manifestRaw)
	if err != nil {
		return winsensor.Result{}, err
	}
	previous, err := readSensorState(a.state)
	if err != nil {
		return winsensor.Result{}, err
	}
	input, err := readLimited(a.in, winsensor.MaxInputBytes)
	if err != nil {
		return winsensor.Result{}, err
	}
	res, err := winsensor.Convert(input, winsensor.Options{Target: a.target, Manifest: manifest, Previous: previous})
	if err != nil {
		return winsensor.Result{}, err
	}

	var created []string
	undo := func() {
		for _, p := range created {
			_ = os.Remove(p)
		}
	}
	if err := writeNew(a.out, res.JSONL); err != nil {
		return winsensor.Result{}, err
	}
	created = append(created, a.out)
	if a.report != "" {
		body, err := json.MarshalIndent(res.Report, "", "  ")
		if err == nil {
			err = writeNew(a.report, append(body, '\n'))
		}
		if err != nil {
			undo()
			return winsensor.Result{}, err
		}
		created = append(created, a.report)
	}
	// The state follows the rows: it moves to the last one written, also when
	// the export is incomplete, and stays put when nothing was written.
	if a.state != "" && res.Report.LastRow != nil && !a.holdsState(res.Report) {
		if err := writeSensorState(a.state, res.Report.LastRow); err != nil {
			undo()
			return winsensor.Result{}, err
		}
	}
	return res, nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return raw, nil
}

// writeNew creates path and fails if it already exists, so an earlier export is
// never replaced. The rows name file paths on this machine, hence 0600.
func writeNew(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// readSensorState returns nil when no state is kept or the file does not exist
// yet. A file that exists but cannot be read is an error: treating it as a first
// run would quietly drop the continuity check.
func readSensorState(path string) (*winsensor.Mark, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := readLimited(path, maxSensorSideFileBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var s sensorState
	if err := d.Decode(&s); err != nil {
		return nil, fmt.Errorf("state file %s is not readable: %w", path, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("state file %s has data after the JSON object", path)
	}
	if s.LastRow != nil && s.LastRow.Time.IsZero() {
		return nil, fmt.Errorf("state file %s has a row without a time", path)
	}
	return s.LastRow, nil
}

func writeSensorState(path string, mark *winsensor.Mark) error {
	body, err := json.MarshalIndent(sensorState{LastRow: mark}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = tmp.Write(append(body, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write state %s: %w", path, err)
	}
	return nil
}
