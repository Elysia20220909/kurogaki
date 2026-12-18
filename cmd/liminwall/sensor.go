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
	fmt.Fprintln(w, "Usage: liminwall sensor convert -in <events.xml> -canaries <canaries.json> -target <label> -out <events.jsonl> [-report <report.json>] [-state <state.json>]")
	fmt.Fprintln(w, "  -in        Security-log export in XML (event 4663), UTF-8 or UTF-16 with BOM")
	fmt.Fprintln(w, "  -canaries  JSON list of canary files; exactly one is marked self_check")
	fmt.Fprintln(w, "  -target    label to file the events under, e.g. workstation.example (not the real host name)")
	fmt.Fprintln(w, "  -out       minimized JSONL to upload; must not exist yet")
	fmt.Fprintln(w, "  -report    optional JSON completeness report; must not exist yet")
	fmt.Fprintln(w, "  -state     optional file remembering the last self-check between exports")
	fmt.Fprintln(w, "Exit status: 0 complete, 3 written but incomplete, 1 error (nothing written), 2 usage")
}

type sensorState struct {
	LastSelfCheck *winsensor.SelfCheckMark `json:"last_self_check"`
}

func runSensorConvert(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sensor convert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "Security-log export in XML")
	canaries := fs.String("canaries", "", "JSON list of canary files")
	target := fs.String("target", "", "label to file the events under")
	out := fs.String("out", "", "minimized JSONL to write")
	report := fs.String("report", "", "JSON completeness report to write")
	state := fs.String("state", "", "file remembering the last self-check")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" || *canaries == "" || *target == "" || *out == "" || fs.NArg() != 0 {
		sensorUsage(stderr)
		return 2
	}
	res, err := convertSensorExport(*in, *canaries, *target, *out, *report, *state)
	if err != nil {
		fmt.Fprintf(stderr, "sensor convert: %v\n", err)
		return 1
	}
	r := res.Report
	reasons := "-"
	if len(r.Reasons) > 0 {
		reasons = strings.Join(r.Reasons, ",")
	}
	fmt.Fprintf(stdout, "complete=%t emitted=%d truncated=%d invalid=%d not_canary=%d coverage_start=%s coverage_end=%s reasons=%s out=%s\n",
		r.Complete, r.Counts.Emitted, r.Counts.Truncated, r.Counts.Invalid, r.Counts.NotCanary, orDash(r.CoverageStart), orDash(r.CoverageEnd), reasons, *out)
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
func convertSensorExport(in, canaries, target, out, report, state string) (winsensor.Result, error) {
	for _, p := range []string{out, report} {
		if p == "" {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			return winsensor.Result{}, fmt.Errorf("%s already exists; refusing to overwrite it", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return winsensor.Result{}, err
		}
	}
	manifestRaw, err := readLimited(canaries, maxSensorSideFileBytes)
	if err != nil {
		return winsensor.Result{}, err
	}
	manifest, err := winsensor.ParseManifest(manifestRaw)
	if err != nil {
		return winsensor.Result{}, err
	}
	previous, err := readSensorState(state)
	if err != nil {
		return winsensor.Result{}, err
	}
	input, err := readLimited(in, winsensor.MaxInputBytes)
	if err != nil {
		return winsensor.Result{}, err
	}
	res, err := winsensor.Convert(input, winsensor.Options{Target: target, Manifest: manifest, Previous: previous})
	if err != nil {
		return winsensor.Result{}, err
	}

	var created []string
	undo := func() {
		for _, p := range created {
			_ = os.Remove(p)
		}
	}
	if err := writeNew(out, res.JSONL); err != nil {
		return winsensor.Result{}, err
	}
	created = append(created, out)
	if report != "" {
		body, err := json.MarshalIndent(res.Report, "", "  ")
		if err == nil {
			err = writeNew(report, append(body, '\n'))
		}
		if err != nil {
			undo()
			return winsensor.Result{}, err
		}
		created = append(created, report)
	}
	// Without a self-check in this export there is nothing newer to remember.
	if state != "" && res.Report.SelfCheck != nil {
		if err := writeSensorState(state, res.Report.SelfCheck); err != nil {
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
func readSensorState(path string) (*winsensor.SelfCheckMark, error) {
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
	if s.LastSelfCheck != nil && s.LastSelfCheck.Time.IsZero() {
		return nil, fmt.Errorf("state file %s has a self-check without a time", path)
	}
	return s.LastSelfCheck, nil
}

func writeSensorState(path string, mark *winsensor.SelfCheckMark) error {
	body, err := json.MarshalIndent(sensorState{LastSelfCheck: mark}, "", "  ")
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
