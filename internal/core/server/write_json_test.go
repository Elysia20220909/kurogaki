package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// writeJSON must send exactly what the standard encoder produces for the value,
// HTML escaping included, with the JSON Content-Type and the given status. The
// ETag wrapper of the polling endpoints must pass the body through unchanged.
func TestWriteJSONMatchesStdlibEncoder(t *testing.T) {
	type nested struct {
		Name  string            `json:"name"`
		Tags  []string          `json:"tags"`
		Attrs map[string]string `json:"attrs"`
	}
	values := []any{
		map[string]any{"error": `<script>alert("x")</script> & 'q' ` + "\u2028\u2029\x00"},
		nested{Name: "<b>", Tags: []string{"a&b", "</x>"}, Attrs: map[string]string{"k<": ">v"}},
		[]any{1, 2.5, true, nil, "日本語"},
		[]FindingDTO{{ID: "1", Name: "<img src=x onerror=alert(1)>", Evidence: "a&b"}},
		nil,
	}
	for i, v := range values {
		var want bytes.Buffer
		if err := json.NewEncoder(&want).Encode(v); err != nil {
			t.Fatalf("value %d: stdlib encode: %v", i, err)
		}
		for _, code := range []int{http.StatusOK, http.StatusBadRequest, http.StatusInternalServerError} {
			rec := httptest.NewRecorder()
			writeJSON(rec, code, v)
			res := rec.Result()
			if res.StatusCode != code {
				t.Errorf("value %d: status %d, want %d", i, res.StatusCode, code)
			}
			if got := res.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("value %d: Content-Type sent with the status line is %q, want application/json", i, got)
			}
			if got := rec.Body.String(); got != want.String() {
				t.Errorf("value %d (status %d): body differs from json.Encoder\n got: %s\nwant: %s", i, code, got, want.String())
			}
		}

		rec := httptest.NewRecorder()
		writeJSON(&pollETagWriter{ResponseWriter: rec, etag: `W/"t"`}, http.StatusOK, v)
		if got := rec.Body.String(); got != want.String() {
			t.Errorf("value %d through the poll wrapper: body differs\n got: %s\nwant: %s", i, got, want.String())
		}
		if got := rec.Result().Header.Get("ETag"); got != `W/"t"` {
			t.Errorf("value %d through the poll wrapper: ETag %q, want W/\"t\"", i, got)
		}
	}
}

// A value the encoder rejects must leave the body empty: the status line has
// already gone out, and half a document would be worse than none.
func TestWriteJSONUnencodableValueWritesNoBody(t *testing.T) {
	rec := httptest.NewRecorder()
	writeJSON(rec, http.StatusInternalServerError, map[string]any{"bad": make(chan int)})
	res := rec.Result()
	if res.StatusCode != http.StatusInternalServerError || res.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, Content-Type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body %q, want empty", rec.Body.String())
	}
}

// writeFindingDTOsJSON is the pooled fast path for findings lists. It must send
// the same headers as writeJSON and the same bytes as the standard encoder.
func TestWriteFindingDTOsJSONSendsHeadersAndStdlibBytes(t *testing.T) {
	items := []FindingDTO{{ID: "1", Name: "<img src=x onerror=alert(1)>", Summary: "a&b\u2028", Evidence: `{"k":"</script>"}`}}
	var want bytes.Buffer
	if err := json.NewEncoder(&want).Encode(items); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	writeFindingDTOsJSON(&pollETagWriter{ResponseWriter: rec, etag: `W/"f"`}, http.StatusOK, items)
	res := rec.Result()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("ETag") != `W/"f"` {
		t.Fatalf("status %d, Content-Type %q, ETag %q", res.StatusCode, res.Header.Get("Content-Type"), res.Header.Get("ETag"))
	}
	if got := rec.Body.String(); got != want.String() {
		t.Fatalf("body differs from json.Encoder\n got: %s\nwant: %s", got, want.String())
	}
}
