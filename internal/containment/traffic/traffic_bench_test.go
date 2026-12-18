package traffic

import (
	"bytes"
	"fmt"
	"testing"
)

func BenchmarkTrafficRecordInline(b *testing.B) {
	dir := b.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()

	reqBody := []byte(`{"id":42,"action":"inspect","token":"sample"}`)
	respBody := bytes.Repeat([]byte(`{"status":"ok","items":["a","b","c"],"note":"benchmark payload"}`), 32)
	b.SetBytes(int64(len(reqBody) + len(respBody)))
	b.ReportAllocs()
	var i int
	for b.Loop() {
		f := newFlow("bench.example.test", "POST", fmt.Sprintf("/api/items/%d", i), reqBody, respBody)
		tr.record(f)
		i++
	}
}

func BenchmarkTrafficRecordSpill(b *testing.B) {
	dir := b.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer tr.Close()

	respBody := bytes.Repeat([]byte("{\"payload\":\"large-response-chunk-0123456789abcdef\"}\n"), 6000)
	b.SetBytes(int64(len(respBody)))
	b.ReportAllocs()
	var i int
	for b.Loop() {
		f := newFlow("spill.example.test", "GET", fmt.Sprintf("/export/%d", i), nil, respBody)
		tr.record(f)
		i++
	}
}
