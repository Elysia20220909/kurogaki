package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/db"
)

func findingDTORef(n *db.Node) FindingDTO {
	var p findingPayload
	_ = json.Unmarshal(n.Payload, &p)
	d := FindingDTO{
		ID:        i64s(n.ID),
		VulnClass: p.VulnClass,
		Name:      p.Name,
		Severity:  p.Severity,
		Status:    db.FindingPending,
		Summary:   p.Summary,
		Evidence:  rawString(p.Evidence),
		TS:        rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

func TestFindingDTOFastMatchesReferenceAndJSONEncoder(t *testing.T) {
	payloads := []string{
		`{}`,
		`{"vulnclass":"xss","name":"Reflected <XSS> & More","severity":"high","summary":"a\"b\\c\nd\u2028e\u2029f\t\b\f","evidence":{"url":"http://x/?a=1&b=2","body":"<html>"}}`,
		`{"vulnclass":"sqli","evidence":[1,true,false,null,{"nested":["str\"\\/",-12.34e+5,0]}],"summary":"日本語テスト"}`,
		`{"vulnclass":"ssrf","VulnClass":"case-conflict","summary":"ok"}`,
		`{"vulnclass":"xxe","vulnclass":"dup","summary":"dup-key"}`,
		`{"vulnclass":"nulls","name":null,"severity":"low","summary":null}`,
		`{"bad_json": `,
		"{\"vulnclass\":\"utf8\",\"summary\":\"bad\xffbyte\",\"evidence\":{\"raw\":\"x\"}}",
	}
	for i, raw := range payloads {
		n := &db.Node{
			ID:           int64(i + 1),
			Kind:         db.KindFinding,
			Payload:      []byte(raw),
			CreatedAt:    time.Unix(1_700_000_000+int64(i), 0).UTC(),
			SourceTaskID: int64(i % 2),
			Inherited:    i%2 == 1,
		}
		got := findingDTO(n)
		want := findingDTORef(n)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d (%s): findingDTO mismatch\n got: %+v\nwant: %+v", i, raw, got, want)
		}
	}

	dtos := []FindingDTO{
		findingDTO(&db.Node{
			ID: 10, Kind: db.KindFinding,
			Payload:   []byte(`{"vulnclass":"rce","name":"<tag> & 'q'","severity":"critical","summary":"日本語\u2028\u2029\x08\x0c\n\r\t\"\\` + "\xff" + `","evidence":{"k":"<v>"}}`),
			CreatedAt: time.Unix(1700000000, 0).UTC(),
		}),
		{
			TrafficCount: 2, EvidenceVersion: 3, ReportEvidenceVersion: 1, ReportStale: true,
			TrafficBindings: []db.FindingTrafficBinding{{ID: 7, FindingID: 8, SnapshotID: "s1", Role: "poc"}},
			ID:              "11", FindingID: "8", VulnClass: "idor", Name: "Name", Severity: "medium", Status: "confirmed",
			Summary: "sum", Evidence: `{"a":1}`, Report: "# md", IntentID: "3", ParamID: "4",
			TaskID: "5", TaskDescription: "desc", SourceTaskID: "6", Inherited: true,
			Assets: []FindingAssetDTO{{ID: "9", Type: "endpoint", Label: "GET /a"}},
			TS:     "2026-01-01T00:00:00Z",
		},
	}
	for _, list := range [][]FindingDTO{nil, {}, dtos} {
		var want bytes.Buffer
		if err := json.NewEncoder(&want).Encode(list); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		writeFindingDTOsJSON(rec, 200, list)
		if rec.Body.String() != want.String() {
			t.Fatalf("writeFindingDTOsJSON mismatch for %d items:\n got: %s\nwant: %s", len(list), rec.Body.String(), want.String())
		}
	}
}

func FuzzFindingDTOJSONMatchesStdlib(f *testing.F) {
	f.Add(`{"vulnclass":"xss","name":"<a&b>","severity":"high","summary":"hi\u2028","evidence":{"a":1}}`)
	f.Add("{\"vulnclass\":\"x\",\"summary\":\"a\xffb\b\f\t\n\"}")
	f.Fuzz(func(t *testing.T, payload string) {
		n := &db.Node{ID: 42, Kind: db.KindFinding, Payload: []byte(payload), CreatedAt: time.Unix(1700000000, 0).UTC()}
		got := findingDTO(n)
		want := findingDTORef(n)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findingDTO mismatch for %q:\n got=%+v\nwant=%+v", payload, got, want)
		}
		var wantJSON bytes.Buffer
		_ = json.NewEncoder(&wantJSON).Encode([]FindingDTO{want})
		rec := httptest.NewRecorder()
		writeFindingDTOsJSON(rec, 200, []FindingDTO{got})
		if rec.Body.String() != wantJSON.String() {
			t.Fatalf("writeFindingDTOsJSON mismatch for %q:\n got=%s\nwant=%s", payload, rec.Body.String(), wantJSON.String())
		}
	})
}
