package investigation

import (
	"encoding/json"
	"testing"
)

func TestLegacyKurogakiJSONCompat(t *testing.T) {
	t.Run("event falls back to known_kurogaki", func(t *testing.T) {
		var ev Event
		if err := json.Unmarshal([]byte(`{"id":"e1","known_kurogaki":true}`), &ev); err != nil {
			t.Fatal(err)
		}
		if !ev.KnownLiminwall {
			t.Fatalf("KnownLiminwall = false, want true")
		}
		var evExplicit Event
		if err := json.Unmarshal([]byte(`{"id":"e2","known_liminwall":false,"known_kurogaki":true}`), &evExplicit); err != nil {
			t.Fatal(err)
		}
		if evExplicit.KnownLiminwall {
			t.Fatalf("explicit known_liminwall=false must take precedence over legacy key")
		}
	})

	t.Run("stats falls back to known_kurogaki", func(t *testing.T) {
		var st Stats
		if err := json.Unmarshal([]byte(`{"total_rows":5,"known_kurogaki":3}`), &st); err != nil {
			t.Fatal(err)
		}
		if st.KnownLiminwall != 3 {
			t.Fatalf("Stats.KnownLiminwall = %d, want 3", st.KnownLiminwall)
		}
		var stExplicit Stats
		if err := json.Unmarshal([]byte(`{"known_liminwall":0,"known_kurogaki":3}`), &stExplicit); err != nil {
			t.Fatal(err)
		}
		if stExplicit.KnownLiminwall != 0 {
			t.Fatalf("explicit known_liminwall=0 must take precedence over legacy key")
		}
	})

	t.Run("timeline entry falls back to known_kurogaki", func(t *testing.T) {
		var entry TimelineEntry
		if err := json.Unmarshal([]byte(`{"event_id":"e1","known_kurogaki":true}`), &entry); err != nil {
			t.Fatal(err)
		}
		if !entry.KnownLiminwall {
			t.Fatalf("TimelineEntry.KnownLiminwall = false, want true")
		}
	})

	t.Run("analysis falls back to known_kurogaki_count and marshals new key", func(t *testing.T) {
		var an Analysis
		if err := json.Unmarshal([]byte(`{"observed_count":7,"known_kurogaki_count":4}`), &an); err != nil {
			t.Fatal(err)
		}
		if an.ObservedCount != 7 || an.KnownLiminwallCount != 4 {
			t.Fatalf("Analysis = %+v, want observed=7 known=4", an)
		}
		var anExplicit Analysis
		if err := json.Unmarshal([]byte(`{"known_liminwall_count":0,"known_kurogaki_count":4}`), &anExplicit); err != nil {
			t.Fatal(err)
		}
		if anExplicit.KnownLiminwallCount != 0 {
			t.Fatalf("explicit known_liminwall_count=0 must take precedence over legacy key")
		}
		var anCurrent Analysis
		if err := json.Unmarshal([]byte(`{"observed_count":9,"known_liminwall_count":5}`), &anCurrent); err != nil {
			t.Fatal(err)
		}
		if anCurrent.ObservedCount != 9 || anCurrent.KnownLiminwallCount != 5 {
			t.Fatalf("current Analysis = %+v, want observed=9 known=5", anCurrent)
		}
		raw, err := json.Marshal(an)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if got, ok := m["known_liminwall_count"].(float64); !ok || got != 4 {
			t.Fatalf("marshaled known_liminwall_count = %v, want 4", m["known_liminwall_count"])
		}
		if _, hasOld := m["known_kurogaki_count"]; hasOld {
			t.Fatalf("marshaled JSON unexpectedly contained legacy key")
		}
	})
}
