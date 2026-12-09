package locale

import "testing"

func TestTReturnsJapanese(t *testing.T) {
	if got := T("日本語"); got != "日本語" {
		t.Fatalf("ja locale: got %q", got)
	}
}

func TestResolveAlwaysJapanese(t *testing.T) {
	for _, v := range []string{"", "fr", "zh", "ja", "ko", "KO"} {
		if resolve(v) != JA {
			t.Fatalf("resolve(%q) should be ja", v)
		}
	}
}

func TestSetForTestRestores(t *testing.T) {
	restore := SetForTest(JA)
	restore()
	if Current() != JA {
		t.Fatalf("current = %q, want ja", Current())
	}
}
