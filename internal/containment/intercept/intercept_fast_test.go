package intercept

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
)

func referenceDigestInput(input []byte) string {
	var value any
	d := json.NewDecoder(bytes.NewReader(input))
	d.UseNumber()
	if d.Decode(&value) == nil {
		if canonical, err := json.Marshal(value); err == nil {
			input = canonical
		}
	}
	h := sha256.Sum256(input)
	return hex.EncodeToString(h[:])
}

func sameFormSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	g := slices.Clone(got)
	w := slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	return slices.Equal(g, w)
}

func TestFastJSONDigestAndFormsMatchStdlib(t *testing.T) {
	cases := []string{
		``,
		`{}`,
		`[]`,
		`""`,
		`"hello\nworld"`,
		`{"":1,"a":2}`,
		`{"b":1,"a":2}`,
		`{"a":1,"a":2}`,
		`{"a":1.00,"b":1e5,"c":-0}`,
		`{"command":"nmap && curl \"x\" <tag> > out\nline","timeout":120000}`,
		`{"command":"nmap \u0026\u0026 curl \u003ca\u003e","empty":""}`,
		`{"k\u003c":"v"}`,
		`{"nested":[{"x":"a\tb\rc\\d\"e"},{"y":[true,false,null,0,-42]}]}`,
		`{"unicode":"日本語\u2028\u2029"}`,
		`{"bad_utf8":"` + string([]byte{0xff, 0xfe}) + `"}`,
		`{"trailing_space":1} `,
		`not json at all`,
	}
	for _, rawStr := range cases {
		in := []byte(rawStr)
		if got, want := digestInput(in), referenceDigestInput(in); got != want {
			t.Fatalf("digestInput(%q) = %s, want %s", rawStr, got, want)
		}
		gotForms, pooled := inputFormsMatch(in)
		wantForms := inputForms(in)
		ok := sameFormSet(gotForms, wantForms)
		for _, bp := range pooled {
			putPooledBuf(bp)
		}
		if !ok {
			t.Fatalf("inputFormsMatch(%q) = %q, want %q", rawStr, gotForms, wantForms)
		}
	}
}

func TestRulesetPrefilterBenchSelectivity(t *testing.T) {
	rules := seededOnly(t)
	pf := compileRulesetPrefilter(rules)
	if !pf.validAC {
		t.Fatal("expected valid cross-rule Aho-Corasick prefilter for seeded ruleset")
	}
	for _, c := range []struct {
		name string
		v    map[string]any
		max  int
	}{
		{"smallBash", benchSmallBash, 1},
		{"write64K", benchWrite64K, 0},
		{"write64KWords", benchWrite64KWords, 0},
	} {
		raw, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		forms, pooled := inputFormsMatch(raw)
		in := newJudged(forms)
		in.formPooled = pooled
		mask := make([]uint64, pf.words)
		triggered := make([]bool, len(rules))
		for fi := range in.forms {
			for i := range mask {
				mask[i] = 0
			}
			evalACBatchDispatch(in.fold(fi), in.isASCII(fi), pf, mask)
			for ri, r := range rules {
				w := ri >> 6
				b := uint64(1) << uint(ri&63)
				if (mask[w]&b) != 0 && r.mayMatchExtraGroups(in, fi) {
					triggered[ri] = true
				}
			}
		}
		in.release()
		count := 0
		for _, hit := range triggered {
			if hit {
				count++
			}
		}
		if count > c.max {
			t.Errorf("%s triggered %d rules, want at most %d", c.name, count, c.max)
		}
	}
}

func FuzzFastCanonicalJSONMatchesStdlib(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":"hello\n\u0026world","c":[true,null,-9]}`))
	f.Add([]byte(`{"b":1,"a":2}`))
	f.Add([]byte(`{"x":"<>&\b\f\/"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if got, want := digestInput(raw), referenceDigestInput(raw); got != want {
			t.Fatalf("digestInput(%q) = %s, want %s", raw, got, want)
		}
		gotForms, pooled := inputFormsMatch(raw)
		wantForms := inputForms(raw)
		ok := sameFormSet(gotForms, wantForms)
		for _, bp := range pooled {
			putPooledBuf(bp)
		}
		if !ok {
			t.Fatalf("inputFormsMatch(%q) = %q, want %q", raw, gotForms, wantForms)
		}
	})
}
