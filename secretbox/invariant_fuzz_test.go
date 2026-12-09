package secretbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func fuzzMaster(seed []byte) []byte {
	m := make([]byte, MinMasterLen)
	copy(m, seed)
	return append(m, seed...)
}

// Invariants S1/S2: Open(Seal(p, c), c) == p; stored text is canonical one-line strict base64;
// opening under any distinct context fails with ErrOpen.
func FuzzInvRoundTripAndBinding(f *testing.F) {
	f.Add([]byte("k"), "llm-profile-api-key", []byte("sk-abc"), []byte("llm_profiles.api_key/1"), []byte("x"))
	f.Add([]byte{}, "p", []byte{}, []byte{}, []byte{0})
	f.Fuzz(func(t *testing.T, seed []byte, purpose string, plain, ctx, ctx2 []byte) {
		if purpose == "" {
			return
		}
		b, err := New(fuzzMaster(seed), purpose)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		s, err := b.Seal(plain, ctx)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if !IsSealed(s) || strings.ContainsAny(s, "\r\n") {
			t.Fatalf("not a sealed one-line text: %q", s)
		}
		got, err := b.Open(s, ctx)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip: %v %q != %q", err, got, plain)
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(s[len(PrefixV2):])
		if err != nil || PrefixV2+base64.RawURLEncoding.EncodeToString(raw) != s {
			t.Fatalf("not canonical")
		}
		if !bytes.Equal(ctx, ctx2) {
			if _, err := b.Open(s, ctx2); !errors.Is(err, ErrOpen) {
				t.Fatalf("opened under another context: %v", err)
			}
		}
	})
}

// Invariant S4: only the exact sealed spelling opens; Open never panics;
// errors are ErrOpen or ErrNotSealed and never echo the input text.
func FuzzInvOpenOnlyTheSealedText(f *testing.F) {
	f.Add(0, "", "")
	f.Add(7, "A", "")
	f.Add(10, "\n", "x")
	f.Fuzz(func(t *testing.T, cut int, insert, tail string) {
		b, _ := New(bytes.Repeat([]byte("m"), 32), "p")
		s, _ := b.Seal([]byte("secret-value-123"), []byte("ctx"))
		if cut < 0 {
			cut = -cut
		}
		cut %= len(s) + 1
		mut := s[:cut] + insert + tail
		if cut < len(s) && len(insert) > 0 {
			mut = s[:cut] + insert + s[cut:] + tail
		}
		got, err := b.Open(mut, []byte("ctx"))
		if err == nil {
			if mut != s {
				t.Fatalf("a different text %q opened (orig %q) to %q", mut, s, got)
			}
			return
		}
		if !errors.Is(err, ErrOpen) && !errors.Is(err, ErrNotSealed) {
			t.Fatalf("unexpected error kind: %v", err)
		}
		if len(mut) >= 8 && strings.Contains(err.Error(), mut) {
			t.Fatalf("error carries the input")
		}
	})
}

// Invariant S3: values sealed under one purpose never open under a different purpose of the same master key.
func FuzzInvPurposeSeparation(f *testing.F) {
	f.Add([]byte("k"), "setting-secret", "notification-channel-config", []byte("v"))
	f.Fuzz(func(t *testing.T, seed []byte, p1, p2 string, plain []byte) {
		if p1 == "" || p2 == "" || p1 == p2 {
			return
		}
		m := fuzzMaster(seed)
		b1, _ := New(m, p1)
		b2, _ := New(m, p2)
		s, _ := b1.Seal(plain, nil)
		if _, err := b2.Open(s, nil); !errors.Is(err, ErrOpen) {
			t.Fatalf("purpose %q opened %q's value: %v", p2, p1, err)
		}
	})
}
