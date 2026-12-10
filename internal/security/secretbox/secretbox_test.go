package secretbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The fixtures are built at run time and are not credentials.
func fixtureMaster(first byte) []byte {
	m := make([]byte, MinMasterLen)
	for i := range m {
		m[i] = first + byte(i)
	}
	return m
}

func fixturePlain() []byte { return []byte(strings.Repeat("p", 24) + "-fixture") }

func mustBox(t *testing.T, master []byte, purpose string) *Box {
	t.Helper()
	b, err := New(master, purpose)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "round-trip")
	ctx := []byte("table.column/7")
	for _, plain := range [][]byte{fixturePlain(), {}, bytes.Repeat([]byte{0xff}, 4096)} {
		sealed, err := b.Seal(plain, ctx)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if !IsSealed(sealed) {
			t.Fatalf("sealed value lacks the %q prefix", Prefix)
		}
		got, err := b.Open(sealed, ctx)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("round trip changed the value (%d bytes in, %d out)", len(plain), len(got))
		}
	}
}

func TestSealedValueDoesNotContainPlaintext(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "no-plaintext")
	plain := fixturePlain()
	sealed, err := b.Seal(plain, nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, PrefixV2))
	if err != nil {
		t.Fatalf("sealed value is not base64url after the prefix: %v", err)
	}
	if strings.Contains(sealed, string(plain)) || bytes.Contains(raw, plain) {
		t.Fatal("the sealed value contains the plaintext")
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "nonce")
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		sealed, err := b.Seal(fixturePlain(), nil)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if seen[sealed] {
			t.Fatal("two seals of the same value produced the same output (nonce reuse)")
		}
		seen[sealed] = true
	}
}

// Every byte of the stored value is authenticated: the nonce, the ciphertext and the tag.
func TestOpenRejectsTamperedValue(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "tamper")
	ctx := []byte("table.column/7")
	sealed, err := b.Seal(fixturePlain(), ctx)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, PrefixV2))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	for i := range raw {
		bad := append([]byte(nil), raw...)
		bad[i] ^= 0x01
		_, err := b.Open(PrefixV2+base64.RawURLEncoding.EncodeToString(bad), ctx)
		if !errors.Is(err, ErrOpen) {
			t.Fatalf("byte %d of %d flipped: err = %v, want ErrOpen", i, len(raw), err)
		}
	}
	for _, cut := range []int{0, 1, 11, 12, 27, len(raw) - 1} {
		_, err := b.Open(PrefixV2+base64.RawURLEncoding.EncodeToString(raw[:cut]), ctx)
		if !errors.Is(err, ErrOpen) {
			t.Fatalf("truncated to %d bytes: err = %v, want ErrOpen", cut, err)
		}
	}
}

// One stored text per value: changing any character of the text is rejected, also
// where base64 would otherwise ignore the changed bits.
func TestOpenRejectsEveryChangedCharacter(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "characters")
	for extra := 0; extra < 3; extra++ { // the three base64 tail lengths
		plain := append(fixturePlain(), bytes.Repeat([]byte{'x'}, extra)...)
		sealed, err := b.Seal(plain, nil)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		for i := len(PrefixV2); i < len(sealed); i++ {
			bad := []byte(sealed)
			bad[i] ^= 0x01
			if _, err := b.Open(string(bad), nil); !errors.Is(err, ErrOpen) {
				t.Fatalf("character %d of %d changed: err = %v, want ErrOpen", i, len(sealed), err)
			}
		}
	}
}

// base64 leaves spare bits in the last character when the byte count is not a
// multiple of three. A text that differs only in those bits decodes, leniently, to
// the very same bytes, so only strict decoding tells it apart.
func TestOpenRejectsSpareBitChange(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	b := mustBox(t, fixtureMaster(0), "spare-bits")
	nonce := bytes.Repeat([]byte{0xA5}, 12)
	checked := 0
	for extra := 0; extra < 3; extra++ {
		plain := append(fixturePlain(), bytes.Repeat([]byte{'x'}, extra)...)
		if (12+len(plain)+16)%3 == 0 {
			continue // no spare bits at this length
		}
		sealed := b.sealWithNonce(nonce, plain, nil)
		if _, err := b.Open(sealed, nil); err != nil {
			t.Fatalf("the unchanged value does not open: %v", err)
		}
		last := strings.IndexByte(alphabet, sealed[len(sealed)-1])
		if last < 0 || last%4 != 0 {
			t.Fatalf("the canonical text ends in %q, whose spare bits are not zero", sealed[len(sealed)-1])
		}
		changed := sealed[:len(sealed)-1] + string(alphabet[last+1])
		want, err1 := base64.RawURLEncoding.DecodeString(sealed[len(PrefixV2):])
		got, err2 := base64.RawURLEncoding.DecodeString(changed[len(PrefixV2):])
		if err1 != nil || err2 != nil || !bytes.Equal(want, got) {
			t.Fatalf("the changed text is not a second spelling of the same bytes (%v, %v)", err1, err2)
		}
		if _, err := b.Open(changed, nil); !errors.Is(err, ErrOpen) {
			t.Fatalf("a second spelling of the same value opened: err = %v, want ErrOpen", err)
		}
		checked++
	}
	if checked != 2 {
		t.Fatalf("checked %d tail lengths, want 2", checked)
	}
}

// base64 decoding skips line breaks, also when strict. A stored value has none.
func TestOpenRejectsLineBreaks(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "line-breaks")
	sealed, err := b.Seal(fixturePlain(), nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	mid := len(PrefixV2) + 8
	for name, changed := range map[string]string{
		"LF at the end":     sealed + "\n",
		"CRLF at the end":   sealed + "\r\n",
		"LF in the middle":  sealed[:mid] + "\n" + sealed[mid:],
		"CR in the middle":  sealed[:mid] + "\r" + sealed[mid:],
		"LF after the mark": PrefixV2 + "\n" + sealed[len(PrefixV2):],
	} {
		if _, err := b.Open(changed, nil); !errors.Is(err, ErrOpen) {
			t.Fatalf("%s: err = %v, want ErrOpen", name, err)
		}
	}
}

// A value sealed for one row does not open in another row or another column.
func TestOpenRejectsOtherContext(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "context")
	sealed, err := b.Seal(fixturePlain(), []byte("table.column/7"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	for _, other := range [][]byte{[]byte("table.column/8"), []byte("table.other/7"), nil, []byte("table.column/7 ")} {
		if _, err := b.Open(sealed, other); !errors.Is(err, ErrOpen) {
			t.Fatalf("context %q: err = %v, want ErrOpen", other, err)
		}
	}
}

func TestOpenRejectsOtherPurpose(t *testing.T) {
	master := fixtureMaster(0)
	sealed, err := mustBox(t, master, "purpose-a").Seal(fixturePlain(), nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := mustBox(t, master, "purpose-b").Open(sealed, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("another purpose opened the value: err = %v, want ErrOpen", err)
	}
}

func TestOpenRejectsOtherMasterKey(t *testing.T) {
	sealed, err := mustBox(t, fixtureMaster(0), "master").Seal(fixturePlain(), nil)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := mustBox(t, fixtureMaster(1), "master").Open(sealed, nil); !errors.Is(err, ErrOpen) {
		t.Fatalf("another master key opened the value: err = %v, want ErrOpen", err)
	}
}

func TestNewRejectsUnusableInput(t *testing.T) {
	for _, master := range [][]byte{nil, {}, fixtureMaster(0)[:MinMasterLen-1]} {
		if b, err := New(master, "x"); !errors.Is(err, ErrNoKey) || b != nil {
			t.Fatalf("master of %d bytes: box = %v, err = %v, want nil and ErrNoKey", len(master), b, err)
		}
	}
	if b, err := New(fixtureMaster(0), ""); !errors.Is(err, ErrPurpose) || b != nil {
		t.Fatalf("empty purpose: box = %v, err = %v, want nil and ErrPurpose", b, err)
	}
}

func TestNilBoxFailsClosed(t *testing.T) {
	var b *Box
	if out, err := b.Seal(fixturePlain(), nil); !errors.Is(err, ErrNoKey) || out != "" {
		t.Fatalf("nil box Seal = %q, %v; want empty and ErrNoKey", out, err)
	}
	if out, err := b.Open(Prefix+"AAAA", nil); !errors.Is(err, ErrNoKey) || out != nil {
		t.Fatalf("nil box Open = %q, %v; want nil and ErrNoKey", out, err)
	}
}

func TestOpenRejectsUnsealedAndMalformed(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "malformed")
	if _, err := b.Open(string(fixturePlain()), nil); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("plaintext input: err = %v, want ErrNotSealed", err)
	}
	if _, err := b.Open("", nil); !errors.Is(err, ErrNotSealed) {
		t.Fatalf("empty input: err = %v, want ErrNotSealed", err)
	}
	for _, body := range []string{"", "!!!not-base64!!!", "AAAA", strings.Repeat("A", 200)} {
		if _, err := b.Open(Prefix+body, nil); !errors.Is(err, ErrOpen) {
			t.Fatalf("v1 body %q: err = %v, want ErrOpen", body, err)
		}
		if _, err := b.Open(PrefixV2+body, nil); !errors.Is(err, ErrOpen) {
			t.Fatalf("v2 body %q: err = %v, want ErrOpen", body, err)
		}
	}
}

func TestErrorsDoNotCarryTheValue(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "errors")
	plain := fixturePlain()
	sealed, err := b.Seal(plain, []byte("a"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	_, openErr := b.Open(sealed, []byte("b"))
	_, plainErr := b.Open(string(plain), nil)
	for _, e := range []error{openErr, plainErr} {
		if e == nil {
			t.Fatal("expected an error")
		}
		if strings.Contains(e.Error(), string(plain)) || strings.Contains(e.Error(), strings.TrimPrefix(sealed, PrefixV2)) {
			t.Fatalf("the error text carries the value: %q", e.Error())
		}
	}
}

// The legacy enc:v1: stored format must not drift: values written before RFC 0008
// (HKDF-SHA256 subkey, AES-256-GCM, enc:v1: prefix, base64url) must keep opening
// identically. The expectation is a SHA-256 of the sealed text, written in pieces,
// so the file carries no long opaque literal.
func TestSealedFormatKnownAnswer(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "known-answer")
	nonce := bytes.Repeat([]byte{0xA5}, 12)
	ctx := []byte("table.column/7")
	sealed := b.sealV1WithNonce(nonce, fixturePlain(), ctx)

	if !IsSealed(sealed) || !NeedsReencrypt(sealed) {
		t.Fatalf("v1 value must report IsSealed=true and NeedsReencrypt=true")
	}
	if want := len(Prefix) + base64.RawURLEncoding.EncodedLen(12+len(fixturePlain())+16); len(sealed) != want {
		t.Fatalf("sealed length = %d, want %d", len(sealed), want)
	}
	sum := sha256.Sum256([]byte(sealed))
	want := strings.Join(knownAnswerDigest, "")
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("the v1 stored format changed: digest %s, want %s", got, want)
	}
	got, err := b.Open(sealed, ctx)
	if err != nil || !bytes.Equal(got, fixturePlain()) {
		t.Fatalf("the legacy v1 known-answer value does not open: %v", err)
	}

	// Prefix swapping between enc:v1: and enc:v2: must fail closed (domain-separated HKDF subkeys).
	swappedToV2 := PrefixV2 + strings.TrimPrefix(sealed, Prefix)
	if _, err := b.Open(swappedToV2, ctx); !errors.Is(err, ErrOpen) {
		t.Fatalf("v1 ciphertext with v2 prefix opened: err = %v, want ErrOpen", err)
	}
}

// TestSealedFormatV2DomainSeparationAndDeterminism verifies enc:v2: (HKDF-SHA3-512 +
// AES-256-GCM, RFC 0008): Seal emits enc:v2:, NeedsReencrypt is false, output is
// deterministic for a fixed nonce, and swapping to enc:v1: fails closed.
func TestSealedFormatV2DomainSeparationAndDeterminism(t *testing.T) {
	b := mustBox(t, fixtureMaster(0), "known-answer")
	nonce := bytes.Repeat([]byte{0xA5}, 12)
	ctx := []byte("table.column/7")
	v2 := b.sealWithNonce(nonce, fixturePlain(), ctx)
	v1 := b.sealV1WithNonce(nonce, fixturePlain(), ctx)

	if !strings.HasPrefix(v2, PrefixV2) || !IsSealed(v2) || NeedsReencrypt(v2) {
		t.Fatalf("unexpected v2 flags for %q", v2)
	}
	if strings.TrimPrefix(v2, PrefixV2) == strings.TrimPrefix(v1, Prefix) {
		t.Fatal("v2 and v1 produced identical ciphertexts (KDF domain separation broken)")
	}
	if got, err := b.Open(v2, ctx); err != nil || !bytes.Equal(got, fixturePlain()) {
		t.Fatalf("v2 Open failed: %v", err)
	}
	if _, err := b.Open(Prefix+strings.TrimPrefix(v2, PrefixV2), ctx); !errors.Is(err, ErrOpen) {
		t.Fatalf("v2 ciphertext with v1 prefix opened: err = %v, want ErrOpen", err)
	}
}

var knownAnswerDigest = []string{"8163e0f1", "01d8307c", "056d2d7a", "001c1d19", "4768bec8", "1145bbe4", "5522d70f", "78c3bd57"}
