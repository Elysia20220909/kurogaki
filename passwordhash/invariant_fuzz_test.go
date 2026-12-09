package passwordhash

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/quick"

	"golang.org/x/crypto/bcrypt"
)

// Invariants H1/H2: parseArgon2id accepts only canonical encodings within parameter bounds.
func FuzzInvParseArgon2id(f *testing.F) {
	f.Add("$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")
	f.Add("$argon2id$v=19$m=65536,t=8,p=4$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA")
	f.Add("$argon2id$v=19$m=019456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$aGFzaGhhc2hoYXNoaGFzaA")
	f.Fuzz(func(t *testing.T, s string) {
		p, salt, tag, err := parseArgon2id(s)
		if err != nil {
			if !errors.Is(err, ErrUnusableHash) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if encodeArgon2id(p, salt, tag) != s {
			t.Fatalf("H1: %q re-encodes as %q", s, encodeArgon2id(p, salt, tag))
		}
		if p.threads < 1 || p.threads > maxThreads || p.time < 1 || p.time > maxTime ||
			p.memoryKiB < 8*uint32(p.threads) || p.memoryKiB > maxMemoryKiB ||
			len(salt) < minSaltBytes || len(salt) > maxSaltBytes ||
			len(tag) < minTagBytes || len(tag) > maxTagBytes || int(p.keyLen) != len(tag) {
			t.Fatalf("H2: %+v salt %d tag %d", p, len(salt), len(tag))
		}
	})
}

// Invariants V1-V3: Verify never panics, returns only nil/ErrUnusableHash/ErrBusy,
// satisfies ok => err==nil and needsRehash => ok, and rejects unknown prefixes as ErrUnusableHash.
func FuzzInvVerifyTotal(f *testing.F) {
	h, _ := bcrypt.GenerateFromPassword([]byte("password1"), 4)
	f.Add(string(h), "password1")
	f.Add(string(h)+"\n", "password1")
	f.Add(string(h[:59]), "password1")
	f.Add("$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "x")
	f.Add("$2z$04$"+strings.Repeat("a", 53), "x")
	f.Fuzz(func(t *testing.T, stored, pw string) {
		if len(stored) > 512 {
			return
		}
		ok, rehash, err := Verify(context.Background(), stored, pw)
		if err != nil && !errors.Is(err, ErrUnusableHash) && !errors.Is(err, ErrBusy) {
			t.Fatalf("V1: %v", err)
		}
		if ok && err != nil || rehash && !ok {
			t.Fatalf("V2: ok=%v rehash=%v err=%v", ok, rehash, err)
		}
		if !strings.HasPrefix(stored, argon2idPrefix) && !strings.HasPrefix(stored, bcryptPrefix) && !errors.Is(err, ErrUnusableHash) {
			t.Fatalf("V3: %q -> %v", stored, err)
		}
	})
}

// Invariants R1/R2: Verify(Hash(p), p) succeeds without rehash; any distinct password fails.
func TestInvRoundTrip(t *testing.T) {
	ctx := context.Background()
	err := quick.Check(func(p, q string) bool {
		if len(p) > 72 {
			p = p[:72]
		}
		h, err := Hash(ctx, p)
		if err != nil {
			return false
		}
		ok, rehash, err := Verify(ctx, h, p)
		if !ok || rehash || err != nil {
			return false
		}
		if q == p {
			q += "x"
		}
		ok, _, err = Verify(ctx, h, q)
		return !ok && err == nil
	}, &quick.Config{MaxCount: 4})
	if err != nil {
		t.Fatal(err)
	}
}

// Invariant (RFC 0007): legacy bcrypt binds the first 72 bytes and ignores trailing bytes past 60.
func TestInvBcryptReadsFirst72(t *testing.T) {
	pw := strings.Repeat("a", 72)
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, c := range []struct {
		stored, pw string
		want       bool
	}{
		{string(h), pw + "tail-beyond-72", true},
		{string(h) + "\n", pw, true},
		{string(h) + "garbage", pw, true},
		{string(h), pw[:71], false},
	} {
		ok, rehash, err := Verify(ctx, c.stored, c.pw)
		if ok != c.want || err != nil || ok && !rehash {
			t.Errorf("stored+%d pw len %d: ok=%v rehash=%v err=%v", len(c.stored)-60, len(c.pw), ok, rehash, err)
		}
	}
}
