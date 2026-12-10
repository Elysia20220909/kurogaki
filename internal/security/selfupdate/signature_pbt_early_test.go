package selfupdate

import (
	"crypto/ed25519"
	"encoding/base64"
	"math/rand"
	"testing"
	"testing/quick"
)

// PR #70: verifySums Ed25519 signature invariants over arbitrary keysets, payloads,
// 1-byte payload mutations, 1-bit signature flips, wrong keys, bad base64, wrong
// lengths, and empty trusted key list.

func TestVerifySumsEd25519Property(t *testing.T) {
	prev := releaseKeys
	t.Cleanup(func() { releaseKeys = prev })

	cfg := &quick.Config{
		MaxCount: 250,
		Rand:     rand.New(rand.NewSource(7002)),
	}
	prop := func(seed int64, rawSums []byte, keyCount uint8, signerIdx uint8, mutateIdx uint16, mutateByte byte, bitIdx uint16) bool {
		if len(rawSums) == 0 {
			rawSums = []byte("a")
		}
		r := rand.New(rand.NewSource(seed))
		nKeys := 1 + int(keyCount%4)
		keys := make([]string, nKeys)
		privs := make([]ed25519.PrivateKey, nKeys)
		for i := range nKeys {
			pub, priv, err := ed25519.GenerateKey(r)
			if err != nil {
				return false
			}
			keys[i] = base64.StdEncoding.EncodeToString(pub)
			privs[i] = priv
		}
		releaseKeys = keys

		chosen := privs[int(signerIdx)%nKeys]
		sigRaw := ed25519.Sign(chosen, rawSums)
		sigB64 := base64.StdEncoding.EncodeToString(sigRaw)

		// 1. Valid signature from any trusted key must pass (including surrounding whitespace).
		if err := verifySums(rawSums, "  "+sigB64+"\n"); err != nil {
			t.Logf("valid signature rejected: %v", err)
			return false
		}

		// 2. Changing any single byte of sums must fail.
		tampered := append([]byte(nil), rawSums...)
		pos := int(mutateIdx) % len(tampered)
		delta := mutateByte
		if delta == 0 {
			delta = 1
		}
		tampered[pos] ^= delta
		if err := verifySums(tampered, sigB64); err == nil {
			t.Logf("1-byte mutated sums accepted at pos %d", pos)
			return false
		}

		// 3. Flipping any single bit of the 64-byte signature must fail.
		flipped := append([]byte(nil), sigRaw...)
		bit := int(bitIdx) % (len(flipped) * 8)
		flipped[bit/8] ^= 1 << uint(bit%8)
		if err := verifySums(rawSums, base64.StdEncoding.EncodeToString(flipped)); err == nil {
			t.Logf("1-bit flipped signature accepted at bit %d", bit)
			return false
		}

		// 4. Signature by an untrusted key must fail.
		_, otherPriv, err := ed25519.GenerateKey(r)
		if err != nil {
			return false
		}
		otherSig := base64.StdEncoding.EncodeToString(ed25519.Sign(otherPriv, rawSums))
		if err := verifySums(rawSums, otherSig); err == nil {
			t.Log("signature by untrusted key accepted")
			return false
		}

		// 5. Non-base64 input must fail.
		if err := verifySums(rawSums, "%%%invalid-base64%%%"); err == nil {
			t.Log("non-base64 signature accepted")
			return false
		}

		// 6. Valid base64 whose decoded length != 64 must fail.
		badLen := int(mutateIdx) % 128
		if badLen == ed25519.SignatureSize {
			badLen = ed25519.SignatureSize - 1
		}
		badBuf := make([]byte, badLen)
		r.Read(badBuf)
		if err := verifySums(rawSums, base64.StdEncoding.EncodeToString(badBuf)); err == nil {
			t.Logf("wrong-length signature (%d bytes) accepted", badLen)
			return false
		}

		// 7. Empty releaseKeys must refuse even a valid signature.
		releaseKeys = nil
		if err := verifySums(rawSums, sigB64); err == nil {
			t.Log("signature accepted when releaseKeys is empty")
			return false
		}
		return true
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatal(err)
	}
}
