package pqarchive

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestEncryptDecryptRoundTripAllSuitesAndSizes(t *testing.T) {
	for _, suite := range []Suite{SuiteMLKEM1024P384, SuiteMLKEM768X25519} {
		t.Run(suite.String(), func(t *testing.T) {
			pub, priv, err := GenerateKey(suite)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			pubPEM, err := MarshalPublicKeyPEM(pub)
			if err != nil {
				t.Fatalf("MarshalPublicKeyPEM: %v", err)
			}
			privPEM, err := MarshalPrivateKeyPEM(priv)
			if err != nil {
				t.Fatalf("MarshalPrivateKeyPEM: %v", err)
			}
			pub2, err := ParsePublicKeyPEM(pubPEM)
			if err != nil {
				t.Fatalf("ParsePublicKeyPEM: %v", err)
			}
			priv2, err := ParsePrivateKeyPEM(privPEM)
			if err != nil {
				t.Fatalf("ParsePrivateKeyPEM: %v", err)
			}

			// Test empty, small, exact chunk boundary, chunk+1, and multi-chunk payloads.
			const chunk = minChunkSize // 4 KiB
			for _, size := range []int{0, 1, 17, chunk - 1, chunk, chunk + 1, chunk*3 + 123} {
				plain := make([]byte, size)
				if _, err := rand.Read(plain); err != nil {
					t.Fatal(err)
				}
				var ct bytes.Buffer
				if err := EncryptStream(&ct, bytes.NewReader(plain), pub2, chunk); err != nil {
					t.Fatalf("size %d EncryptStream: %v", size, err)
				}
				var got bytes.Buffer
				if err := DecryptStream(&got, bytes.NewReader(ct.Bytes()), priv2); err != nil {
					t.Fatalf("size %d DecryptStream: %v", size, err)
				}
				if !bytes.Equal(got.Bytes(), plain) {
					t.Fatalf("size %d mismatch: got %d bytes", size, got.Len())
				}
			}
		})
	}
}

func TestDecryptRejectsWrongKeyTamperTruncationAndTrailingBytes(t *testing.T) {
	pub, priv, err := GenerateKey(SuiteMLKEM1024P384)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPriv, err := GenerateKey(SuiteMLKEM1024P384)
	if err != nil {
		t.Fatal(err)
	}
	_, otherSuitePriv, err := GenerateKey(SuiteMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}

	plain := bytes.Repeat([]byte("liminwall-evidence-block-0123456789abcdef"), 500) // > 4 chunks at 4 KiB
	var ctBuf bytes.Buffer
	if err := EncryptStream(&ctBuf, bytes.NewReader(plain), pub, minChunkSize); err != nil {
		t.Fatal(err)
	}
	ct := ctBuf.Bytes()

	// 1. Wrong private key (same suite)
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(ct), wrongPriv); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("wrong key: err = %v, want ErrDecryptFailed", err)
	}
	// 2. Wrong suite private key
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(ct), otherSuitePriv); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("other suite key: err = %v, want ErrDecryptFailed", err)
	}
	// 3. Bit flip in header, encapsulated key, and ciphertext body
	for _, pos := range []int{0, 8, 9, 12, 20, len(ct) / 2, len(ct) - 1} {
		bad := append([]byte(nil), ct...)
		bad[pos] ^= 0x01
		if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(bad), priv); err == nil {
			t.Fatalf("bit flip at offset %d was accepted", pos)
		}
	}
	// 4. Truncation before final chunk
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(ct[:len(ct)-1]), priv); err == nil {
		t.Fatal("truncated ciphertext was accepted")
	}
	// 5. Trailing garbage after final chunk
	withExtra := append(append([]byte(nil), ct...), 0x00)
	if err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(withExtra), priv); !errors.Is(err, ErrTrailingData) {
		t.Fatalf("trailing data: err = %v, want ErrTrailingData", err)
	}
}
