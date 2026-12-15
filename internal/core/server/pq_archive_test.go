package server

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
)

func TestResolveArchivePQPublicKeyAndStreamEncrypt(t *testing.T) {
	pub, priv, err := pqarchive.GenerateKey(pqarchive.SuiteMLKEM1024P384)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := pqarchive.MarshalPublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Inline PEM from request body
	got, err := resolveArchivePQPublicKey(string(pubPEM))
	if err != nil || got.Suite != pqarchive.SuiteMLKEM1024P384 {
		t.Fatalf("inline PEM: got=%v err=%v", got, err)
	}

	// 2. File path via LIMINWALL_ARCHIVE_PQ_PUBKEY env var
	pubFile := filepath.Join(t.TempDir(), "recipient.pub.pem")
	if err := os.WriteFile(pubFile, pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(archivePQPubKeyVar, pubFile)
	got, err = resolveArchivePQPublicKey("")
	if err != nil || got.Suite != pqarchive.SuiteMLKEM1024P384 {
		t.Fatalf("env file PEM: got=%v err=%v", got, err)
	}

	// 3. Round-trip stream encrypt -> offline decrypt
	plain := []byte("cold-task-archive-stream-payload")
	var enc bytes.Buffer
	if err := pqarchive.EncryptStream(&enc, bytes.NewReader(plain), got, 0); err != nil {
		t.Fatal(err)
	}
	var dec bytes.Buffer
	if err := pqarchive.DecryptStream(&dec, bytes.NewReader(enc.Bytes()), priv); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec.Bytes(), plain) {
		t.Fatalf("decrypted mismatch: got %q want %q", dec.Bytes(), plain)
	}

	// 4. Reject invalid PEM
	if _, err := resolveArchivePQPublicKey("not-a-pem"); err == nil {
		t.Fatal("accepted invalid PEM")
	}
}
