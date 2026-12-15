package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPQCLIArchiveEncryptDecryptAndReleaseSignVerify(t *testing.T) {
	dir := t.TempDir()

	// 1. Archive HPKE keygen -> encrypt -> decrypt roundtrip
	prefix := filepath.Join(dir, "archive")
	if code := runPQ([]string{"keygen", "-suite", "mlkem1024-p384", "-out", prefix}); code != 0 {
		t.Fatalf("pq keygen exit=%d", code)
	}
	plainIn := filepath.Join(dir, "sample.tar.zst")
	want := bytes.Repeat([]byte("task-archive-payload-"), 600)
	if err := os.WriteFile(plainIn, want, 0o600); err != nil {
		t.Fatal(err)
	}
	encPath := filepath.Join(dir, "sample.tar.zst.pq")
	if code := runPQ([]string{"encrypt", "-pub", prefix + ".pub.pem", "-in", plainIn, "-out", encPath}); code != 0 {
		t.Fatalf("pq encrypt exit=%d", code)
	}
	decPath := filepath.Join(dir, "restored.tar.zst")
	if code := runPQ([]string{"decrypt", "-key", prefix + ".key.pem", "-in", encPath, "-out", decPath}); code != 0 {
		t.Fatalf("pq decrypt exit=%d", code)
	}
	got, err := os.ReadFile(decPath)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("decrypted content mismatch: err=%v len=%d want=%d", err, len(got), len(want))
	}

	// Tampered encrypted file must fail and leave no output file on disk.
	ct, _ := os.ReadFile(encPath)
	ct[len(ct)-1] ^= 0xFF
	badEnc := filepath.Join(dir, "bad.pq")
	if err := os.WriteFile(badEnc, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	badOut := filepath.Join(dir, "must-not-exist.tar.zst")
	if code := runPQ([]string{"decrypt", "-key", prefix + ".key.pem", "-in", badEnc, "-out", badOut}); code == 0 {
		t.Fatal("pq decrypt accepted tampered ciphertext")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatalf("failed pq decrypt left partial output file: %v", err)
	}

	// 2. Release ML-DSA-87 sign-keygen -> sign -> verify roundtrip
	sigPrefix := filepath.Join(dir, "rel")
	if code := runPQ([]string{"sign-keygen", "-out", sigPrefix}); code != 0 {
		t.Fatalf("pq sign-keygen exit=%d", code)
	}
	sumsPath := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sumsPath, []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  liminwall.zip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "SHA256SUMS.mldsa87.sig")
	if code := runPQ([]string{"sign", "-key", sigPrefix + ".key.pem", "-in", sumsPath, "-out", sigPath}); code != 0 {
		t.Fatalf("pq sign exit=%d", code)
	}
	if code := runPQ([]string{"verify", "-pub", sigPrefix + ".pub.pem", "-in", sumsPath, "-sig", sigPath}); code != 0 {
		t.Fatalf("pq verify exit=%d", code)
	}
}
