package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// 既存の秘密鍵を上書きすると、その公開鍵で暗号化したアーカイブは二度と開けない。
// keygen は、既にある鍵ファイルを書き換えずに失敗しなければならない。
func TestPQKeygenRefusesExistingPrivateKey(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "archive")
	old := []byte("existing private key\n")
	if err := os.WriteFile(prefix+".key.pem", old, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runPQ([]string{"keygen", "-out", prefix}); code == 0 {
		t.Fatal("pq keygen overwrote an existing private key")
	}
	if got, _ := os.ReadFile(prefix + ".key.pem"); !bytes.Equal(got, old) {
		t.Fatal("pq keygen changed the existing private key")
	}
	if _, err := os.Lstat(prefix + ".pub.pem"); !os.IsNotExist(err) {
		t.Fatalf("pq keygen wrote a public key that matches no kept private key: %v", err)
	}
}

// 公開鍵だけが残っている場合も、組にならない鍵を作らない。秘密鍵も書かない。
func TestPQKeygenRefusesExistingPublicKey(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "archive")
	old := []byte("existing public key\n")
	if err := os.WriteFile(prefix+".pub.pem", old, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runPQ([]string{"keygen", "-out", prefix}); code == 0 {
		t.Fatal("pq keygen overwrote an existing public key")
	}
	if got, _ := os.ReadFile(prefix + ".pub.pem"); !bytes.Equal(got, old) {
		t.Fatal("pq keygen changed the existing public key")
	}
	if _, err := os.Lstat(prefix + ".key.pem"); !os.IsNotExist(err) {
		t.Fatalf("pq keygen left a private key without its public key: %v", err)
	}
}

// リリース署名鍵を上書きすると、固定した公開鍵（releasePQKeys）と合わない署名を出してしまう。
func TestPQSignKeygenRefusesExistingPrivateKey(t *testing.T) {
	prefix := filepath.Join(t.TempDir(), "rel")
	old := []byte("existing release signing key\n")
	if err := os.WriteFile(prefix+".key.pem", old, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runPQ([]string{"sign-keygen", "-out", prefix}); code == 0 {
		t.Fatal("pq sign-keygen overwrote an existing private key")
	}
	if got, _ := os.ReadFile(prefix + ".key.pem"); !bytes.Equal(got, old) {
		t.Fatal("pq sign-keygen changed the existing private key")
	}
}
