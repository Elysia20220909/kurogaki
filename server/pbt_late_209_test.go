package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #209 (1): loadOrCreateJWTKeyWith. A read error other than ErrNotExist is an error and leaves
// the file byte-for-byte as it was. Content that was read is returned (trimmed) only when it is
// at least 32 characters, and nothing is written. Only when the file is missing are 32 characters
// from keyChars created, with O_EXCL (a file that appeared meanwhile is never overwritten).
func TestPBT209LoadOrCreateJWTKeyProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(209, 1))
	randBytes := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		return b
	}
	for iter := range 300 {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, jwtKeyFilename)
		var onDisk []byte
		if rng.IntN(2) == 0 {
			onDisk = randBytes(rng.IntN(80))
			if err := os.WriteFile(keyPath, onDisk, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		unchanged := func(what string) {
			t.Helper()
			got, err := os.ReadFile(keyPath)
			if onDisk == nil {
				if err == nil {
					t.Fatalf("iter %d %s: a key file was written: %q", iter, what, got)
				}
				return
			}
			if err != nil || !bytes.Equal(got, onDisk) {
				t.Fatalf("iter %d %s: the key file changed", iter, what)
			}
		}

		switch rng.IntN(3) {
		case 0: // read error other than ErrNotExist
			readErr := []error{fs.ErrPermission, io.ErrUnexpectedEOF, errors.New("i/o error"), fmt.Errorf("wrapped: %w", fs.ErrClosed)}[rng.IntN(4)]
			key, created, err := loadOrCreateJWTKeyWith(func(string) ([]byte, error) { return nil, readErr }, dir, dir)
			if err == nil || key != nil || created {
				t.Fatalf("iter %d: read error %v gave (%q, %v, %v)", iter, readErr, key, created, err)
			}
			unchanged("read error")
		case 1: // readable content
			content := append(append(bytes.Repeat([]byte(" \n\t"), rng.IntN(3)), []byte(strings.Repeat("k", rng.IntN(48)))...), bytes.Repeat([]byte("\r\n "), rng.IntN(3))...)
			key, created, err := loadOrCreateJWTKeyWith(func(string) ([]byte, error) { return content, nil }, dir, dir)
			trimmed := strings.TrimSpace(string(content))
			if len(trimmed) >= 32 {
				if err != nil || created || string(key) != trimmed {
					t.Fatalf("iter %d: content %q gave (%q, %v, %v)", iter, content, key, created, err)
				}
			} else if err == nil || key != nil {
				t.Fatalf("iter %d: short content %q was accepted: %q", iter, content, key)
			}
			unchanged("readable content")
		default: // missing file
			key, created, err := loadOrCreateJWTKeyWith(func(string) ([]byte, error) { return nil, fs.ErrNotExist }, dir, dir)
			if onDisk != nil {
				// The file appeared between the read and the create: O_EXCL refuses to overwrite it.
				if err == nil {
					t.Fatalf("iter %d: an existing file was replaced", iter)
				}
				unchanged("O_EXCL")
				continue
			}
			if err != nil || !created || len(key) != 64 {
				t.Fatalf("iter %d: create gave (%q, %v, %v)", iter, key, created, err)
			}
			for _, c := range key {
				if !strings.ContainsRune(keyChars, rune(c)) {
					t.Fatalf("iter %d: generated key has %q outside keyChars", iter, c)
				}
			}
			if got, _ := os.ReadFile(keyPath); !bytes.Equal(got, key) {
				t.Fatalf("iter %d: file holds %q, returned %q", iter, got, key)
			}
		}
	}
}
