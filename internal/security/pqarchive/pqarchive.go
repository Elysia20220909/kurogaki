// Package pqarchive provides streaming hybrid post-quantum public-key encryption
// for Liminwall task archives and evidence bundles using Go 1.26's standard library
// RFC 9180 HPKE implementation (RFC 0008).
//
// Supported hybrid suites (zero external dependencies):
//   - mlkem1024-p384 (default, NIST Category 5): MLKEM1024-P384 + HKDF-SHA512 + AES-256-GCM
//   - mlkem768-x25519 (NIST Category 3):         MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM
//
// Wire format ("LIMWPQ01"):
//
//	header := magic[8] || version[1]=1 || suiteID[1] || chunkSize[4 BE] || encLen[2 BE] || enc[encLen]
//	chunk  := ctLen[4 BE] || flags[1] || aead_ct[ctLen]
//
// Each chunk is encrypted with the HPKE Sender context (which advances its
// per-message nonce monotonically) and binds AAD = header || chunkIndex[8 BE] || flags[1].
// Reordering, duplication, splicing, truncation before flags==1, and trailing bytes
// after flags==1 are all rejected fail-closed.
package pqarchive

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Suite identifies a supported hybrid post-quantum HPKE ciphersuite.
type Suite uint8

const (
	// SuiteMLKEM1024P384 uses MLKEM1024-P384 + HKDF-SHA512 + AES-256-GCM (NIST Category 5).
	SuiteMLKEM1024P384 Suite = 1
	// SuiteMLKEM768X25519 uses MLKEM768-X25519 + HKDF-SHA256 + AES-256-GCM (NIST Category 3).
	SuiteMLKEM768X25519 Suite = 2
)

const (
	// DefaultChunkSize is the default plaintext chunk size (64 KiB) for streaming encryption.
	DefaultChunkSize = 64 << 10
	minChunkSize     = 4 << 10
	maxChunkSize     = 16 << 20
	aeadOverhead     = 16

	formatVersion  = 1
	headerFixedLen = 8 + 1 + 1 + 4 + 2 // magic + version + suite + chunkSize + encLen
	chunkHeaderLen = 4 + 1             // ctLen + flags
	flagMore       = 0
	flagFinal      = 1

	pemTypePublic  = "LIMINWALL PQ ARCHIVE PUBLIC KEY"
	pemTypePrivate = "LIMINWALL PQ ARCHIVE PRIVATE KEY"
)

var (
	magicHeader = [8]byte{'K', 'U', 'R', 'O', 'P', 'Q', '0', '1'}
	hpkeInfo    = []byte("liminwall/pqarchive/v1")

	ErrUnsupportedSuite = errors.New("pqarchive: unsupported ciphersuite")
	ErrInvalidKey       = errors.New("pqarchive: invalid PEM key")
	ErrInvalidFormat    = errors.New("pqarchive: invalid encrypted archive header")
	ErrDecryptFailed    = errors.New("pqarchive: decryption or authentication failed")
	ErrTruncated        = errors.New("pqarchive: encrypted stream truncated before final chunk")
	ErrTrailingData     = errors.New("pqarchive: unexpected trailing bytes after final chunk")
)

// String returns the canonical CLI/PEM name for s.
func (s Suite) String() string {
	switch s {
	case SuiteMLKEM1024P384:
		return "mlkem1024-p384"
	case SuiteMLKEM768X25519:
		return "mlkem768-x25519"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

// ParseSuite parses a suite name ("mlkem1024-p384" or "mlkem768-x25519").
// An empty string selects the default SuiteMLKEM1024P384.
func ParseSuite(name string) (Suite, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "mlkem1024-p384":
		return SuiteMLKEM1024P384, nil
	case "mlkem768-x25519":
		return SuiteMLKEM768X25519, nil
	default:
		return 0, fmt.Errorf("%w: %q", ErrUnsupportedSuite, name)
	}
}

func (s Suite) primitives() (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	switch s {
	case SuiteMLKEM1024P384:
		return hpke.MLKEM1024P384(), hpke.HKDFSHA512(), hpke.AES256GCM(), nil
	case SuiteMLKEM768X25519:
		return hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM(), nil
	default:
		return nil, nil, nil, ErrUnsupportedSuite
	}
}

// PublicKey is a hybrid post-quantum recipient public key used to encrypt archives.
type PublicKey struct {
	Suite Suite
	key   hpke.PublicKey
}

// PrivateKey is a hybrid post-quantum recipient private key kept offline to decrypt archives.
type PrivateKey struct {
	Suite Suite
	key   hpke.PrivateKey
}

// GenerateKey generates a new hybrid post-quantum keypair for the given suite.
func GenerateKey(suite Suite) (*PublicKey, *PrivateKey, error) {
	kem, _, _, err := suite.primitives()
	if err != nil {
		return nil, nil, err
	}
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return &PublicKey{Suite: suite, key: priv.PublicKey()}, &PrivateKey{Suite: suite, key: priv}, nil
}

// MarshalPublicKeyPEM encodes pub as a PEM block carrying its suite header.
func MarshalPublicKeyPEM(pub *PublicKey) ([]byte, error) {
	if pub == nil || pub.key == nil {
		return nil, ErrInvalidKey
	}
	if _, _, _, err := pub.Suite.primitives(); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:    pemTypePublic,
		Headers: map[string]string{"Suite": pub.Suite.String()},
		Bytes:   pub.key.Bytes(),
	}), nil
}

// ParsePublicKeyPEM decodes a PEM-encoded hybrid post-quantum public key.
func ParsePublicKeyPEM(data []byte) (*PublicKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != pemTypePublic {
		return nil, ErrInvalidKey
	}
	suite, err := ParseSuite(blk.Headers["Suite"])
	if err != nil || blk.Headers["Suite"] == "" {
		return nil, ErrInvalidKey
	}
	kem, _, _, err := suite.primitives()
	if err != nil {
		return nil, err
	}
	k, err := kem.NewPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &PublicKey{Suite: suite, key: k}, nil
}

// MarshalPrivateKeyPEM encodes priv as a PEM block carrying its suite header.
func MarshalPrivateKeyPEM(priv *PrivateKey) ([]byte, error) {
	if priv == nil || priv.key == nil {
		return nil, ErrInvalidKey
	}
	if _, _, _, err := priv.Suite.primitives(); err != nil {
		return nil, err
	}
	raw, err := priv.key.Bytes()
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:    pemTypePrivate,
		Headers: map[string]string{"Suite": priv.Suite.String()},
		Bytes:   raw,
	}), nil
}

// ParsePrivateKeyPEM decodes a PEM-encoded hybrid post-quantum private key.
func ParsePrivateKeyPEM(data []byte) (*PrivateKey, error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != pemTypePrivate {
		return nil, ErrInvalidKey
	}
	suite, err := ParseSuite(blk.Headers["Suite"])
	if err != nil || blk.Headers["Suite"] == "" {
		return nil, ErrInvalidKey
	}
	kem, _, _, err := suite.primitives()
	if err != nil {
		return nil, err
	}
	k, err := kem.NewPrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &PrivateKey{Suite: suite, key: k}, nil
}

func stampChunkAAD(aad []byte, hdrLen int, index uint64, flags byte) {
	binary.BigEndian.PutUint64(aad[hdrLen:], index)
	aad[hdrLen+8] = flags
}

func makeChunkAAD(header []byte, index uint64, flags byte) []byte {
	aad := make([]byte, len(header)+9)
	copy(aad, header)
	stampChunkAAD(aad, len(header), index, flags)
	return aad
}

// EncryptStream encrypts all bytes from src to dst for recipient pub using chunked
// hybrid HPKE. Passing chunkSize <= 0 uses DefaultChunkSize.
func EncryptStream(dst io.Writer, src io.Reader, pub *PublicKey, chunkSize int) error {
	if pub == nil || pub.key == nil {
		return ErrInvalidKey
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < minChunkSize || chunkSize > maxChunkSize {
		return fmt.Errorf("pqarchive: chunk size %d out of range [%d, %d]", chunkSize, minChunkSize, maxChunkSize)
	}
	_, kdf, aead, err := pub.Suite.primitives()
	if err != nil {
		return err
	}
	enc, sender, err := hpke.NewSender(pub.key, kdf, aead, hpkeInfo)
	if err != nil {
		return err
	}
	if len(enc) > 0xffff {
		return ErrInvalidFormat
	}

	header := make([]byte, headerFixedLen+len(enc))
	copy(header[0:8], magicHeader[:])
	header[8] = formatVersion
	header[9] = byte(pub.Suite)
	binary.BigEndian.PutUint32(header[10:14], uint32(chunkSize))
	binary.BigEndian.PutUint16(header[14:16], uint16(len(enc)))
	copy(header[16:], enc)
	if _, err := dst.Write(header); err != nil {
		return err
	}

	// Read up to chunkSize+1 bytes so we know whether more plaintext follows
	// before sealing the current chunk (avoids a spurious trailing empty chunk).
	buf := make([]byte, chunkSize+1)
	aad := make([]byte, len(header)+9)
	copy(aad, header)
	var (
		pending    int
		chunkIndex uint64
		chunkHdr   [chunkHeaderLen]byte
		reachedEOF bool
	)
	for {
		for pending < len(buf) && !reachedEOF {
			n, rerr := src.Read(buf[pending:])
			pending += n
			if rerr == io.EOF {
				reachedEOF = true
				break
			}
			if rerr != nil {
				return rerr
			}
		}

		isFinal := reachedEOF && pending <= chunkSize
		plainLen := pending
		if plainLen > chunkSize {
			plainLen = chunkSize
		}
		var flags byte = flagMore
		if isFinal {
			flags = flagFinal
		}

		stampChunkAAD(aad, len(header), chunkIndex, flags)
		ct, err := sender.Seal(aad, buf[:plainLen])
		if err != nil {
			return err
		}
		binary.BigEndian.PutUint32(chunkHdr[0:4], uint32(len(ct)))
		chunkHdr[4] = flags
		if _, err := dst.Write(chunkHdr[:]); err != nil {
			return err
		}
		if _, err := dst.Write(ct); err != nil {
			return err
		}

		if isFinal {
			return nil
		}
		// Shift the 1 lookahead byte (if any) to the front for the next chunk.
		copy(buf, buf[plainLen:pending])
		pending -= plainLen
		chunkIndex++
	}
}

// DecryptStream decrypts and authenticates an LIMWPQ01 stream from src to dst
// using recipient priv. Callers writing to disk should write to a temporary file
// and rename only after DecryptStream returns nil so tampered/truncated streams
// never leave partial plaintext behind.
func DecryptStream(dst io.Writer, src io.Reader, priv *PrivateKey) error {
	if priv == nil || priv.key == nil {
		return ErrInvalidKey
	}
	var fixed [headerFixedLen]byte
	if _, err := io.ReadFull(src, fixed[:]); err != nil {
		return ErrInvalidFormat
	}
	if !bytes.Equal(fixed[0:8], magicHeader[:]) || fixed[8] != formatVersion {
		return ErrInvalidFormat
	}
	suite := Suite(fixed[9])
	if suite != priv.Suite {
		return ErrDecryptFailed
	}
	chunkSize := int(binary.BigEndian.Uint32(fixed[10:14]))
	if chunkSize < minChunkSize || chunkSize > maxChunkSize {
		return ErrInvalidFormat
	}
	encLen := int(binary.BigEndian.Uint16(fixed[14:16]))
	if encLen == 0 || encLen > 8192 {
		return ErrInvalidFormat
	}
	header := make([]byte, headerFixedLen+encLen)
	copy(header, fixed[:])
	if _, err := io.ReadFull(src, header[headerFixedLen:]); err != nil {
		return ErrInvalidFormat
	}

	_, kdf, aead, err := suite.primitives()
	if err != nil {
		return err
	}
	recipient, err := hpke.NewRecipient(header[headerFixedLen:], priv.key, kdf, aead, hpkeInfo)
	if err != nil {
		return ErrDecryptFailed
	}

	var (
		chunkHdr   [chunkHeaderLen]byte
		chunkIndex uint64
		maxCT      = chunkSize + aeadOverhead
	)
	ctBuf := make([]byte, maxCT)
	aad := make([]byte, len(header)+9)
	copy(aad, header)

	for {
		_, err := io.ReadFull(src, chunkHdr[:])
		if err == io.EOF {
			return ErrTruncated
		}
		if err != nil {
			return ErrTruncated
		}
		ctLen := int(binary.BigEndian.Uint32(chunkHdr[0:4]))
		flags := chunkHdr[4]
		if (flags != flagMore && flags != flagFinal) || ctLen < aeadOverhead || ctLen > maxCT {
			return ErrDecryptFailed
		}
		if _, err := io.ReadFull(src, ctBuf[:ctLen]); err != nil {
			return ErrTruncated
		}
		stampChunkAAD(aad, len(header), chunkIndex, flags)
		plain, err := recipient.Open(aad, ctBuf[:ctLen])
		if err != nil {
			return ErrDecryptFailed
		}
		if len(plain) > 0 {
			if _, err := dst.Write(plain); err != nil {
				return err
			}
		}
		if flags == flagFinal {
			var extra [1]byte
			n, rerr := src.Read(extra[:])
			if n > 0 || (rerr != nil && rerr != io.EOF) {
				return ErrTrailingData
			}
			return nil
		}
		chunkIndex++
	}
}
