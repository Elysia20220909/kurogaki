package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Elysia20220909/liminwall/internal/security/pqarchive"
	"github.com/Elysia20220909/liminwall/internal/security/selfupdate"
)

// runPQ implements the `liminwall pq` CLI subcommands (RFC 0008):
//   - keygen      Generate an offline HPKE hybrid ML-KEM keypair for archive encryption
//   - encrypt     Encrypt a file/archive using a recipient HPKE hybrid ML-KEM public key
//   - decrypt     Decrypt an LIMWPQ01 archive using the offline private key (atomic rename on verify)
//   - sign-keygen Generate an offline FIPS 204 ML-DSA-87 keypair for hybrid release signing
//   - sign        Sign SHA256SUMS with an offline ML-DSA-87 private key
//   - verify      Verify a base64 ML-DSA-87 signature against a PEM public key
func runPQ(args []string) int {
	if len(args) == 0 {
		pqUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "keygen":
		return runPQKeygen(args[1:])
	case "encrypt":
		return runPQEncrypt(args[1:])
	case "decrypt":
		return runPQDecrypt(args[1:])
	case "sign-keygen":
		return runPQSignKeygen(args[1:])
	case "sign":
		return runPQSign(args[1:])
	case "verify":
		return runPQVerify(args[1:])
	default:
		pqUsage(os.Stderr)
		return 2
	}
}

func pqUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: liminwall pq <subcommand> [flags]")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  keygen       -out <prefix> [-suite mlkem1024-p384|mlkem768-x25519]")
	fmt.Fprintln(w, "  encrypt      -pub <pub.pem> -in <plain> -out <encrypted.pq>")
	fmt.Fprintln(w, "  decrypt      -key <key.pem> -in <encrypted.pq> -out <plain>")
	fmt.Fprintln(w, "  sign-keygen  -out <prefix>")
	fmt.Fprintln(w, "  sign         -key <mldsa87.key.pem> -in <SHA256SUMS> -out <SHA256SUMS.mldsa87.sig>")
	fmt.Fprintln(w, "  verify       -pub <mldsa87.pub.pem> -in <SHA256SUMS> -sig <SHA256SUMS.mldsa87.sig>")
}

func runPQKeygen(args []string) int {
	fs := flag.NewFlagSet("pq keygen", flag.ContinueOnError)
	out := fs.String("out", "", "output file prefix (writes <prefix>.pub.pem and <prefix>.key.pem)")
	suiteName := fs.String("suite", "mlkem1024-p384", "HPKE hybrid suite: mlkem1024-p384 or mlkem768-x25519")
	if err := fs.Parse(args); err != nil || *out == "" {
		return 2
	}
	suite, err := pqarchive.ParseSuite(*suiteName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq keygen: %v\n", err)
		return 1
	}
	pub, priv, err := pqarchive.GenerateKey(suite)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq keygen: %v\n", err)
		return 1
	}
	pubPEM, err := pqarchive.MarshalPublicKeyPEM(pub)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq keygen: %v\n", err)
		return 1
	}
	privPEM, err := pqarchive.MarshalPrivateKeyPEM(priv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq keygen: %v\n", err)
		return 1
	}
	pubPath := *out + ".pub.pem"
	privPath := *out + ".key.pem"
	if err := writeNewKeyPair(privPath, privPEM, pubPath, pubPEM); err != nil {
		fmt.Fprintf(os.Stderr, "pq keygen: %v\n", err)
		return 1
	}
	fmt.Printf("suite=%s pub=%s key=%s\n", suite, pubPath, privPath)
	return 0
}

func runPQEncrypt(args []string) int {
	fs := flag.NewFlagSet("pq encrypt", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "recipient public key PEM")
	inPath := fs.String("in", "", "input file to encrypt")
	outPath := fs.String("out", "", "output encrypted file (.pq)")
	if err := fs.Parse(args); err != nil || *pubPath == "" || *inPath == "" || *outPath == "" {
		return 2
	}
	pubData, err := os.ReadFile(*pubPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: read public key: %v\n", err)
		return 1
	}
	pub, err := pqarchive.ParsePublicKeyPEM(pubData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: %v\n", err)
		return 1
	}
	in, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: open input: %v\n", err)
		return 1
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(*outPath), ".liminwall-pq-enc-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: create output: %v\n", err)
		return 1
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := pqarchive.EncryptStream(tmp, in, pub, 0); err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: %v\n", err)
		return 1
	}
	if err := tmp.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: close output: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpName, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "pq encrypt: finalize output: %v\n", err)
		return 1
	}
	ok = true
	return 0
}

func runPQDecrypt(args []string) int {
	fs := flag.NewFlagSet("pq decrypt", flag.ContinueOnError)
	keyPath := fs.String("key", "", "recipient private key PEM")
	inPath := fs.String("in", "", "input encrypted file (.pq)")
	outPath := fs.String("out", "", "output plaintext file")
	if err := fs.Parse(args); err != nil || *keyPath == "" || *inPath == "" || *outPath == "" {
		return 2
	}
	keyData, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: read private key: %v\n", err)
		return 1
	}
	priv, err := pqarchive.ParsePrivateKeyPEM(keyData)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: %v\n", err)
		return 1
	}
	in, err := os.Open(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: open input: %v\n", err)
		return 1
	}
	defer in.Close()

	// Write to a sibling temp file and rename only after full authentication of the final chunk.
	tmp, err := os.CreateTemp(filepath.Dir(*outPath), ".liminwall-pq-dec-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: create temp output: %v\n", err)
		return 1
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := pqarchive.DecryptStream(tmp, in, priv); err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: %v\n", err)
		return 1
	}
	if err := tmp.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: close output: %v\n", err)
		return 1
	}
	if err := os.Rename(tmpName, *outPath); err != nil {
		fmt.Fprintf(os.Stderr, "pq decrypt: finalize output: %v\n", err)
		return 1
	}
	ok = true
	return 0
}

func runPQSignKeygen(args []string) int {
	fs := flag.NewFlagSet("pq sign-keygen", flag.ContinueOnError)
	out := fs.String("out", "", "output file prefix (writes <prefix>.pub.pem and <prefix>.key.pem)")
	if err := fs.Parse(args); err != nil || *out == "" {
		return 2
	}
	pubPEM, privPEM, pubB64, err := selfupdate.GenerateReleasePQKey()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq sign-keygen: %v\n", err)
		return 1
	}
	pubPath := *out + ".pub.pem"
	privPath := *out + ".key.pem"
	if err := writeNewKeyPair(privPath, privPEM, pubPath, pubPEM); err != nil {
		fmt.Fprintf(os.Stderr, "pq sign-keygen: %v\n", err)
		return 1
	}
	fmt.Printf("pub=%s key=%s\nreleasePQKeys_entry=%s\n", pubPath, privPath, pubB64)
	return 0
}

func runPQSign(args []string) int {
	fs := flag.NewFlagSet("pq sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "ML-DSA-87 private key PEM")
	inPath := fs.String("in", "", "input file (e.g. SHA256SUMS)")
	outPath := fs.String("out", "", "output base64 signature file (e.g. SHA256SUMS.mldsa87.sig)")
	if err := fs.Parse(args); err != nil || *keyPath == "" || *inPath == "" || *outPath == "" {
		return 2
	}
	privPEM, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq sign: read key: %v\n", err)
		return 1
	}
	sums, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq sign: read input: %v\n", err)
		return 1
	}
	sig, err := selfupdate.SignReleaseSumsPQ(privPEM, sums)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq sign: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*outPath, []byte(sig+"\n"), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "pq sign: write signature: %v\n", err)
		return 1
	}
	return 0
}

func runPQVerify(args []string) int {
	fs := flag.NewFlagSet("pq verify", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "ML-DSA-87 public key PEM")
	inPath := fs.String("in", "", "input file (e.g. SHA256SUMS)")
	sigPath := fs.String("sig", "", "base64 signature file (e.g. SHA256SUMS.mldsa87.sig)")
	if err := fs.Parse(args); err != nil || *pubPath == "" || *inPath == "" || *sigPath == "" {
		return 2
	}
	pubPEM, err := os.ReadFile(*pubPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq verify: read public key: %v\n", err)
		return 1
	}
	sums, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq verify: read input: %v\n", err)
		return 1
	}
	sig, err := os.ReadFile(*sigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pq verify: read signature: %v\n", err)
		return 1
	}
	if err := selfupdate.VerifyReleaseSumsPQWithPEM(pubPEM, sums, string(sig)); err != nil {
		fmt.Fprintf(os.Stderr, "pq verify: %v\n", err)
		return 1
	}
	return 0
}

// writeNewKeyPair writes a freshly generated key pair without replacing anything.
// Overwriting a private key makes every archive sealed to its public key permanently
// undecryptable, and a replaced release signing key no longer matches the pinned
// public keys, so an existing file at either path fails the call instead. Each file
// is created exclusively (O_EXCL), which also refuses a link planted at the path.
// On any failure, the files this call created are removed again, so a half-written
// pair is never left behind.
func writeNewKeyPair(privPath string, privPEM []byte, pubPath string, pubPEM []byte) error {
	for _, p := range []string{privPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists; refusing to overwrite an existing key (move it away first)", p)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := writeNewFile(privPath, privPEM, 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := writeNewFile(pubPath, pubPEM, 0o644); err != nil {
		_ = os.Remove(privPath)
		return fmt.Errorf("write public key: %w", err)
	}
	return nil
}

// writeNewFile creates path, which must not exist yet, and writes data to it. A file
// it created but could not finish is removed.
func writeNewFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return werr
	}
	return nil
}
