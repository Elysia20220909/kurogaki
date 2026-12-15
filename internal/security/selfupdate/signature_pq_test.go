package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func TestHybridReleaseSignatureMLDSA87(t *testing.T) {
	prevEd := releaseKeys
	prevPQ := releasePQKeys
	t.Cleanup(func() {
		releaseKeys = prevEd
		releasePQKeys = prevPQ
	})

	// Generate two Ed25519 + two ML-DSA-87 keypairs (primary + backup rotation).
	edPub1, edPriv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqPubPEM1, pqPrivPEM1, pqPubB64_1, err := GenerateReleasePQKey()
	if err != nil {
		t.Fatal(err)
	}
	_, pqPrivPEM2, pqPubB64_2, err := GenerateReleasePQKey()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPQPrivPEM, _, err := GenerateReleasePQKey()
	if err != nil {
		t.Fatal(err)
	}

	releaseKeys = []string{
		base64.StdEncoding.EncodeToString(edPub1),
		base64.StdEncoding.EncodeToString(edPub2),
	}
	releasePQKeys = []string{pqPubB64_1, pqPubB64_2}

	payload := []byte("liminwall-binary-payload-v1")
	sum := sha256.Sum256(payload)
	sums := []byte(hex.EncodeToString(sum[:]) + "  liminwall-1.2.3-linux-amd64.zip\n")

	edSig := base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv1, sums))
	pqSig1, err := SignReleaseSumsPQ(pqPrivPEM1, sums)
	if err != nil {
		t.Fatalf("SignReleaseSumsPQ(1): %v", err)
	}
	pqSig2, err := SignReleaseSumsPQ(pqPrivPEM2, sums)
	if err != nil {
		t.Fatalf("SignReleaseSumsPQ(2): %v", err)
	}
	wrongPQSig, err := SignReleaseSumsPQ(wrongPQPrivPEM, sums)
	if err != nil {
		t.Fatalf("SignReleaseSumsPQ(wrong): %v", err)
	}

	// Standalone PEM verifier works and rejects tampered payload or signature.
	if err := VerifyReleaseSumsPQWithPEM(pqPubPEM1, sums, pqSig1); err != nil {
		t.Fatalf("VerifyReleaseSumsPQWithPEM valid: %v", err)
	}
	tamperedSums := append([]byte(nil), sums...)
	tamperedSums[0] ^= 0x01
	if err := VerifyReleaseSumsPQWithPEM(pqPubPEM1, tamperedSums, pqSig1); err == nil {
		t.Fatal("VerifyReleaseSumsPQWithPEM accepted 1-bit mutated payload")
	}

	// Both primary and backup PQ keys verify cleanly.
	if err := verifySumsPQ(sums, pqSig1); err != nil {
		t.Fatalf("verifySumsPQ primary: %v", err)
	}
	if err := verifySumsPQ(sums, pqSig2); err != nil {
		t.Fatalf("verifySumsPQ backup: %v", err)
	}

	// Wrong key, wrong context, truncated, or 1-bit flipped PQ signature must fail closed.
	if err := verifySumsPQ(sums, wrongPQSig); err == nil {
		t.Fatal("verifySumsPQ accepted signature from untrusted key")
	}
	rawSig, _ := base64.StdEncoding.DecodeString(pqSig1)
	rawSig[len(rawSig)/2] ^= 0x80
	if err := verifySumsPQ(sums, base64.StdEncoding.EncodeToString(rawSig)); err == nil {
		t.Fatal("verifySumsPQ accepted 1-bit flipped signature")
	}
	if err := verifySumsPQ(sums, base64.StdEncoding.EncodeToString(rawSig[:len(rawSig)-1])); err == nil {
		t.Fatal("verifySumsPQ accepted truncated signature")
	}

	// Signature made with wrong FIPS 204 context must be rejected.
	_, rawPriv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rawPub, _ := rawPriv.Public().(*mldsa87.PublicKey).MarshalBinary()
	releasePQKeys = append(releasePQKeys, base64.StdEncoding.EncodeToString(rawPub))
	wrongCtxSig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(rawPriv, sums, []byte("other-context"), true, wrongCtxSig); err != nil {
		t.Fatal(err)
	}
	if err := verifySumsPQ(sums, base64.StdEncoding.EncodeToString(wrongCtxSig)); err == nil {
		t.Fatal("verifySumsPQ accepted signature with mismatched FIPS 204 domain context")
	}

	// E2E fetchSums hybrid enforcement tests.
	const base = "https://github.com/Elysia20220909/liminwall/releases/download/v1.2.3/"
	makeClient := func(files map[string]string) *http.Client {
		return &http.Client{Transport: fetchSumsPBTRT(func(req *http.Request) (*http.Response, error) {
			body, ok := files[req.URL.String()]
			code := http.StatusOK
			if !ok {
				code = http.StatusNotFound
			}
			return &http.Response{
				StatusCode: code,
				Body:       io.NopCloser(strings.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		})}
	}

	// 1) Both valid Ed25519 + ML-DSA-87 -> accepted.
	relBoth := &Release{
		TagName: "v1.2.3",
		Assets: []Asset{
			{Name: sumsAsset, URL: base + sumsAsset},
			{Name: sigAsset, URL: base + sigAsset},
			{Name: pqSigAsset, URL: base + pqSigAsset},
		},
	}
	got, err := fetchSums(context.Background(), makeClient(map[string]string{
		base + sumsAsset:  string(sums),
		base + sigAsset:   edSig,
		base + pqSigAsset: pqSig1,
	}), relBoth)
	if err != nil || got["liminwall-1.2.3-linux-amd64.zip"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("fetchSums hybrid valid failed: got=%v err=%v", got, err)
	}

	// 2) Valid Ed25519 but MISSING ML-DSA-87 asset while releasePQKeys is pinned -> REJECTED.
	relNoPQ := &Release{
		TagName: "v1.2.3",
		Assets: []Asset{
			{Name: sumsAsset, URL: base + sumsAsset},
			{Name: sigAsset, URL: base + sigAsset},
		},
	}
	if _, err := fetchSums(context.Background(), makeClient(map[string]string{
		base + sumsAsset: string(sums),
		base + sigAsset:  edSig,
	}), relNoPQ); err == nil {
		t.Fatal("fetchSums accepted release missing ML-DSA-87 signature while releasePQKeys is pinned")
	}

	// 3) Valid Ed25519 + INVALID ML-DSA-87 -> REJECTED.
	if _, err := fetchSums(context.Background(), makeClient(map[string]string{
		base + sumsAsset:  string(sums),
		base + sigAsset:   edSig,
		base + pqSigAsset: wrongPQSig,
	}), relBoth); err == nil {
		t.Fatal("fetchSums accepted valid Ed25519 with invalid ML-DSA-87 signature")
	}

	// 4) INVALID Ed25519 + valid ML-DSA-87 -> REJECTED (true AND hybrid!).
	badEdSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	if _, err := fetchSums(context.Background(), makeClient(map[string]string{
		base + sumsAsset:  string(sums),
		base + sigAsset:   badEdSig,
		base + pqSigAsset: pqSig1,
	}), relBoth); err == nil {
		t.Fatal("fetchSums accepted invalid Ed25519 even when ML-DSA-87 was valid")
	}
}
