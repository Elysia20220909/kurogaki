package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// #250 Option A: SHA256SUMS includes SBOM files (sbom-go.json, sbom-web.cdx.json)
// alongside the 5 release ZIPs. Verify that parseSums resolves the target ZIP
// accurately and that tampering with an SBOM entry invalidates BOTH Ed25519 and
// ML-DSA-87 signatures.
func TestSumsWithSBOMEntriesVerifyAndRejectTampering(t *testing.T) {
	prevEd := releaseKeys
	prevPQ := releasePQKeys
	t.Cleanup(func() {
		releaseKeys = prevEd
		releasePQKeys = prevPQ
	})

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, pqPrivPEM, pqPubB64, err := GenerateReleasePQKey()
	if err != nil {
		t.Fatal(err)
	}
	releaseKeys = []string{base64.StdEncoding.EncodeToString(edPub)}
	releasePQKeys = []string{pqPubB64}

	zipSum := sha256.Sum256([]byte("zip-bytes"))
	goSbomSum := sha256.Sum256([]byte(`{"format":"liminwall-go-modules-v1"}`))
	webSbomSum := sha256.Sum256([]byte(`{"bomFormat":"CycloneDX"}`))

	rawSums := strings.Join([]string{
		hex.EncodeToString(zipSum[:]) + "  liminwall-1.2.3-linux-amd64.zip",
		hex.EncodeToString(goSbomSum[:]) + "  sbom-go.json",
		hex.EncodeToString(webSbomSum[:]) + "  sbom-web.cdx.json",
	}, "\n") + "\n"

	edSig := base64.StdEncoding.EncodeToString(ed25519.Sign(edPriv, []byte(rawSums)))
	pqSig, err := SignReleaseSumsPQ(pqPrivPEM, []byte(rawSums))
	if err != nil {
		t.Fatal(err)
	}

	if err := verifySums([]byte(rawSums), edSig); err != nil {
		t.Fatalf("Ed25519 verifySums failed on valid sums+SBOM: %v", err)
	}
	if err := verifySumsPQ([]byte(rawSums), pqSig); err != nil {
		t.Fatalf("ML-DSA-87 verifySumsPQ failed on valid sums+SBOM: %v", err)
	}

	parsed := parseSums(rawSums)
	if parsed["liminwall-1.2.3-linux-amd64.zip"] != hex.EncodeToString(zipSum[:]) {
		t.Fatalf("zip checksum mismatch: %v", parsed)
	}
	if parsed["sbom-go.json"] != hex.EncodeToString(goSbomSum[:]) || parsed["sbom-web.cdx.json"] != hex.EncodeToString(webSbomSum[:]) {
		t.Fatalf("SBOM entries missing from parseSums: %v", parsed)
	}

	// Tamper with one byte of the SBOM entry -> BOTH signatures MUST fail.
	tampered := strings.Replace(rawSums, "sbom-go.json", "sbom-go.jsoX", 1)
	if err := verifySums([]byte(tampered), edSig); err == nil {
		t.Fatal("Ed25519 verifySums accepted tampered SBOM entry")
	}
	if err := verifySumsPQ([]byte(tampered), pqSig); err == nil {
		t.Fatal("ML-DSA-87 verifySumsPQ accepted tampered SBOM entry")
	}
}
