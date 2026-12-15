package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const testSums = "0000000000000000000000000000000000000000000000000000000000000001  liminwall-1.2.3-linux-amd64.zip\n"

// signedRelease は、SHA256SUMS と（sig が空でなければ）SHA256SUMS.sig を持つリリースと、
// その中身を返す偽のクライアントを作る。GitHub には接続しない。
func signedRelease(sums, sig string) (*Release, *http.Client) {
	const base = "https://github.com/" + Repo + "/releases/download/v1.2.3/"
	files := map[string]string{base + sumsAsset: sums}
	rel := &Release{TagName: "v1.2.3", Assets: []Asset{{Name: sumsAsset, URL: base + sumsAsset}}}
	if sig != "" {
		files[base+sigAsset] = sig
		rel.Assets = append(rel.Assets, Asset{Name: sigAsset, URL: base + sigAsset})
	}
	client := &http.Client{Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
		body, ok := files[r.URL.String()]
		status := http.StatusOK
		if !ok {
			status = http.StatusNotFound
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	return rel, client
}

// trustTestKey は、このテストの間だけ、新しく作った鍵を配布物の署名鍵にする。
func trustTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prev := releaseKeys
	prevPQ := releasePQKeys
	releaseKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	releasePQKeys = nil
	t.Cleanup(func() {
		releaseKeys = prev
		releasePQKeys = prevPQ
	})
	return priv
}

func sign(priv ed25519.PrivateKey, msg string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg)))
}

func TestFetchSumsAcceptsSignedChecksums(t *testing.T) {
	priv := trustTestKey(t)
	rel, client := signedRelease(testSums, sign(priv, testSums)+"\n")
	sums, err := fetchSums(context.Background(), client, rel)
	if err != nil {
		t.Fatalf("a correctly signed SHA256SUMS must be accepted: %v", err)
	}
	if len(sums) != 1 {
		t.Errorf("sums = %v, want the one entry", sums)
	}
}

// 配布元を書き換えられる攻撃者は zip と SHA256SUMS を両方差し替えられる。
// 署名が合わないかぎり、どの形でも更新を拒否する。
func TestFetchSumsRejectsUnsignedOrTamperedChecksums(t *testing.T) {
	priv := trustTestKey(t)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	tampered := strings.Replace(testSums, "1  liminwall", "2  liminwall", 1)

	for name, c := range map[string]struct{ sums, sig string }{
		"no signature asset":       {testSums, ""},
		"checksums changed":        {tampered, sign(priv, testSums)},
		"signed by another key":    {testSums, sign(otherPriv, testSums)},
		"signature is not base64":  {testSums, "not a signature"},
		"signature has wrong size": {testSums, base64.StdEncoding.EncodeToString([]byte("short"))},
	} {
		rel, client := signedRelease(c.sums, c.sig)
		if _, err := fetchSums(context.Background(), client, rel); err == nil {
			t.Errorf("%s: fetchSums accepted the checksums", name)
		}
	}
}

// 鍵を 1 本も埋め込んでいないビルドは、どの配布物も受け入れない。
func TestFetchSumsRejectsWhenNoKeyIsTrusted(t *testing.T) {
	priv := trustTestKey(t)
	releaseKeys = nil
	rel, client := signedRelease(testSums, sign(priv, testSums))
	if _, err := fetchSums(context.Background(), client, rel); err == nil {
		t.Error("with no trusted key, fetchSums accepted the checksums")
	}
}

// 埋め込んだ公開鍵は、どれも Ed25519 の公開鍵として読める。
func TestEmbeddedReleaseKeysAreValid(t *testing.T) {
	if len(releaseKeys) == 0 {
		t.Fatal("no release key is embedded; one-click update would refuse every release")
	}
	for _, k := range releaseKeys {
		if raw, err := base64.StdEncoding.DecodeString(k); err != nil || len(raw) != ed25519.PublicKeySize {
			t.Errorf("release key %q is not a base64 Ed25519 public key", k)
		}
	}
}

// 埋め込んだ ML-DSA-87 公開鍵は、どれも FIPS 204 の公開鍵として読める（RFC 0008）。
func TestEmbeddedReleasePQKeysAreValid(t *testing.T) {
	if len(releasePQKeys) < 2 {
		t.Fatalf("releasePQKeys has %d entries, want at least 2 (primary + backup)", len(releasePQKeys))
	}
	for i, k := range releasePQKeys {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
		if err != nil || len(raw) != mldsa87.PublicKeySize {
			t.Fatalf("releasePQKeys[%d] is not a base64 ML-DSA-87 public key (len=%d, err=%v)", i, len(raw), err)
		}
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(raw); err != nil {
			t.Fatalf("releasePQKeys[%d] UnmarshalBinary failed: %v", i, err)
		}
	}
}

// Liminwall のリリース署名鍵は派生元の ARTEX 鍵と完全に分離されており、主鍵・予備鍵が重複しないこと。
func TestEmbeddedReleaseKeysAreDedicatedToLiminwall(t *testing.T) {
	legacyEd25519 := map[string]bool{
		"8n2r3qcklqC3JXAPITW4M8WYSEfaLMMdUbfl1b/DlX8=": true,
		"YqocfGSc1DbeapVcaco6GRjb6/uI4W3krCP52OKSArc=": true,
	}
	legacyPQSHA256 := map[string]bool{
		"9a6b0dd956718ce4fc15db59504c64b22843ff7f3bd02798b38235f65a5f66a0": true,
		"f4f29af1c2d1fd1161f62e09aad2bac704e35a659d16257d1fc2646dc6fd1119": true,
	}

	if len(releaseKeys) < 2 {
		t.Fatalf("releaseKeys has %d entries, want at least 2 (primary + backup)", len(releaseKeys))
	}
	seenEd := make(map[string]bool, len(releaseKeys))
	for i, k := range releaseKeys {
		trimmed := strings.TrimSpace(k)
		if legacyEd25519[trimmed] {
			t.Errorf("releaseKeys[%d] reuses a legacy ARTEX Ed25519 public key", i)
		}
		if seenEd[trimmed] {
			t.Errorf("releaseKeys[%d] duplicates another Ed25519 key", i)
		}
		seenEd[trimmed] = true
	}

	if len(releasePQKeys) < 2 {
		t.Fatalf("releasePQKeys has %d entries, want at least 2 (primary + backup)", len(releasePQKeys))
	}
	seenPQ := make(map[string]bool, len(releasePQKeys))
	for i, k := range releasePQKeys {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
		if err != nil {
			t.Fatalf("releasePQKeys[%d] decode failed: %v", i, err)
		}
		sum := sha256.Sum256(raw)
		fp := hex.EncodeToString(sum[:])
		if legacyPQSHA256[fp] {
			t.Errorf("releasePQKeys[%d] reuses a legacy ARTEX ML-DSA-87 public key (sha256=%s)", i, fp)
		}
		if seenPQ[fp] {
			t.Errorf("releasePQKeys[%d] duplicates another ML-DSA-87 key (sha256=%s)", i, fp)
		}
		seenPQ[fp] = true
	}
}

// scripts/release/sign-release.sh は openssl で署名する。その署名を、この検証が受け入れること。
func TestOpenSSLSignatureVerifies(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl unavailable")
	}
	dir := t.TempDir()
	key, sums := filepath.Join(dir, "key.pem"), filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(sums, []byte(testSums), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command("openssl", args...).Output()
		if err != nil {
			t.Skipf("openssl %v: %v", args, err)
		}
		return out
	}
	run("genpkey", "-algorithm", "ed25519", "-out", key)
	der := run("pkey", "-in", key, "-pubout", "-outform", "DER")
	sig := run("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", sums)

	prev := releaseKeys
	prevPQ := releasePQKeys
	// Ed25519 の公開鍵の DER は、末尾の 32 バイトが鍵そのものである。
	releaseKeys = []string{base64.StdEncoding.EncodeToString(der[len(der)-ed25519.PublicKeySize:])}
	releasePQKeys = nil
	t.Cleanup(func() {
		releaseKeys = prev
		releasePQKeys = prevPQ
	})

	rel, client := signedRelease(testSums, base64.StdEncoding.EncodeToString(sig))
	if _, err := fetchSums(context.Background(), client, rel); err != nil {
		t.Errorf("a signature made by openssl must verify: %v", err)
	}
}

// release.yml は下書きまでを作り（公開は署名の後）、main に無いコミットのタグを拒否する。
func TestReleaseWorkflowDraftsAndRequiresMain(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"--draft", `git merge-base --is-ancestor "$GITHUB_SHA" FETCH_HEAD`} {
		if !strings.Contains(string(workflow), needle) {
			t.Errorf("release.yml に %q がありません", needle)
		}
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "release", "sign-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), sigAsset) || !strings.Contains(string(script), pqSigAsset) || !strings.Contains(string(script), "--draft=false") {
		t.Error("scripts/release/sign-release.sh がハイブリッド署名（Ed25519 + ML-DSA-87）を付けて公開する手順になっていません")
	}
}

func TestSignAndVerifyPQAcceptsCurrentAndLegacyPEM(t *testing.T) {
	pubPEM, privPEM, _, err := GenerateReleasePQKey()
	if err != nil {
		t.Fatalf("GenerateReleasePQKey: %v", err)
	}
	if !bytes.Contains(pubPEM, []byte(pemTypeMLDSA87Public)) || !bytes.Contains(privPEM, []byte(pemTypeMLDSA87Private)) {
		t.Fatalf("generated keys must use LIMINWALL ML-DSA-87 PEM headers")
	}

	sums := []byte(testSums)
	sig, err := SignReleaseSumsPQ(privPEM, sums)
	if err != nil {
		t.Fatalf("SignReleaseSumsPQ (current PEM): %v", err)
	}
	if err := VerifyReleaseSumsPQWithPEM(pubPEM, sums, sig); err != nil {
		t.Fatalf("VerifyReleaseSumsPQWithPEM (current PEM): %v", err)
	}

	for _, leg := range []struct {
		name, pub, priv string
	}{
		{"kurogaki", legacyKurogakiPEMTypeMLDSA87Public, legacyKurogakiPEMTypeMLDSA87Private},
		{"artex", legacyPEMTypeMLDSA87Public, legacyPEMTypeMLDSA87Private},
	} {
		legacyPriv := bytes.ReplaceAll(privPEM, []byte(pemTypeMLDSA87Private), []byte(leg.priv))
		legacyPub := bytes.ReplaceAll(pubPEM, []byte(pemTypeMLDSA87Public), []byte(leg.pub))
		legacySig, err := SignReleaseSumsPQ(legacyPriv, sums)
		if err != nil {
			t.Fatalf("SignReleaseSumsPQ (legacy %s PEM): %v", leg.name, err)
		}
		if err := VerifyReleaseSumsPQWithPEM(legacyPub, sums, legacySig); err != nil {
			t.Fatalf("VerifyReleaseSumsPQWithPEM (legacy %s PEM): %v", leg.name, err)
		}
		if err := VerifyReleaseSumsPQWithPEM(pubPEM, sums, legacySig); err != nil {
			t.Fatalf("VerifyReleaseSumsPQWithPEM (cross current pub / legacy %s sig): %v", leg.name, err)
		}
	}

	unknownPriv := bytes.ReplaceAll(privPEM, []byte(pemTypeMLDSA87Private), []byte("UNKNOWN ML-DSA-87 PRIVATE KEY"))
	if _, err := SignReleaseSumsPQ(unknownPriv, sums); err == nil {
		t.Fatal("unknown private PEM header must be rejected")
	}
	unknownPub := bytes.ReplaceAll(pubPEM, []byte(pemTypeMLDSA87Public), []byte("UNKNOWN ML-DSA-87 PUBLIC KEY"))
	if err := VerifyReleaseSumsPQWithPEM(unknownPub, sums, sig); err == nil {
		t.Fatal("unknown public PEM header must be rejected")
	}
}
