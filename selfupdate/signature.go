package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/Elysia20220909/kurogaki/locale"
)

// sigAsset は、SHA256SUMS に対する Ed25519 の署名（base64）である。
// scripts/sign-release.sh が、管理者の手元の秘密鍵で作ってリリースに置く。
const sigAsset = "SHA256SUMS.sig"

// pqSigAsset は、SHA256SUMS に対する NIST FIPS 204 ML-DSA-87 の署名（base64）である（RFC 0008）。
// releasePQKeys が 1 本以上設定されている場合、Ed25519 と ML-DSA-87 の両方が検証に合格しなければ
// アップデートを受け入れない（ハイブリッド二重検証・fail-closed）。
const pqSigAsset = "SHA256SUMS.mldsa87.sig"

// pqSigContext は FIPS 204 のドメイン分離コンテキスト文字列である。
var pqSigContext = []byte("kurogaki-release-v1")

// PEM block types for offline ML-DSA-87 release signing keys (kurogaki pq sign-keygen).
// Legacy "ARTEX ML-DSA-87 ..." headers are also accepted on decode so existing
// offline signing keys continue to work without re-keying.
const (
	pemTypeMLDSA87Public        = "KUROGAKI ML-DSA-87 PUBLIC KEY"
	pemTypeMLDSA87Private       = "KUROGAKI ML-DSA-87 PRIVATE KEY"
	legacyPEMTypeMLDSA87Public  = "ARTEX ML-DSA-87 PUBLIC KEY"
	legacyPEMTypeMLDSA87Private = "ARTEX ML-DSA-87 PRIVATE KEY"
)

func isMLDSA87PublicPEM(typ string) bool {
	return typ == pemTypeMLDSA87Public || typ == legacyPEMTypeMLDSA87Public
}

func isMLDSA87PrivatePEM(typ string) bool {
	return typ == pemTypeMLDSA87Private || typ == legacyPEMTypeMLDSA87Private
}

// releaseKeys は、配布物の署名を検証する公開鍵（base64 の Ed25519 公開鍵）である。
// どれか 1 本で検証できれば受け入れる。2 本目は、1 本目を失ったときの予備である。
//
// SHA256SUMS は zip と同じリリースに置かれるので、チェックサムの照合だけでは、
// リリースを書き換えられる者（リポジトリの書き込み権限、乗っ取られたアカウント）が
// 両方を差し替えるのを防げない。秘密鍵は GitHub に置かないので、署名はその外にある。
//
// 設定で変えられないようにしてある。更新元（Repo）と同じ理由である。
var releaseKeys = []string{
	"8n2r3qcklqC3JXAPITW4M8WYSEfaLMMdUbfl1b/DlX8=",
	"YqocfGSc1DbeapVcaco6GRjb6/uI4W3krCP52OKSArc=",
}

// releasePQKeys は、配布物の耐量子署名を検証する公開鍵（base64 の ML-DSA-87 公開鍵）である（RFC 0008）。
// 管理者がオフライン環境で `kurogaki pq sign-keygen` を実行して生成した公開鍵（base64）をここに
// ピン留めした時点から、SHA256SUMS.mldsa87.sig の検証が必須（Ed25519 との AND 条件）になる。
// 秘密鍵は GitHub にもバイナリにも一切置かない。
var releasePQKeys = []string{
	// Primary ML-DSA-87 public key (FIPS 204, pinned per RFC 0008).
	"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",
	// Backup ML-DSA-87 public key (FIPS 204, offline rotation backup).
	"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",
}

// verifySums は、sums が releaseKeys のどれかで署名されているかを確かめる。
func verifySums(sums []byte, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New(locale.T("署名の形式が正しくありません"))
	}
	for _, k := range releaseKeys {
		pub, err := base64.StdEncoding.DecodeString(k)
		if err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, sums, sig) {
			return nil
		}
	}
	return errors.New(locale.T("署名が一致しません(配布元が改ざんされた可能性があります)"))
}

// verifySumsPQ は、sums が releasePQKeys のいずれかの ML-DSA-87 鍵で署名されているかを確かめる（RFC 0008）。
func verifySumsPQ(sums []byte, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != mldsa87.SignatureSize {
		return errors.New(locale.T("耐量子署名（ML-DSA-87）の形式が正しくありません"))
	}
	for _, k := range releasePQKeys {
		rawPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
		if err != nil || len(rawPub) != mldsa87.PublicKeySize {
			continue
		}
		var pub mldsa87.PublicKey
		if err := pub.UnmarshalBinary(rawPub); err != nil {
			continue
		}
		if mldsa87.Verify(&pub, sums, pqSigContext, sig) {
			return nil
		}
	}
	return errors.New(locale.T("耐量子署名（ML-DSA-87）が一致しません(配布元が改ざんされた可能性があります)"))
}

// GenerateReleasePQKey creates a fresh offline FIPS 204 ML-DSA-87 keypair for
// hybrid release signing, returning PEM-encoded public/private keys and the
// base64 public key string suitable for pinning in releasePQKeys.
func GenerateReleasePQKey() (pubPEM, privPEM []byte, pubBase64 string, err error) {
	pub, priv, err := mldsa87.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, "", err
	}
	privRaw, err := priv.MarshalBinary()
	if err != nil {
		return nil, nil, "", err
	}
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Public, Bytes: pubRaw})
	privPEM = pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Private, Bytes: privRaw})
	return pubPEM, privPEM, base64.StdEncoding.EncodeToString(pubRaw), nil
}

// SignReleaseSumsPQ signs sums with a PEM-encoded ML-DSA-87 private key under
// the kurogaki release domain context, returning the standard base64 signature.
func SignReleaseSumsPQ(privPEM, sums []byte) (string, error) {
	blk, _ := pem.Decode(privPEM)
	if blk == nil || !isMLDSA87PrivatePEM(blk.Type) || len(blk.Bytes) != mldsa87.PrivateKeySize {
		return "", errors.New(locale.T("ML-DSA-87 秘密鍵の形式が正しくありません"))
	}
	var priv mldsa87.PrivateKey
	if err := priv.UnmarshalBinary(blk.Bytes); err != nil {
		return "", err
	}
	sig := make([]byte, mldsa87.SignatureSize)
	if err := mldsa87.SignTo(&priv, sums, pqSigContext, true, sig); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyReleaseSumsPQWithPEM verifies a base64 ML-DSA-87 signature against a
// PEM-encoded ML-DSA-87 public key (used by offline signing scripts and CLI).
func VerifyReleaseSumsPQWithPEM(pubPEM, sums []byte, sigB64 string) error {
	blk, _ := pem.Decode(pubPEM)
	if blk == nil || !isMLDSA87PublicPEM(blk.Type) || len(blk.Bytes) != mldsa87.PublicKeySize {
		return errors.New(locale.T("ML-DSA-87 公開鍵の形式が正しくありません"))
	}
	var pub mldsa87.PublicKey
	if err := pub.UnmarshalBinary(blk.Bytes); err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != mldsa87.SignatureSize {
		return errors.New(locale.T("耐量子署名（ML-DSA-87）の形式が正しくありません"))
	}
	if !mldsa87.Verify(&pub, sums, pqSigContext, sig) {
		return errors.New(locale.T("耐量子署名（ML-DSA-87）が一致しません(配布元が改ざんされた可能性があります)"))
	}
	return nil
}
