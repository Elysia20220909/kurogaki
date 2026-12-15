package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// sigAsset は、SHA256SUMS に対する Ed25519 の署名（base64）である。
// scripts/release/sign-release.sh が、管理者の手元の秘密鍵で作ってリリースに置く。
const sigAsset = "SHA256SUMS.sig"

// pqSigAsset は、SHA256SUMS に対する NIST FIPS 204 ML-DSA-87 の署名（base64）である（RFC 0008）。
// releasePQKeys が 1 本以上設定されている場合、Ed25519 と ML-DSA-87 の両方が検証に合格しなければ
// アップデートを受け入れない（ハイブリッド二重検証・fail-closed）。
const pqSigAsset = "SHA256SUMS.mldsa87.sig"

// pqSigContext は FIPS 204 のドメイン分離コンテキスト文字列である。
var pqSigContext = []byte("liminwall-release-v1")

// PEM block types for offline ML-DSA-87 release signing keys (liminwall pq sign-keygen).
// Legacy "KUROGAKI ML-DSA-87 ..." and "ARTEX ML-DSA-87 ..." headers are also accepted
// on decode so existing offline signing keys continue to work without re-keying.
const (
	pemTypeMLDSA87Public                = "LIMINWALL ML-DSA-87 PUBLIC KEY"
	pemTypeMLDSA87Private               = "LIMINWALL ML-DSA-87 PRIVATE KEY"
	legacyKurogakiPEMTypeMLDSA87Public  = "KUROGAKI ML-DSA-87 PUBLIC KEY"
	legacyKurogakiPEMTypeMLDSA87Private = "KUROGAKI ML-DSA-87 PRIVATE KEY"
	legacyPEMTypeMLDSA87Public          = "ARTEX ML-DSA-87 PUBLIC KEY"
	legacyPEMTypeMLDSA87Private         = "ARTEX ML-DSA-87 PRIVATE KEY"
)

func isMLDSA87PublicPEM(typ string) bool {
	return typ == pemTypeMLDSA87Public || typ == legacyKurogakiPEMTypeMLDSA87Public || typ == legacyPEMTypeMLDSA87Public
}

func isMLDSA87PrivatePEM(typ string) bool {
	return typ == pemTypeMLDSA87Private || typ == legacyKurogakiPEMTypeMLDSA87Private || typ == legacyPEMTypeMLDSA87Private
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
	"2kfPrdX3ovY+BwhGSf1iiJjI8Ev8mcocC5ddaK1P4O8=",
	"WwRj+XsKlZMkxVL7vNGV6I+Pqa/kck9nI9GFEz/Vxhw=",
}

// releasePQKeys は、配布物の耐量子署名を検証する公開鍵（base64 の ML-DSA-87 公開鍵）である（RFC 0008）。
// 管理者がオフライン環境で `liminwall pq sign-keygen` を実行して生成した公開鍵（base64）をここに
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
// the liminwall release domain context, returning the standard base64 signature.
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
