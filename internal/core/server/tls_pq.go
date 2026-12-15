package server

import (
	"crypto/tls"
	"fmt"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
)

// IsPostQuantumCurve reports whether id is a standardized hybrid post-quantum
// TLS 1.3 key-exchange group supported by Go's crypto/tls.
func IsPostQuantumCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return false
	}
}

// PostQuantumCurveNames lists the hybrid post-quantum TLS 1.3 key-exchange
// groups enabled by default in Go 1.26+.
func PostQuantumCurveNames() []string {
	return []string{
		tls.X25519MLKEM768.String(),
		tls.SecP256r1MLKEM768.String(),
		tls.SecP384r1MLKEM1024.String(),
	}
}

// EnforcePostQuantumKeyExchange wraps cfg.VerifyConnection so that handshakes
// fail closed unless the negotiated TLS 1.3 key exchange uses a hybrid
// post-quantum group. This deliberately avoids setting custom key-exchange
// group lists on cfg so future Go releases can add newer post-quantum groups
// automatically (RFC 0008).
func EnforcePostQuantumKeyExchange(cfg *tls.Config) {
	if cfg == nil {
		return
	}
	prev := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if prev != nil {
			if err := prev(cs); err != nil {
				return err
			}
		}
		if cs.Version != tls.VersionTLS13 || !IsPostQuantumCurve(cs.CurveID) {
			return fmt.Errorf(locale.T("耐量子ハイブリッド鍵交換（ML-KEM）で交渉できなかったため接続を拒否しました（version=%s, group=%s）"),
				tls.VersionName(cs.Version), cs.CurveID.String())
		}
		return nil
	}
}
