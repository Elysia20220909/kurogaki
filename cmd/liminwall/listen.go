package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Elysia20220909/liminwall/internal/core/locale"
	"github.com/Elysia20220909/liminwall/internal/core/server"
)

// listenTLS returns the TLS settings for the API listener, or nil to serve plain HTTP.
//
// The certificate and key come from -tls-cert / -tls-key, else from LIMINWALL_TLS_CERT /
// LIMINWALL_TLS_KEY. Half a pair, an unreadable file or a mismatched pair is an error: the
// operator asked for HTTPS, so falling back to HTTP would send the login token and the
// LLM API keys in the clear without anyone noticing.
func listenTLS(certFlag, keyFlag string) (*tls.Config, error) {
	return listenTLSWithOptions(certFlag, keyFlag, false)
}

// listenTLSWithOptions configures TLS 1.3 with Go's default hybrid post-quantum
// key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). When
// pqOnly is true (LIMINWALL_TLS_PQ_ONLY=1 / -tls-pq-only), connections that fail to
// negotiate a hybrid post-quantum group are rejected fail-closed (RFC 0008).
func listenTLSWithOptions(certFlag, keyFlag string, pqOnly bool) (*tls.Config, error) {
	cert, key := certFlag, keyFlag
	if cert == "" {
		cert = os.Getenv("LIMINWALL_TLS_CERT")
	}
	if key == "" {
		key = os.Getenv("LIMINWALL_TLS_KEY")
	}
	if cert == "" && key == "" {
		return nil, nil
	}
	if cert == "" || key == "" {
		return nil, errors.New(locale.T("HTTPS には証明書と秘密鍵の両方が必要です（-tls-cert と -tls-key、または LIMINWALL_TLS_CERT と LIMINWALL_TLS_KEY）"))
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf(locale.T("HTTPS の証明書を読み込めません: %w"), err)
	}
	// TLS 1.3 only: every current browser speaks it, and only 1.3 carries the hybrid
	// post-quantum key exchange. The list of key-exchange groups is deliberately left at
	// Go's default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024); naming groups
	// here would freeze it.
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	if pqOnly {
		server.EnforcePostQuantumKeyExchange(cfg)
	}
	return cfg, nil
}

const (
	autoCertFile = "tls-cert.pem"
	autoKeyFile  = "tls-key.pem"
	// Apple devices reject a server certificate valid for more than 825 days even when the
	// user trusts it, so stay under that.
	autoCertLife  = 820 * 24 * time.Hour
	autoCertRenew = 30 * 24 * time.Hour
)

// selfSignedPair returns the certificate and key that -tls-auto serves, creating them in dir
// when they are missing, unreadable or within autoCertRenew of expiry.
//
// A pair that is still good is kept as is: every device that uses the UI has to trust this
// certificate by hand, and a new one makes them all do it again. The certificate names
// localhost, this host's name and addresses at the time it is made, and extraHosts; when
// the server gets a new address, delete the two files to make a fresh pair.
func selfSignedPair(dir string, extraHosts []string, now time.Time) (certFile, keyFile string, err error) {
	certFile, keyFile = filepath.Join(dir, autoCertFile), filepath.Join(dir, autoKeyFile)
	if pair, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil && now.Before(leaf.NotAfter.Add(-autoCertRenew)) {
			return certFile, keyFile, nil
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Liminwall (self-signed)"},
		NotBefore:             now.Add(-time.Hour), // tolerate a client clock that runs a little behind
		NotAfter:              now.Add(autoCertLife),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	hosts := append([]string{"localhost", "127.0.0.1", "::1"}, extraHosts...)
	if name, err := os.Hostname(); err == nil && name != "" {
		hosts = append(hosts, name)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLinkLocalUnicast() {
				hosts = append(hosts, ipnet.IP.String())
			}
		}
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", err
	}
	// Key first, and never wider than the owner: os.WriteFile keeps the mode of an existing file.
	_ = os.Remove(keyFile)
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return "", "", fmt.Errorf(locale.T("HTTPS の秘密鍵を保存できません: %w"), err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", fmt.Errorf(locale.T("HTTPS の証明書を保存できません: %w"), err)
	}
	return certFile, keyFile, nil
}

// certFingerprint is what a browser shows as the certificate's SHA-256 fingerprint; the
// operator compares the two the first time a device meets a self-signed certificate.
func certFingerprint(cfg *tls.Config) string {
	sum := sha256.Sum256(cfg.Certificates[0].Certificate[0])
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
