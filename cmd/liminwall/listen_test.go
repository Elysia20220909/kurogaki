package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// selfSigned writes a throwaway certificate and key for 127.0.0.1 and returns their paths.
func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "liminwall test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// 指定が無ければ HTTP のまま。片方だけ、読めない、組が合わない場合は、HTTP に下げずに止める。
func TestListenTLSNeedsAUsablePair(t *testing.T) {
	if cfg, err := listenTLS("", ""); cfg != nil || err != nil {
		t.Fatalf("no files: cfg=%v err=%v, want plain HTTP", cfg, err)
	}
	cert, key := selfSigned(t)
	otherCert, _ := selfSigned(t)
	for name, c := range map[string][2]string{
		"certificate only": {cert, ""},
		"key only":         {"", key},
		"missing file":     {cert, filepath.Join(t.TempDir(), "absent.pem")},
		"mismatched pair":  {otherCert, key},
	} {
		if cfg, err := listenTLS(c[0], c[1]); err == nil {
			t.Errorf("%s: listenTLS returned cfg=%v without an error", name, cfg)
		}
	}
}

// 環境変数でも指定できる（コンテナや start.sh から渡すため）。起動の引数が優先する。
func TestListenTLSReadsTheEnvironment(t *testing.T) {
	cert, key := selfSigned(t)
	t.Setenv("LIMINWALL_TLS_CERT", cert)
	t.Setenv("LIMINWALL_TLS_KEY", key)
	if cfg, err := listenTLS("", ""); cfg == nil || err != nil {
		t.Fatalf("env only: cfg=%v err=%v, want TLS", cfg, err)
	}
	if _, err := listenTLS(filepath.Join(t.TempDir(), "absent.pem"), ""); err == nil {
		t.Error("a flag must win over the environment, so an unreadable flag value must fail")
	}
}

func readCert(t *testing.T, certFile string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatalf("%s is not PEM", certFile)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// -tls-auto は、自己署名の証明書と鍵を一度だけ作り、次の起動でも同じものを使う
// （作り直すと、利用者はブラウザで信頼し直すことになる）。
func TestSelfSignedPairIsCreatedOnceAndReused(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	certFile, keyFile, err := selfSignedPair(dir, []string{"liminwall.home.example", "192.0.2.10"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := listenTLS(certFile, keyFile); err != nil {
		t.Fatalf("the generated pair must be usable: %v", err)
	}
	cert := readCert(t, certFile)
	if err := cert.VerifyHostname("localhost"); err != nil {
		t.Errorf("localhost: %v", err)
	}
	for _, host := range []string{"127.0.0.1", "liminwall.home.example", "192.0.2.10"} {
		if err := cert.VerifyHostname(host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
	// Apple の機器は、利用者が信頼した証明書でも 825 日を超えるものを拒否する。
	if life := cert.NotAfter.Sub(cert.NotBefore); life > 825*24*time.Hour {
		t.Errorf("lifetime = %v, want at most 825 days", life)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("ExtKeyUsage = %v, want server authentication only", cert.ExtKeyUsage)
	}
	if info, err := os.Stat(keyFile); err != nil {
		t.Fatal(err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("key mode = %v, want 0600", info.Mode().Perm())
	}

	again, _, err := selfSignedPair(dir, nil, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !readCert(t, again).Equal(cert) {
		t.Error("a still-valid certificate was replaced on the next start")
	}
}

// 期限が近い、または読めない組は、作り直す。
func TestSelfSignedPairIsRenewedBeforeItExpires(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	certFile, _, err := selfSignedPair(dir, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	old := readCert(t, certFile)

	renewed, _, err := selfSignedPair(dir, nil, old.NotAfter.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if readCert(t, renewed).Equal(old) {
		t.Error("a certificate one day from expiry was kept")
	}

	if err := os.WriteFile(certFile, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := selfSignedPair(dir, nil, now); err != nil {
		t.Fatalf("a broken pair must be replaced, not fatal: %v", err)
	}
	readCert(t, certFile)
}

// HTTPS で待ち受けるときは TLS 1.3 だけを受け、鍵交換は耐量子とのハイブリッドになる。
func TestHTTPSListenUsesTLS13WithHybridPostQuantumKeyExchange(t *testing.T) {
	cert, key := selfSigned(t)
	cfg, err := listenTLS(cert, key)
	if err != nil || cfg == nil {
		t.Fatalf("listenTLS: cfg=%v err=%v", cfg, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	// このテストが見るのは方式であり、証明書の信頼ではない。
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("default client: %v", err)
	}
	st := conn.ConnectionState()
	conn.Close()
	if st.Version != tls.VersionTLS13 {
		t.Errorf("version = %s, want TLS 1.3", tls.VersionName(st.Version))
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want X25519MLKEM768", st.CurveID)
	}

	if conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		conn.Close()
		t.Error("a TLS 1.2 client was accepted")
	}
}

func TestHTTPSListenPQOnlyRejectsClassicalClients(t *testing.T) {
	cert, key := selfSigned(t)
	cfg, err := listenTLSWithOptions(cert, key, true)
	if err != nil || cfg == nil {
		t.Fatalf("listenTLSWithOptions: cfg=%v err=%v", cfg, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = cfg
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	for _, pq := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{pq}})
		if err != nil {
			t.Fatalf("PQ client %v failed: %v", pq, err)
		}
		if got := conn.ConnectionState().CurveID; got != pq {
			t.Errorf("negotiated %v, want %v", got, pq)
		}
		conn.Close()
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}})
	if err == nil {
		buf := make([]byte, 1)
		_, rerr := conn.Read(buf)
		conn.Close()
		if rerr == nil {
			t.Fatal("classical X25519 client was accepted under -tls-pq-only")
		}
	}
}
