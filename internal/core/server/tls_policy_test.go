package server

import (
	"crypto/tls"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// narrowsKeyExchange reports the first setting in src that would take the hybrid post-quantum
// key exchange away: a hand-picked list of groups, or the GODEBUG switches that turn ML-KEM off.
func narrowsKeyExchange(src string) string {
	for _, banned := range []string{"Curve" + "Preferences", "tls" + "mlkem", "tls" + "secpmlkem"} {
		if strings.Contains(src, banned) {
			return banned
		}
	}
	return ""
}

// liminwall から外へ出る TLS は、Go の既定の鍵交換をそのまま使う。既定には耐量子とのハイブリッド
// （X25519MLKEM768）が入っている。候補を手で絞ると、それを黙って失う。
func TestNoCodeNarrowsTheTLSKeyExchange(t *testing.T) {
	if got := narrowsKeyExchange("cfg.Curve" + "Preferences = nil"); got == "" {
		t.Fatal("the check does not recognise a narrowed key exchange")
	}

	root := filepath.Join("..", "..", "..")
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if got := narrowsKeyExchange(string(gomod)); got != "" {
		t.Errorf("go.mod: %s", got)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "web", "node_modules", "data", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if got := narrowsKeyExchange(string(b)); got != "" {
			t.Errorf("%s: %s", path, got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ほかのホストから届く待ち受けを HTTP のまま始めるときは、起動時に知らせる。
func TestWarnPlainHTTPOnlyWhenOtherHostsCanReachIt(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8787", "localhost:8787", "[::1]:8787"} {
		if w := PlainHTTPWarning(addr); w != "" {
			t.Errorf("%s: unexpected warning %q", addr, w)
		}
	}
	for _, addr := range []string{":8787", "0.0.0.0:8787", "192.0.2.10:8787"} {
		if w := PlainHTTPWarning(addr); !strings.Contains(w, addr) || !strings.Contains(w, "-tls-cert") {
			t.Errorf("%s: warning %q does not name the address and the fix", addr, w)
		}
	}
}

// この Go で TLS をつなぐと、既定で耐量子とのハイブリッドが選ばれる。Go の版を変えて
// この前提が崩れたら、ここで気づく。
func TestDefaultTLSHandshakeIsHybridPostQuantum(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.MinVersion = tls.VersionTLS12 // このリポジトリの多くのクライアントと同じ書き方
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want X25519MLKEM768", got)
	}
}

// Go 1.26 の既定構成では、3 種類すべてのハイブリッド耐量子 KEM（X25519MLKEM768 /
// SecP256r1MLKEM768 / SecP384r1MLKEM1024）をサーバー側が受け入れ、EnforcePostQuantumKeyExchange は
// これらを通しつつ古典鍵交換のみのクライアントを拒否する（RFC 0008）。
func TestHybridPostQuantumCurvesAndStrictEnforcement(t *testing.T) {
	if got := narrowsKeyExchange("GODEBUG=tls" + "secpmlkem=0"); got == "" {
		t.Fatal("narrowsKeyExchange must catch tlssecpmlkem")
	}

	pqCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	EnforcePostQuantumKeyExchange(srv.TLS)
	srv.StartTLS()
	defer srv.Close()

	baseClientCfg := srv.Client().Transport.(*http.Transport).TLSClientConfig
	for _, curve := range pqCurves {
		if !IsPostQuantumCurve(curve) {
			t.Errorf("IsPostQuantumCurve(%v) = false, want true", curve)
		}
		cfg := baseClientCfg.Clone()
		cfg.CurvePreferences = []tls.CurveID{curve}
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
		if err != nil {
			t.Fatalf("PQ client %v rejected: %v", curve, err)
		}
		got := conn.ConnectionState().CurveID
		conn.Close()
		if got != curve {
			t.Errorf("negotiated curve = %v, want %v", got, curve)
		}
	}

	for _, classical := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384} {
		if IsPostQuantumCurve(classical) {
			t.Errorf("IsPostQuantumCurve(%v) = true, want false", classical)
		}
		cfg := baseClientCfg.Clone()
		cfg.CurvePreferences = []tls.CurveID{classical}
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg)
		if err == nil {
			// In TLS 1.3 the server sends its post-handshake alert after ServerHello; read to surface it.
			buf := make([]byte, 1)
			_, rerr := conn.Read(buf)
			conn.Close()
			if rerr == nil {
				t.Errorf("classical-only client %v was accepted under EnforcePostQuantumKeyExchange", classical)
			}
		}
	}
}
