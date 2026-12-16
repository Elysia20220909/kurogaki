package enrich

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestBuildClientDoesNotSetGlobalInsecureSkipVerify(t *testing.T) {
	c := buildClient(func() string { return "" })
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", c.Transport)
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("direct enrich HTTP client sets InsecureSkipVerify=true globally; expected TLS verification enabled by default")
	}
	if tr.TLSClientConfig != nil && tr.TLSClientConfig.MinVersion != 0 && tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("TLS MinVersion = %v, want >= TLS 1.2", tr.TLSClientConfig.MinVersion)
	}
}
