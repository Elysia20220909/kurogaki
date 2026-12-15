package agent

import (
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/egresstest"
)

// TestMain (testmain_test.go) runs the package under egresstest, so tests can
// only reach loopback through http.DefaultTransport and its clones.
func TestEgressGuardInstalled(t *testing.T) { egresstest.RequireGuarded(t, nil) }

// The LLM client clones http.DefaultTransport on every call. The real Anthropic
// API calls fixed in PR #97 went out through it, directly or through a proxy.
func TestEgressGuardCoversLLMClient(t *testing.T) {
	for _, proxy := range []string{"", "http://" + egresstest.ProbeHost + ":8080"} {
		c, err := quotaAwareHTTPClient(proxy, "")
		if err != nil {
			t.Fatalf("quotaAwareHTTPClient(%q): %v", proxy, err)
		}
		egresstest.RequireGuarded(t, c)
	}
}
