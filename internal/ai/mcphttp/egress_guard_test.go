package mcphttp

import (
	"os"
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/egresstest"
)

// TestMain runs the package under egresstest, so tests can only reach loopback
// through http.DefaultTransport and its clones.
func TestMain(m *testing.M) { os.Exit(egresstest.Run(m)) }

func TestEgressGuardInstalled(t *testing.T) { egresstest.RequireGuarded(t, nil) }
