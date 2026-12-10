package server

import (
	"testing"

	"github.com/Elysia20220909/kurogaki/internal/containment/egresstest"
)

// TestMain (testmain_test.go) runs the package under egresstest, so tests can
// only reach loopback through http.DefaultTransport and its clones.
func TestEgressGuardInstalled(t *testing.T) { egresstest.RequireGuarded(t, nil) }
