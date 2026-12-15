package notify

import (
	"testing"

	"github.com/Elysia20220909/liminwall/internal/containment/egresstest"
)

// TestMain (ssrf_test.go) runs the package under egresstest, so tests can only
// reach loopback through http.DefaultTransport and its clones.
func TestEgressGuardInstalled(t *testing.T) { egresstest.RequireGuarded(t, nil) }

// Every HTTP channel delivers through httpClient, whose transport was cloned at
// init, before TestMain, and dials through blockInternalDial. A test that sends
// to a real webhook must be refused here too.
func TestEgressGuardCoversDeliveryClient(t *testing.T) { egresstest.RequireGuarded(t, httpClient) }
