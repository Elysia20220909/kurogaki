//go:build !linux

package runner

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// The runner is a Linux container; elsewhere there is nothing to relay to.
var errUnsupported = errors.New("the command runner needs Linux")

func Install() (cleanup func(), err error) { return nil, errUnsupported }

func Relay(args []string) int {
	fmt.Fprintln(os.Stderr, errUnsupported)
	return 126
}

func Serve(ln net.Listener, dataDir string) error { return errUnsupported }

func ServeWithLockdownFile(ln net.Listener, dataDir, lockdownFile string) error {
	return errUnsupported
}

func ServeWithOptions(ln net.Listener, dataDir string, opts ServeOptions) error {
	return errUnsupported
}

func Forward(ln net.Listener, upstream string) error { return errUnsupported }
