//go:build !linux

package runner

// LandlockExecSupported is always false on non-Linux platforms.
var LandlockExecSupported bool

// LandlockABI returns 0 on non-Linux platforms.
func LandlockABI() int { return 0 }

// MaybeExecLandlock is a no-op on non-Linux platforms.
func MaybeExecLandlock(args []string) bool { return false }
