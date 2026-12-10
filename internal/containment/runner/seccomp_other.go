//go:build !linux

package runner

// SeccompNotifySupported is always false on non-Linux operating systems.
func SeccompNotifySupported() bool { return false }
