//go:build !caccel && !rustaccel

package guard

func isBlockedDispatch(b []byte) bool {
	return isBlockedGo(b)
}
