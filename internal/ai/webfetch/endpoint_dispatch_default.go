//go:build !caccel && !rustaccel

package webfetch

func scanEndpointsDispatch(src []byte, maxMatches int, starts, lens []uint32) int {
	return scanEndpointsGo(src, maxMatches, starts, lens)
}
