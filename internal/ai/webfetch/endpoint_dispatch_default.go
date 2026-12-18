//go:build !caccel && !rustaccel

package webfetch

func scanEndpointsDispatch(src []byte, maxMatches int, starts, lens []uint32) int {
	return scanEndpointsGo(src, maxMatches, starts, lens)
}

func parseHTMLAndReconDispatch(raw []byte, withRecon bool) (string, string) {
	if md, recon, ok := parseHTMLAndReconStreamingGo(raw, withRecon); ok {
		return md, recon
	}
	return parseHTMLAndReconDOM(raw, withRecon)
}
