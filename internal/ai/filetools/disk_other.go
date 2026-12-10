//go:build !unix

package filetools

// openNoBlock は、Unix 以外では何も足さない。Windows には、開くところで止まる名前付きパイプを
// 根の中に置く道がない（ランナーは Linux で動く）。開いたものの種類は、どの OS でも確かめる。
const openNoBlock = 0

// isNoPeer は、Unix 以外では使わない。
func isNoPeer(error) bool { return false }
