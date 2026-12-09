//go:build unix

package filetools

import (
	"errors"
	"syscall"
)

// openNoBlock は、名前付きパイプを開くところで止まらないための指定である（#212）。
const openNoBlock = syscall.O_NONBLOCK

// isNoPeer は、読み手のいない名前付きパイプを、止まらない指定で書き込みに開いたときのエラー
// （ENXIO）かを返す。
func isNoPeer(err error) bool { return errors.Is(err, syscall.ENXIO) }
