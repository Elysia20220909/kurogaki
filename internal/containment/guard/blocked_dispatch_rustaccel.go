//go:build rustaccel

package guard

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/kurogaki-accel/include
#cgo LDFLAGS: ${SRCDIR}/../../../rust/kurogaki-accel/target/release/libkurogaki_accel.a
#cgo windows LDFLAGS: -lws2_32 -luserenv -lntdll -lbcrypt -lsynchronization
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include "kurogaki_accel.h"
*/
import "C"
import "unsafe"

func isBlockedDispatch(b []byte) bool {
	if len(b) < 3 {
		return false
	}
	if len(b) < 64 {
		return isBlockedGo(b)
	}
	return C.kurogaki_guard_is_blocked((*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))) != 0
}
