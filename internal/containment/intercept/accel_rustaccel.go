//go:build rustaccel

package intercept

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/liminwall-accel/include
#cgo LDFLAGS: ${SRCDIR}/../../../rust/liminwall-accel/target/release/libliminwall_accel.a
#cgo windows LDFLAGS: -lws2_32 -luserenv -lntdll -lbcrypt -lsynchronization
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include "liminwall_accel.h"
*/
import "C"
import (
	"strings"
	"unsafe"
)

func foldASCIIUpperDispatch(s string, dst []byte) bool {
	if len(s) == 0 {
		return true
	}
	if len(s) < 64 {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 0x80 {
				return false
			}
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			dst[i] = c
		}
		return true
	}
	return C.liminwall_ascii_fold_upper(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))),
		C.size_t(len(s)),
		(*C.uint8_t)(unsafe.Pointer(&dst[0])),
	) != 0
}

func containsAnyLiteralDispatch(hay string, grp *packedLiteralGroup) bool {
	if grp.hasEmpty {
		return true
	}
	if len(grp.offs) == 0 {
		return false
	}
	if len(hay) < 256 || len(grp.buf) == 0 {
		for _, lit := range grp.lits {
			if strings.Contains(hay, lit) {
				return true
			}
		}
		return false
	}
	return C.liminwall_contains_any_literal(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(hay))),
		C.size_t(len(hay)),
		(*C.uint8_t)(unsafe.Pointer(&grp.buf[0])),
		(*C.uint32_t)(unsafe.Pointer(&grp.offs[0])),
		(*C.uint32_t)(unsafe.Pointer(&grp.lens[0])),
		C.size_t(len(grp.offs)),
	) != 0
}
