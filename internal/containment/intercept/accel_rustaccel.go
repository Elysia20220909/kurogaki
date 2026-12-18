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

func evalACBatchDispatch(hay string, isASCII bool, pf *rulesetPrefilter, outWords []uint64) {
	if len(hay) < 256 || !pf.validAC || len(pf.patterns) == 0 {
		evalACPureGo(hay, isASCII, pf, outWords)
		return
	}
	copy(outWords, pf.uncondWords)
	var asciiFlag C.uint8_t
	if isASCII {
		asciiFlag = 1
	}
	var nextPtr, patPtr *C.int32_t
	if len(pf.acceptNext) > 0 {
		nextPtr = (*C.int32_t)(unsafe.Pointer(&pf.acceptNext[0]))
		patPtr = (*C.int32_t)(unsafe.Pointer(&pf.acceptPat[0]))
	}
	C.liminwall_intercept_eval_ac(
		(*C.uint8_t)(unsafe.Pointer(unsafe.StringData(hay))),
		C.size_t(len(hay)),
		asciiFlag,
		(*C.uint16_t)(unsafe.Pointer(&pf.trans[0])),
		C.size_t(len(pf.acceptHead)),
		C.size_t(pf.stride),
		(*C.uint8_t)(unsafe.Pointer(&pf.charClass[0])),
		(*C.int32_t)(unsafe.Pointer(&pf.acceptHead[0])),
		nextPtr,
		C.size_t(len(pf.acceptNext)),
		patPtr,
		(*C.LiminwallACPattern)(unsafe.Pointer(&pf.patterns[0])),
		C.size_t(len(pf.patterns)),
		(*C.uint64_t)(unsafe.Pointer(&outWords[0])),
		C.size_t(len(outWords)),
	)
}
